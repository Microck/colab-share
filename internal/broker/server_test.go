package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeColab keeps real assignment state, so tests can check what was started and
// stopped instead of which calls were made. "host-gpu" belongs to the host.
type fakeColab struct {
	*httptest.Server
	mu         sync.Mutex
	refreshes  int
	calls      int
	runtimes   map[string]string // endpoint to notebook ID
	onStart    func()
	loseReply  bool // start the runtime but answer 503
	failStop   bool
	redirectTo string
	rate       float64 // units per hour for each runtime, including the host's
	meterDown  bool
}

func newFakeColab(t *testing.T) *fakeColab {
	f := &fakeColab{runtimes: map[string]string{"host-gpu": "host-notebook"}}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Set-Cookie", "SID=host-cookie")
		fmt.Fprint(w, ")]}'\n")
		_ = json.NewEncoder(w).Encode(v)
	}
	runtime := func(endpoint string) map[string]any {
		return map[string]any{"endpoint": endpoint, "runtimeProxyInfo": map[string]any{"token": "proxy-" + endpoint}}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("refresh_token") != "host-refresh" {
			http.Error(w, "bad refresh token", http.StatusUnauthorized)
			return
		}
		f.refreshes++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("ya29.%d", f.refreshes), "expires_in": 3600})
	})
	mux.HandleFunc("GET /tun/m/ccu-info", func(w http.ResponseWriter, r *http.Request) {
		if f.redirectTo != "" {
			http.Redirect(w, r, f.redirectTo, http.StatusFound)
			return
		}
		if f.meterDown {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		reply(w, map[string]any{"currentBalance": 88.5, "consumptionRateHourly": f.rate * float64(len(f.runtimes)), "assignmentsCount": len(f.runtimes)})
	})
	mux.HandleFunc("GET /tun/m/assignments", func(w http.ResponseWriter, r *http.Request) {
		list := []any{}
		for endpoint := range f.runtimes {
			list = append(list, runtime(endpoint))
		}
		reply(w, map[string]any{"assignments": list})
	})
	mux.HandleFunc("/tun/m/assign", func(w http.ResponseWriter, r *http.Request) {
		notebook := r.URL.Query().Get("nbh")
		for endpoint, nb := range f.runtimes {
			if nb == notebook {
				reply(w, runtime(endpoint))
				return
			}
		}
		if r.Method == http.MethodGet {
			reply(w, map[string]any{"token": "xsrf"})
			return
		}
		if r.Header.Get("X-Goog-Colab-Token") != "xsrf" || r.URL.Query().Get("accelerator") == "H100" {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		f.runtimes["run-"+notebook] = notebook
		if f.onStart != nil {
			f.onStart()
		}
		if f.loseReply {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		reply(w, runtime("run-"+notebook))
	})
	mux.HandleFunc("/tun/m/unassign/{endpoint}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			reply(w, map[string]any{"token": "stop-xsrf"})
			return
		}
		if f.failStop || r.Header.Get("X-Goog-Colab-Token") != "stop-xsrf" {
			http.Error(w, "refused", http.StatusInternalServerError)
			return
		}
		delete(f.runtimes, r.PathValue("endpoint"))
		reply(w, map[string]any{})
	})
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path != "/token" {
			f.calls++
			if r.Header.Get("Authorization") != fmt.Sprintf("Bearer ya29.%d", f.refreshes) {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

type testBroker struct {
	*Server
	t *testing.T
}

func startBroker(t *testing.T, f *fakeColab, change func(*Config)) testBroker {
	t.Helper()
	cfg := Config{
		Auth:         AuthConfig{ClientID: "cid", RefreshToken: "host-refresh", TokenURI: f.URL + "/token"},
		BrokerSecret: "guest-secret",
		AdminSecret:  "admin-secret",
		ColabURL:     f.URL,
	}
	if change != nil {
		change(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return testBroker{s, t}
}

func (b testBroker) send(h http.Handler, secret, method, path, xsrf string, want int) string {
	b.t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Goog-Colab-Token", xsrf)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	body := resp.Body.String()
	if resp.Code != want {
		b.t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.Code, want, body)
	}
	// Every response in every test must keep the host's login private.
	seen := fmt.Sprint(resp.Header()) + body
	for _, secret := range []string{"ya29.", "host-refresh", "host-cookie"} {
		if strings.Contains(seen, secret) {
			b.t.Fatalf("%s %s exposed %q: %s", method, path, secret, seen)
		}
	}
	return body
}

func (b testBroker) guestCall(method, path, xsrf string, want int) string {
	b.t.Helper()
	return b.send(b.GuestHandler(), "guest-secret", method, path, xsrf, want)
}

func (b testBroker) adminCall(path string) string {
	b.t.Helper()
	return b.send(b.AdminHandler(), "admin-secret", http.MethodPost, path, "", 200)
}

func (b testBroker) release() ReleaseResult {
	b.t.Helper()
	var result ReleaseResult
	if err := json.Unmarshal([]byte(b.adminCall("/release")), &result); err != nil {
		b.t.Fatal(err)
	}
	return result
}

func TestGuestCannotReachBeyondTheShare(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, nil)

	b.send(b.GuestHandler(), "wrong", http.MethodGet, "/tun/m/ccu-info", "", 401)
	b.send(b.AdminHandler(), "guest-secret", http.MethodPost, "/release", "", 401)
	for _, path := range []string{
		"/token", "/v1beta/runtimes", "/tun/m/credentials-propagation/host-gpu",
		"/tun/m/ccu-info/../credentials-propagation/host-gpu",
		"/tun/m/unassign/host-gpu", "/tun/m/unassign/..%2Fassignments",
	} {
		method := http.MethodPost
		if strings.Contains(path, "..") {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer guest-secret")
		resp := httptest.NewRecorder()
		b.GuestHandler().ServeHTTP(resp, req)
		if resp.Code < 300 {
			t.Fatalf("%s was allowed: %s", path, resp.Body)
		}
	}
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=never-looked-up", "xsrf", 403)
	if f.calls != 0 {
		t.Fatalf("refused requests reached Colab %d times", f.calls)
	}

	// Knowing the host's notebook ID must not hand over the host's runtime.
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=host-notebook", "", 403)
	if list := b.guestCall(http.MethodGet, "/tun/m/assignments", "", 200); strings.Contains(list, "host-gpu") {
		t.Fatalf("host runtime is visible: %s", list)
	}

	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	f.redirectTo = other.URL
	b.guestCall(http.MethodGet, "/tun/m/ccu-info", "", 502)
	if leaked {
		t.Fatal("followed a redirect")
	}
}

func TestGuestRunsAndStopsOwnRuntime(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, nil)

	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=a&accelerator=T4", "xsrf", 200)
	list := b.guestCall(http.MethodGet, "/tun/m/assignments", "", 200)
	if !strings.Contains(list, "proxy-run-a") || strings.Contains(list, "host-gpu") {
		t.Fatalf("unexpected runtime list: %s", list)
	}
	// The CLI looks the notebook up again if it missed the first answer.
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)

	b.guestCall(http.MethodGet, "/tun/m/unassign/run-a", "", 200)
	b.guestCall(http.MethodPost, "/tun/m/unassign/run-a", "stop-xsrf", 200)
	b.guestCall(http.MethodGet, "/tun/m/unassign/run-a", "", 403)

	// A refused allocation leaves nothing to clean up.
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=b", "", 200)
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=b&accelerator=H100", "xsrf", 400)
	if len(b.Pending) != 0 || len(b.Started) != 0 || len(b.Runtimes) != 0 {
		t.Fatalf("stale records: %+v", b.accessPolicy)
	}
	for i := range maxPending + 5 {
		b.guestCall(http.MethodGet, fmt.Sprintf("/tun/m/assign?nbh=retry-%d", i), "", 200)
	}
	if len(b.Pending) != maxPending || b.Pending[maxPending-1] != fmt.Sprintf("retry-%d", maxPending+4) {
		t.Fatalf("pending list is wrong: %v", b.Pending)
	}
}

func TestPauseExpiryAndTokenRefresh(t *testing.T) {
	f := newFakeColab(t)
	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	expires := now.Add(2 * time.Hour)
	b := startBroker(t, f, func(c *Config) {
		c.ExpiresAt = &expires
		c.Now = func() time.Time { return now }
	})
	usage := func(want int) { t.Helper(); b.guestCall(http.MethodGet, "/tun/m/ccu-info", "", want) }

	usage(200)
	usage(200)
	if f.refreshes != 1 {
		t.Fatalf("token was not cached: %d refreshes", f.refreshes)
	}
	now = now.Add(56 * time.Minute)
	usage(200)
	if f.refreshes != 2 {
		t.Fatalf("token was not refreshed: %d refreshes", f.refreshes)
	}
	b.adminCall("/pause")
	usage(403)
	b.adminCall("/resume")
	usage(200)
	now = expires
	usage(403)
	if got := b.Status().RequestCount; got != 4 {
		t.Fatalf("counted %d requests, want 4", got)
	}
}

func TestReleaseStopsOnlyTheShareRuntimes(t *testing.T) {
	f := newFakeColab(t)
	policy := filepath.Join(t.TempDir(), "policy.json")
	persist := func(c *Config) { c.PolicyPath = policy }
	b := startBroker(t, f, persist)

	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=a", "xsrf", 200)
	// Colab starts this one, but its answer is lost.
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=b", "", 200)
	f.loseReply = true
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=b", "xsrf", 503)

	b = startBroker(t, f, persist) // records must survive a broker restart
	f.failStop = true
	if got := b.release(); len(got.Failed) != 2 || len(got.Stopped) != 0 {
		t.Fatalf("failure not reported: %+v", got)
	}
	b.guestCall(http.MethodGet, "/tun/m/ccu-info", "", 403)

	f.failStop = false
	got := b.release()
	slices.Sort(got.Stopped)
	if !slices.Equal(got.Stopped, []string{"run-a", "run-b"}) || len(got.Failed) != 0 {
		t.Fatalf("unexpected release: %+v", got)
	}
	if len(f.runtimes) != 1 || f.runtimes["host-gpu"] == "" {
		t.Fatalf("wrong runtimes left: %v", f.runtimes)
	}
}

// A full or broken disk must not make the broker forget a runtime that costs money.
func TestRuntimeIsTrackedWhenSavingFails(t *testing.T) {
	f := newFakeColab(t)
	dir := filepath.Join(t.TempDir(), "volume")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := startBroker(t, f, func(c *Config) { c.PolicyPath = filepath.Join(dir, "policy.json") })
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=b", "", 200)
	f.onStart = func() { _ = os.RemoveAll(dir) }
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=a", "xsrf", 200)
	if !b.owns("run-a") {
		t.Fatal("lost track of a running runtime")
	}
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=b", "xsrf", 500)
	if f.runtimes["run-b"] != "" {
		t.Fatal("started a runtime it could not record")
	}
}

// An allocation that is already running when the host runs `down` must be stopped.
func TestReleaseWaitsForRunningAllocation(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, nil)
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=slow", "", 200)

	f.mu.Lock() // holds the allocation inside Colab
	allocated, released := make(chan struct{}), make(chan ReleaseResult)
	go func() {
		defer close(allocated)
		req := httptest.NewRequest(http.MethodPost, "/tun/m/assign?nbh=slow", nil)
		req.Header.Set("Authorization", "Bearer guest-secret")
		req.Header.Set("X-Goog-Colab-Token", "xsrf")
		ctx, cancel := context.WithCancel(req.Context())
		cancel() // the guest has already hung up
		b.GuestHandler().ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	}()
	for b.Status().RequestCount < 2 {
		time.Sleep(time.Millisecond)
	}
	go func() { released <- b.release() }()
	for !b.Status().Paused {
		time.Sleep(time.Millisecond)
	}
	f.mu.Unlock()
	<-allocated
	if got := <-released; !slices.Equal(got.Stopped, []string{"run-slow"}) {
		t.Fatalf("running allocation was left behind: %+v", got)
	}
}

func TestBrokerRestoresPauseAndExpiry(t *testing.T) {
	cfg := Config{Auth: AuthConfig{ClientID: "test", RefreshToken: "test"}, BrokerSecret: "guest", AdminSecret: "admin", PolicyPath: filepath.Join(t.TempDir(), "policy.json")}
	start := func() *Server {
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	for _, path := range []string{"/ttl", "/pause"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"ttl_seconds":90}`))
		req.Header.Set("Authorization", "Bearer admin")
		resp := httptest.NewRecorder()
		s.AdminHandler().ServeHTTP(resp, req)
		if resp.Code != 200 {
			t.Fatal(resp.Body.String())
		}
	}
	before, after := s.Status(), start().Status()
	if !after.Paused || after.ExpiresAt == nil || !after.ExpiresAt.Equal(*before.ExpiresAt) {
		t.Fatalf("restart lost access policy: %+v", after)
	}
	if err := os.WriteFile(cfg.PolicyPath, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("corrupt policy allowed startup")
	}
}
