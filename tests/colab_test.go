package tests

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const realRefreshSecret = "1//SUPER_SECRET_HOST_REFRESH_TOKEN_DO_NOT_LEAK"

// fakeColab simulates Google's login and one Colab account.
type fakeColab struct {
	port      int
	server    *http.Server
	runtimes  func() string // names of the running runtimes
	guestRate float64       // units per hour for each guest runtime
}

func startColab(t *testing.T) *fakeColab {
	var upstreamRefreshCount, nextRuntime atomic.Int32

	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen fake oauth server: %v", err)
	}
	colab := &fakeColab{port: ln.Addr().(*net.TCPAddr).Port}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("refresh_token") != realRefreshSecret {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusUnauthorized)
			return
		}
		n := upstreamRefreshCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("ya29.e2e-access-%d", n),
			"expires_in":   3600,
			"token_type":   "Bearer",
			"scope":        "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/colaboratory",
		})
	})
	mux.HandleFunc("/tokeninfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"email": "host-e2e@example.com",
			"scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/colaboratory",
		})
	})
	// A Colab account with one runtime the host started elsewhere. It records what
	// is running, so the test can check the result of each command.
	var colabMu sync.Mutex
	running := map[string]string{"host-gpu": "host-notebook"}
	colab.runtimes = func() string {
		colabMu.Lock()
		defer colabMu.Unlock()
		return strings.Join(slices.Sorted(maps.Keys(running)), " ")
	}
	describe := func(endpoint string) string {
		return fmt.Sprintf(`{"endpoint":%q,"accelerator":"T4","variant":1,"machineShape":0,"runtimeProxyInfo":{"url":"https://runtime.invalid","token":"proxy-%s","tokenExpiresInSeconds":3600}}`, endpoint, endpoint)
	}
	mux.HandleFunc("/tun/m/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ya29.e2e-access-") {
			http.Error(w, "missing authorization", 401)
			return
		}
		colabMu.Lock()
		defer colabMu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/tun/m/")
		endpoint, stopping := strings.CutPrefix(path, "unassign/")
		switch {
		case path == "ccu-info":
			fmt.Fprintf(w, `{"currentBalance":88.5,"consumptionRateHourly":%g,"assignmentsCount":%d}`, 1.5+colab.guestRate*float64(len(running)-1), len(running))
		case path == "assignments":
			var list []string
			for _, name := range slices.Sorted(maps.Keys(running)) {
				list = append(list, describe(name))
			}
			fmt.Fprintf(w, `{"assignments":[%s]}`, strings.Join(list, ","))
		case path == "assign" && r.Method == http.MethodGet:
			fmt.Fprintf(w, `{"acc":"T4","nbh":%q,"token":"start-xsrf","variant":"GPU"}`, r.URL.Query().Get("nbh"))
		case path == "assign" && r.Header.Get("X-Goog-Colab-Token") == "start-xsrf":
			name := fmt.Sprintf("guest-%d", nextRuntime.Add(1))
			running[name] = r.URL.Query().Get("nbh")
			io.WriteString(w, ")]}'\n"+describe(name))
		case stopping && r.Method == http.MethodGet:
			io.WriteString(w, `{"token":"stop-xsrf"}`)
		case stopping && r.Header.Get("X-Goog-Colab-Token") == "stop-xsrf":
			delete(running, endpoint)
			io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	})

	oauthSrv := &http.Server{Handler: mux}
	go func() { _ = oauthSrv.Serve(ln) }()
	t.Cleanup(func() { oauthSrv.Close() })
	colab.server = oauthSrv
	return colab
}
