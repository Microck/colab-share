package broker

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Each step is one reading of the account an hour after the last one.
func TestMeterChargesOnlyTheShare(t *testing.T) {
	type step struct {
		share, others string
		account       float64
		want          float64 // the share's hourly rate
	}
	for name, steps := range map[string][]step{
		"alone":                         {{"", "", 0, 0}, {"g1", "", 2, 2}, {"g1 g2", "", 12, 12}, {"g2", "", 10, 10}, {"", "", 0, 0}},
		"host was already running":      {{"", "h1", 5, 0}, {"g1", "h1", 7, 2}, {"", "h1", 5, 0}},
		"host starts and stops":         {{"g1", "", 2, 2}, {"g1", "h1", 12, 2}, {"g1", "", 2, 2}},
		"Colab reports the rate late":   {{"", "h1", 5, 0}, {"g1", "h1", 5, 0}, {"g1", "h1", 7, 2}},
		"host stops, share stops late":  {{"", "h1", 5, 0}, {"g1", "h1", 15, 10}, {"", "h1", 15, 0}, {"g2", "h1", 15, 10}},
		"host starts before the rate":   {{"", "h1", 5, 0}, {"g1", "h1", 5, 0}, {"g1", "h1 h2", 25, 25}},
		"both change, then host leaves": {{"", "", 0, 0}, {"g1", "h1", 7, 7}, {"g1", "", 2, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			var m spending
			now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
			for i, s := range steps {
				now = now.Add(time.Hour)
				m.observe(now, strings.Fields(s.share), strings.Fields(s.others), s.account, 100)
				if m.Rate != s.want {
					t.Fatalf("step %d: rate %v, want %v", i, m.Rate, s.want)
				}
			}
		})
	}
}

func TestMeterChargeAfterASleep(t *testing.T) {
	start := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		gap     time.Duration
		balance float64
		want    float64
	}{
		{6 * time.Minute, 100, 1}, // balance not updated yet
		{8 * time.Hour, 97, 3},    // Colab ended the runtime while the host slept
		{8 * time.Hour, 5, 80},    // it kept running
		{time.Hour, 500, 10},      // the host bought more units
	} {
		m := spending{Rate: 10, Balance: 100, MeteredAt: start}
		m.charge(start.Add(c.gap), 0, c.balance)
		if math.Abs(m.Used-c.want) > 1e-9 {
			t.Errorf("%v with balance %v: charged %v, want %v", c.gap, c.balance, m.Used, c.want)
		}
	}
}

func (b testBroker) startRuntime(notebook string) {
	b.t.Helper()
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh="+notebook, "", 200)
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh="+notebook, "xsrf", 200)
}

func TestLimitStopsTheShare(t *testing.T) {
	f := newFakeColab(t)
	f.rate = 6
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	policy := filepath.Join(t.TempDir(), "policy.json")
	config := func(c *Config) {
		c.Limit, c.PolicyPath = 3, policy
		c.Now = func() time.Time { return now }
	}
	b := startBroker(t, f, config)
	usage := func(balance, rate float64, count int) {
		t.Helper()
		var got struct {
			Balance float64 `json:"currentBalance"`
			Rate    float64 `json:"consumptionRateHourly"`
			Count   int     `json:"assignmentsCount"`
		}
		if err := json.Unmarshal([]byte(b.guestCall(http.MethodGet, "/tun/m/ccu-info", "", 200)), &got); err != nil {
			t.Fatal(err)
		}
		if math.Abs(got.Balance-balance) > 1e-6 || got.Rate != rate || got.Count != count {
			t.Fatalf("usage %+v, want %v left, %v/hr, %d running", got, balance, rate, count)
		}
	}

	// The host's own runtime is on the account, but the guest sees none of it.
	usage(3, 0, 0)
	b.startRuntime("a")
	usage(3, 6, 1)
	now = now.Add(10 * time.Minute)
	usage(2, 6, 1)

	b = startBroker(t, f, config) // the count must survive a restart
	now = now.Add(9 * time.Minute)
	if wait := b.enforceOnce(t.Context()); wait != time.Minute || len(f.runtimes) != 2 {
		t.Fatalf("stopped early: wait %v, %v", wait, f.runtimes)
	}
	f.meterDown = true // keep counting when Colab doesn't answer
	now = now.Add(30 * time.Second)
	b.record(func(p *accessPolicy) { p.Used += 1 })
	if wait := b.enforceOnce(t.Context()); wait.Round(time.Second) != 30*time.Second {
		t.Fatalf("next check should be when the units run out, got %v", wait)
	}
	b = startBroker(t, f, config) // units counted during the outage must be saved
	if used := b.Status().UnitsUsed; math.Abs(used-2.95) > 1e-6 {
		t.Fatalf("restart lost usage: %v", used)
	}
	now = now.Add(2 * time.Minute)
	b.enforceOnce(t.Context())
	used := b.Status().UnitsUsed
	now = now.Add(5 * time.Minute)
	b.enforceOnce(t.Context())
	if after := b.Status().UnitsUsed; after != used {
		t.Fatalf("charged %v after everything stopped", after-used)
	}
	f.meterDown = false
	if len(f.runtimes) != 1 || f.runtimes["host-gpu"] == "" {
		t.Fatalf("wrong runtimes left: %v", f.runtimes)
	}
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=b", "", 200)
	if body := b.guestCall(http.MethodPost, "/tun/m/assign?nbh=b", "xsrf", 403); !strings.Contains(body, "used all its compute units") {
		t.Fatal(body)
	}
	usage(0, 0, 0)

	b.setLimit("1000") // more than the host has, which the guest must not learn
	usage(1000-used, 0, 0)
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=b", "xsrf", 200)

	b.setLimit("0") // a removed limit must not come back after a restart
	if b = startBroker(t, f, config); b.limited() {
		t.Fatal("the old limit returned")
	}
}

func (b testBroker) setLimit(units string) {
	b.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/limit", strings.NewReader(`{"units":`+units+`}`))
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp := httptest.NewRecorder()
	b.AdminHandler().ServeHTTP(resp, req)
	if resp.Code != 200 {
		b.t.Fatal(resp.Body)
	}
}

// The guest pays for a runtime even if Colab's answer to the start was lost.
func TestLostStartIsMetered(t *testing.T) {
	f := newFakeColab(t)
	f.rate = 6
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b := startBroker(t, f, func(c *Config) {
		c.Limit = 3
		c.Now = func() time.Time { return now }
	})
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)
	f.loseReply = true
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=a", "xsrf", 503)
	b.enforceOnce(t.Context())
	if !b.owns("run-a") || b.Status().UnitsPerHour != 6 {
		t.Fatalf("not metered: %+v", b.accessPolicy)
	}
}

// A lookup alone must not let the share claim or stop a runtime the host starts
// later with the same notebook.
func TestLookupDoesNotClaimTheHostsRuntime(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, nil)
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=hosts-next", "", 200)
	f.runtimes["host-next"] = "hosts-next"
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=hosts-next", "", 403)
	b.release()
	if len(f.runtimes) != 2 {
		t.Fatalf("stopped the host's runtime: %v", f.runtimes)
	}
}

// A guest who sends half a request must not delay the timer.
func TestStalledGuestCannotBlockTheTimer(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, nil)
	b.startRuntime(strings.Repeat("a", 60))
	for i := range 40 { // replies over 2 KB make net/http wait for the body
		f.runtimes[strings.Repeat("x", 50)+string(rune('a'+i))] = "-"
		b.own(strings.Repeat("x", 50)+string(rune('a'+i)), "-")
	}
	srv := httptest.NewServer(b.GuestHandler())
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer conn.Close()
	before := b.Status().RequestCount
	io.WriteString(conn, "GET /tun/m/assignments HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer guest-secret\r\nContent-Length: 1000\r\n\r\n")
	for b.Status().RequestCount == before {
		time.Sleep(time.Millisecond)
	}
	past := time.Now().Add(-time.Minute)
	b.record(func(p *accessPolicy) { p.ExpiresAt = &past })
	done := make(chan struct{})
	go func() { b.enforceOnce(t.Context()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the guest held up the timer")
	}
	if len(f.runtimes) != 1 {
		t.Fatalf("still running: %d", len(f.runtimes))
	}
}

func TestLimitNeedsAWorkingMeter(t *testing.T) {
	f := newFakeColab(t)
	b := startBroker(t, f, func(c *Config) { c.Limit = 3 })
	b.guestCall(http.MethodGet, "/tun/m/assign?nbh=a", "", 200)
	f.meterDown = true
	b.guestCall(http.MethodPost, "/tun/m/assign?nbh=a", "xsrf", 502)
	if len(f.runtimes) != 1 {
		t.Fatal("started a runtime it could not meter")
	}
}

func TestTimerStopsRuntimes(t *testing.T) {
	f := newFakeColab(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	expires := now.Add(20 * time.Minute)
	b := startBroker(t, f, func(c *Config) {
		c.ExpiresAt = &expires
		c.Now = func() time.Time { return now }
	})
	b.startRuntime("a")
	if got := b.notice(); got != "" {
		t.Fatalf("warned too early: %s", got)
	}
	now = expires.Add(-30 * time.Second)
	if got := b.notice(); !strings.Contains(got, "about 1 min") {
		t.Fatalf("no warning: %q", got)
	}
	if wait := b.enforceOnce(t.Context()); wait != 30*time.Second || len(f.runtimes) != 2 {
		t.Fatalf("wait %v, runtimes %v", wait, f.runtimes)
	}
	now = expires
	f.failStop = true
	b.enforceOnce(t.Context())
	f.failStop = false
	b.enforceOnce(t.Context()) // a failed stop is tried again
	if len(f.runtimes) != 1 || f.runtimes["host-gpu"] == "" {
		t.Fatalf("wrong runtimes left: %v", f.runtimes)
	}
	page := b.send(b.GuestHandler(), "", http.MethodGet, "/share", "", 200)
	if !strings.Contains(page, `"closed":true`) {
		t.Fatal(page)
	}
}

// With a limit, a runtime whose cost is still unknown must not run for long.
func TestUnpricedRuntimeIsStopped(t *testing.T) {
	for _, c := range []struct {
		name        string
		limit       float64
		readOnce    bool // one reading succeeds, but still shows no cost
		wantStopped bool
	}{
		{"no limit", 0, false, false},
		{"never read", 3, false, true},
		{"read before the cost shows up", 3, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeColab(t)
			now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
			b := startBroker(t, f, func(cfg *Config) {
				cfg.Limit = c.limit
				cfg.Now = func() time.Time { return now }
			})
			f.onStart = func() { f.meterDown = !c.readOnce }
			b.startRuntime("a")
			f.meterDown = true
			now = now.Add(4 * time.Minute)
			b.enforceOnce(t.Context())
			if len(f.runtimes) != 2 {
				t.Fatal("stopped too early")
			}
			now = now.Add(time.Minute)
			b.enforceOnce(t.Context())
			if stopped := len(f.runtimes) == 1; stopped != c.wantStopped {
				t.Fatalf("runtimes %v", f.runtimes)
			}
		})
	}
}

// A runtime that really is free keeps running.
func TestFreeRuntimeKeepsRunning(t *testing.T) {
	f := newFakeColab(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b := startBroker(t, f, func(c *Config) {
		c.Limit = 3
		c.Now = func() time.Time { return now }
	})
	b.startRuntime("a")
	for range 60 {
		now = now.Add(time.Minute)
		b.enforceOnce(t.Context())
	}
	if len(f.runtimes) != 2 || b.Status().UnitsUsed != 0 {
		t.Fatalf("runtimes %v, used %v", f.runtimes, b.Status().UnitsUsed)
	}
}

// The host starts a runtime before the share's new one shows up in the rate. The
// later rise must not be taken for the host's.
func TestHostChangeBeforeTheCostShowsUp(t *testing.T) {
	start := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	host, both, share := []string{"h1"}, []string{"h1", "h2"}, []string{"g1"}
	var m spending
	m.observe(at(0), nil, host, 5, 100)
	m.UnpricedSince = at(0)
	m.observe(at(0), share, host, 5, 100)
	m.observe(at(1), share, both, 10, 100)
	m.observe(at(2), share, both, 16, 100)
	if m.Rate < 6 {
		t.Fatalf("the share pays %v/hr for a runtime that costs 6", m.Rate)
	}

	// Once the cost is known, the host's changes are the host's.
	m = spending{}
	m.observe(at(0), nil, host, 5, 100)
	m.UnpricedSince = at(0)
	m.observe(at(0), share, host, 11, 100)
	m.observe(at(1), share, both, 16, 100)
	if m.Rate != 6 {
		t.Fatalf("the share pays %v/hr, want 6", m.Rate)
	}
}
