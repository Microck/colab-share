package broker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrokerCachingRefreshPauseAndTTL(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("refresh_token") != "real-host-refresh-token" {
			http.Error(w, "bad refresh token", http.StatusUnauthorized)
			return
		}
		n := upstreamCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("ya29.minted-%d", n),
			"expires_in":   3600,
			"token_type":   "Bearer",
			"scope":        "openid https://www.googleapis.com/auth/colaboratory",
		})
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	exp := now.Add(2 * time.Hour)

	srv, err := New(Config{
		Auth: AuthConfig{
			ClientID:     "cid",
			ClientSecret: "csec",
			RefreshToken: "real-host-refresh-token",
			TokenURI:     upstream.URL,
			Email:        "host@example.com",
		},
		BrokerSecret: "guest-secret",
		AdminSecret:  "admin-secret",
		ExpiresAt:    &exp,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}

	guestSrv := httptest.NewServer(srv.GuestHandler())
	defer guestSrv.Close()
	adminSrv := httptest.NewServer(srv.AdminHandler())
	defer adminSrv.Close()

	// 1. Unauthorized guest request must fail.
	resp, err := http.Post(guestSrv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("refresh_token=wrong"))
	if err != nil {
		t.Fatalf("unauthorized post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Authorized Bearer request mints token and NEVER leaks refresh_token.
	mint := func(useForm bool) (*TokenPayload, int) {
		var req *http.Request
		if useForm {
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"guest-secret"}}
			req, _ = http.NewRequest(http.MethodPost, guestSrv.URL+"/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req, _ = http.NewRequest(http.MethodPost, guestSrv.URL+"/token", nil)
			req.Header.Set("Authorization", "Bearer guest-secret")
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mint request: %v", err)
		}
		defer r.Body.Close()
		var p TokenPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		return &p, r.StatusCode
	}

	p1, code := mint(false)
	if code != http.StatusOK || p1.AccessToken != "ya29.minted-1" {
		t.Fatalf("first mint failed: code=%d payload=%+v", code, p1)
	}

	// 3. Second request via google-auth form refresh_token hits cache (no extra upstream call).
	p2, code := mint(true)
	if code != http.StatusOK || p2.AccessToken != "ya29.minted-1" {
		t.Fatalf("cached mint failed: code=%d payload=%+v", code, p2)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream refresh, got %d", upstreamCalls.Load())
	}

	// 4. Advance clock past 55m skew -> triggers second upstream refresh.
	now = now.Add(56 * time.Minute)
	p3, code := mint(false)
	if code != http.StatusOK || p3.AccessToken != "ya29.minted-2" {
		t.Fatalf("refreshed mint failed: code=%d payload=%+v", code, p3)
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("expected 2 upstream refreshes, got %d", upstreamCalls.Load())
	}

	// 5. Host pauses share via admin endpoint -> guest immediately gets 403.
	pauseReq, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/pause", nil)
	pauseReq.Header.Set("Authorization", "Bearer admin-secret")
	pr, err := http.DefaultClient.Do(pauseReq)
	if err != nil {
		t.Fatalf("pause request: %v", err)
	}
	pr.Body.Close()
	if pr.StatusCode != http.StatusOK {
		t.Fatalf("pause returned %d", pr.StatusCode)
	}

	_, code = mint(false)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 while paused, got %d", code)
	}

	// 6. Resume works until TTL expiry.
	resumeReq, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/resume", nil)
	resumeReq.Header.Set("Authorization", "Bearer admin-secret")
	rr, _ := http.DefaultClient.Do(resumeReq)
	rr.Body.Close()

	_, code = mint(false)
	if code != http.StatusOK {
		t.Fatalf("expected 200 after resume, got %d", code)
	}

	// 7. Advance past TTL -> guest gets 403.
	now = exp.Add(time.Second)
	_, code = mint(false)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 after TTL expiry, got %d", code)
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
