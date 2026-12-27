package broker

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// Refresh cached access tokens 5 minutes before expiry so a slow Colab
	// request never carries a token about to expire.
	refreshSkew = 5 * time.Minute

	defaultTokenURI = "https://oauth2.googleapis.com/token"
)

// AuthConfig mirrors state.HostAuth without importing outer packages so the
// broker binary compiles with Go's standard library alone.
type AuthConfig struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RefreshToken string   `json:"refresh_token"`
	TokenURI     string   `json:"token_uri"`
	Scopes       []string `json:"scopes,omitempty"`
	Email        string   `json:"email,omitempty"`
}

// Config configures one isolated broker server instance.
type Config struct {
	Auth         AuthConfig
	BrokerSecret string
	AdminSecret  string
	ExpiresAt    *time.Time
	Limit        float64 // compute units, 0 for no limit
	PolicyPath   string
	ColabURL     string // defaults to Colab's own site
	HTTPClient   *http.Client
	Now          func() time.Time
}

// Status is returned by GET /status on the loopback-only admin listener.
type Status struct {
	Email               string     `json:"email,omitempty"`
	Paused              bool       `json:"paused"`
	Expired             bool       `json:"expired"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	TTLRemainingSeconds int64      `json:"ttl_remaining_seconds,omitempty"`
	RequestCount        int64      `json:"request_count"`
	RefreshCount        int64      `json:"refresh_count"`
	LastRequestAt       *time.Time `json:"last_request_at,omitempty"`
	Scopes              []string   `json:"scopes,omitempty"`
	UnitLimit           float64    `json:"unit_limit,omitempty"`
	UnitsUsed           float64    `json:"units_used"`
	UnitsPerHour        float64    `json:"units_per_hour"`
}

// Server makes Colab calls for one share and enforces the host's pause and TTL
// controls. Neither the refresh token nor any access token leaves this process.
type Server struct {
	cfg         Config
	client      *http.Client
	colabClient *http.Client
	nowFn       func() time.Time

	// inflight is read-held during guest calls and write-held by release.
	// allocating covers starting a runtime and reading the meter.
	// Take them in this order, before mu.
	inflight   sync.RWMutex
	allocating sync.Mutex
	wake       chan struct{}

	mu sync.Mutex
	accessPolicy
	cachedToken   string
	cachedExpiry  time.Time
	requestCount  int64
	refreshCount  int64
	lastRequestAt *time.Time
}

// LoadAuthFile reads a host auth JSON file mounted read-only into the broker.
func LoadAuthFile(path string) (*AuthConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read broker auth file: %w", err)
	}
	var cfg AuthConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse broker auth file: %w", err)
	}
	if cfg.RefreshToken == "" || cfg.ClientID == "" {
		return nil, errors.New("broker auth file missing client_id or refresh_token")
	}
	if cfg.TokenURI == "" {
		cfg.TokenURI = defaultTokenURI
	}
	return &cfg, nil
}

// New creates a broker Server. Callers expose GuestHandler on the private
// Docker network and AdminHandler strictly on host loopback.
func New(cfg Config) (*Server, error) {
	if cfg.Auth.RefreshToken == "" || cfg.Auth.ClientID == "" {
		return nil, errors.New("broker requires client_id and refresh_token")
	}
	if cfg.Auth.TokenURI == "" {
		cfg.Auth.TokenURI = defaultTokenURI
	}
	if cfg.BrokerSecret == "" || cfg.AdminSecret == "" {
		return nil, errors.New("broker requires non-empty broker and admin secrets")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.ColabURL == "" {
		cfg.ColabURL = defaultColabURL
	}
	// Never follow a redirect with the host's token attached.
	colabClient := &http.Client{
		Transport:     client.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	policy := accessPolicy{ExpiresAt: cfg.ExpiresAt, spending: spending{Limit: cfg.Limit}}
	if cfg.PolicyPath != "" {
		raw, err := os.ReadFile(cfg.PolicyPath)
		if err == nil {
			if err := json.Unmarshal(raw, &policy); err != nil {
				return nil, fmt.Errorf("read access policy: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return &Server{cfg: cfg, client: client, colabClient: colabClient, nowFn: nowFn, wake: make(chan struct{}, 1), accessPolicy: policy}, nil
}

// Keep the absolute deadline across broker restarts, including an explicit clear.
// Runtimes and Started also survive restarts so the share can still stop them.
type accessPolicy struct {
	Paused    bool       `json:"paused"`
	ExpiresAt *time.Time `json:"expires_at"`
	Runtimes  []string   `json:"runtimes,omitempty"`
	Pending   []string   `json:"pending,omitempty"` // notebooks seen unassigned

	// Notebooks sent to Colab for a runtime with no clear answer yet, and when.
	Started map[string]time.Time `json:"started,omitempty"`
	spending
}

// changePolicy applies a change only after saving it. The callback must replace
// slices instead of editing them, because the copy shares their storage.
func (s *Server) changePolicy(change func(*accessPolicy)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.accessPolicy
	change(&next)
	if err := s.savePolicy(next); err != nil {
		return err
	}
	s.accessPolicy = next
	return nil
}

func (s *Server) savePolicy(policy accessPolicy) error {
	path := s.cfg.PolicyPath
	if path == "" {
		return nil
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Server) updatePolicy(w http.ResponseWriter, change func(*accessPolicy)) {
	if err := s.changePolicy(change); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "cannot persist access policy")
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

// GuestHandler serves the sandbox container on the internal Docker network. It
// lists every Colab call a guest may make. All other paths are refused, which
// includes sharing the host's Drive or Google login with a runtime.
func (s *Server) GuestHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("GET /share", s.handlePageStatus)
	mux.HandleFunc("GET /tun/m/ccu-info", s.guest(s.handleUsage))
	mux.HandleFunc("GET /tun/m/assignments", s.guest(s.handleAssignments))
	mux.HandleFunc("GET /tun/m/assign", s.guest(s.handleAssign))
	mux.HandleFunc("POST /tun/m/assign", s.guest(s.handleAssign))
	mux.HandleFunc("GET /tun/m/unassign/{endpoint}", s.guest(s.handleUnassign))
	mux.HandleFunc("POST /tun/m/unassign/{endpoint}", s.guest(s.handleUnassign))
	// No denied header here. The CLI reports these itself and, for a Drive
	// request, also has to tell the runtime to stop waiting.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "access_denied", "colab-share does not allow this request")
	})
	return mux
}

// AdminHandler serves the host CLI on 127.0.0.1 only.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", s.admin(s.handleAdminStatus))
	mux.HandleFunc("POST /pause", s.admin(s.handleAdminPauseResume))
	mux.HandleFunc("POST /resume", s.admin(s.handleAdminPauseResume))
	mux.HandleFunc("POST /ttl", s.admin(s.handleAdminTTL))
	mux.HandleFunc("POST /limit", s.admin(s.handleAdminLimit))
	mux.HandleFunc("POST /release", s.admin(s.handleAdminRelease))
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// accessToken returns a cached Google token, refreshing it when it is close to
// expiry. Pause and TTL are checked by the caller, because the host can still
// stop runtimes on a paused or expired share.
func (s *Server) accessToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().UTC()
	if s.cachedToken == "" || !now.Add(refreshSkew).Before(s.cachedExpiry) {
		token, expiry, err := s.refreshUpstream(ctx, now)
		if err != nil {
			return "", err
		}
		s.cachedToken, s.cachedExpiry = token, expiry
		s.refreshCount++
	}
	return s.cachedToken, nil
}

func (s *Server) refreshUpstream(ctx context.Context, now time.Time) (string, time.Time, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", s.cfg.Auth.ClientID)
	form.Set("client_secret", s.cfg.Auth.ClientSecret)
	form.Set("refresh_token", s.cfg.Auth.RefreshToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Auth.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("build upstream refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("upstream oauth request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read upstream oauth response: %w", err)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &parsed)

	if resp.StatusCode != http.StatusOK {
		detail := parsed.ErrorDesc
		if detail == "" {
			detail = parsed.Error
		}
		if detail == "" {
			detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return "", time.Time{}, fmt.Errorf("google oauth refresh failed: %s", detail)
	}
	if parsed.AccessToken == "" {
		return "", time.Time{}, errors.New("google oauth returned empty access_token")
	}
	if parsed.ExpiresIn <= 0 {
		parsed.ExpiresIn = 3600
	}
	return parsed.AccessToken, now.Add(time.Duration(parsed.ExpiresIn) * time.Second), nil
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !constantTimeEqual(extractBearer(r.Header.Get("Authorization")), s.cfg.AdminSecret) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Server) handleAdminPauseResume(w http.ResponseWriter, r *http.Request) {
	s.updatePolicy(w, func(p *accessPolicy) { p.Paused = r.URL.Path == "/pause" })
}

func (s *Server) handleAdminTTL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TTLSeconds int64 `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid json body")
		return
	}
	s.updatePolicy(w, func(p *accessPolicy) {
		p.ExpiresAt = nil
		if body.TTLSeconds > 0 {
			t := s.nowFn().UTC().Add(time.Duration(body.TTLSeconds) * time.Second)
			p.ExpiresAt = &t
		}
	})
	s.recheck()
}

// Status returns a snapshot of broker state without any secret fields.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().UTC()
	st := Status{
		Email:        s.cfg.Auth.Email,
		Paused:       s.Paused,
		RequestCount: s.requestCount,
		RefreshCount: s.refreshCount,
		Scopes:       s.cfg.Auth.Scopes,
		UnitLimit:    s.Limit,
		UnitsUsed:    s.Used,
		UnitsPerHour: s.Rate,
	}
	if s.ExpiresAt != nil {
		exp := *s.ExpiresAt
		st.ExpiresAt = &exp
		if !now.Before(exp) {
			st.Expired = true
		} else {
			st.TTLRemainingSeconds = int64(exp.Sub(now).Seconds())
		}
	}
	if s.lastRequestAt != nil {
		t := *s.lastRequestAt
		st.LastRequestAt = &t
	}
	return st
}

func extractBearer(header string) string {
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
