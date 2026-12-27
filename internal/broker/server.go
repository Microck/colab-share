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
	// Refresh cached access tokens 5 minutes before expiry so short-lived CLI
	// commands never receive a token about to expire mid-request.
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
	PolicyPath   string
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
	MintCount           int64      `json:"mint_count"`
	RefreshCount        int64      `json:"refresh_count"`
	TokenExpiresAt      *time.Time `json:"token_expires_at,omitempty"`
	LastMintAt          *time.Time `json:"last_mint_at,omitempty"`
	Scopes              []string   `json:"scopes,omitempty"`
}

// TokenPayload is returned by POST /token on the private guest network.
// It satisfies RFC 6749 so google-auth's Credentials.refresh() works unmodified,
// while also including an explicit RFC3339 expiry timestamp for BrokerKeyring.
type TokenPayload struct {
	AccessToken string   `json:"access_token"`
	ExpiresIn   int      `json:"expires_in"`
	TokenType   string   `json:"token_type"`
	Scope       string   `json:"scope,omitempty"`
	Expiry      string   `json:"expiry"`
	Scopes      []string `json:"scopes,omitempty"`
}

// Server caches short-lived Google access tokens in memory and enforces host
// pause and TTL controls. The host's refresh_token never leaves this process.
type Server struct {
	cfg    Config
	client *http.Client
	nowFn  func() time.Time

	mu sync.Mutex
	accessPolicy
	cachedToken  string
	cachedExpiry time.Time
	cachedScope  string
	mintCount    int64
	refreshCount int64
	lastMintAt   *time.Time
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
	policy := accessPolicy{ExpiresAt: cfg.ExpiresAt}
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
	return &Server{cfg: cfg, client: client, nowFn: nowFn, accessPolicy: policy}, nil
}

// Keep the absolute deadline across broker restarts, including an explicit clear.
type accessPolicy struct {
	Paused    bool       `json:"paused"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Server) updatePolicy(w http.ResponseWriter, change func(*accessPolicy)) {
	s.mu.Lock()
	next := s.accessPolicy
	change(&next)
	if path := s.cfg.PolicyPath; path != "" {
		raw, err := json.Marshal(next)
		if err == nil {
			err = os.WriteFile(path+".tmp", raw, 0600)
		}
		if err == nil {
			err = os.Rename(path+".tmp", path)
		}
		if err != nil {
			s.mu.Unlock()
			writeOAuthError(w, 500, "server_error", "cannot persist access policy")
			return
		}
	}
	s.accessPolicy = next
	if next.Paused {
		s.cachedToken = ""
		s.cachedExpiry = time.Time{}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, s.Status())
}

// GuestHandler serves the sandbox container on the internal Docker network.
func (s *Server) GuestHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/token", s.handleToken)
	return mux
}

// AdminHandler serves the host CLI on 127.0.0.1 only.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleAdminStatus)
	mux.HandleFunc("/pause", s.handleAdminPauseResume)
	mux.HandleFunc("/resume", s.handleAdminPauseResume)
	mux.HandleFunc("/ttl", s.handleAdminTTL)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "use POST /token")
		return
	}

	if !s.authorizeGuest(r) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid broker token")
		return
	}

	payload, statusCode, errCode, errDesc := s.mintAccessToken(r.Context())
	if statusCode != http.StatusOK {
		writeOAuthError(w, statusCode, errCode, errDesc)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) authorizeGuest(r *http.Request) bool {
	if bearer := extractBearer(r.Header.Get("Authorization")); bearer != "" {
		return constantTimeEqual(bearer, s.cfg.BrokerSecret)
	}
	// google-auth sends refresh_token in the x-www-form-urlencoded body when
	// refreshing credentials against creds.token_uri.
	if err := r.ParseForm(); err == nil {
		if tok := r.PostForm.Get("refresh_token"); tok != "" {
			return constantTimeEqual(tok, s.cfg.BrokerSecret)
		}
	}
	return false
}

func (s *Server) mintAccessToken(ctx context.Context) (*TokenPayload, int, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().UTC()
	if s.Paused {
		return nil, http.StatusForbidden, "access_denied", "share is paused by host"
	}
	if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
		return nil, http.StatusForbidden, "access_denied", "share TTL has expired"
	}

	if s.cachedToken == "" || !now.Add(refreshSkew).Before(s.cachedExpiry) {
		tok, exp, scope, err := s.refreshUpstream(ctx, now)
		if err != nil {
			return nil, http.StatusBadGateway, "upstream_error", err.Error()
		}
		s.cachedToken = tok
		s.cachedExpiry = exp
		if scope != "" {
			s.cachedScope = scope
		}
		s.refreshCount++
		now = s.nowFn().UTC()
		if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
			return nil, http.StatusForbidden, "access_denied", "share TTL has expired"
		}
	}

	// Never advertise a token expiry beyond the share's own TTL.
	effectiveExpiry := s.cachedExpiry
	if s.ExpiresAt != nil && s.ExpiresAt.Before(effectiveExpiry) {
		effectiveExpiry = *s.ExpiresAt
	}
	expiresIn := int(effectiveExpiry.Sub(now).Seconds())
	if expiresIn < 1 {
		expiresIn = 1
	}

	s.mintCount++
	t := now
	s.lastMintAt = &t

	scopes := s.cfg.Auth.Scopes
	scopeStr := s.cachedScope
	if scopeStr == "" && len(scopes) > 0 {
		scopeStr = strings.Join(scopes, " ")
	}
	if len(scopes) == 0 && scopeStr != "" {
		scopes = strings.Fields(scopeStr)
	}

	return &TokenPayload{
		AccessToken: s.cachedToken,
		ExpiresIn:   expiresIn,
		TokenType:   "Bearer",
		Scope:       scopeStr,
		Expiry:      effectiveExpiry.UTC().Format(time.RFC3339),
		Scopes:      scopes,
	}, http.StatusOK, "", ""
}

func (s *Server) refreshUpstream(ctx context.Context, now time.Time) (string, time.Time, string, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", s.cfg.Auth.ClientID)
	form.Set("client_secret", s.cfg.Auth.ClientSecret)
	form.Set("refresh_token", s.cfg.Auth.RefreshToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Auth.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("build upstream refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("upstream oauth request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("read upstream oauth response: %w", err)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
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
		return "", time.Time{}, "", fmt.Errorf("google oauth refresh failed: %s", detail)
	}
	if parsed.AccessToken == "" {
		return "", time.Time{}, "", errors.New("google oauth returned empty access_token")
	}
	if parsed.ExpiresIn <= 0 {
		parsed.ExpiresIn = 3600
	}
	return parsed.AccessToken, now.Add(time.Duration(parsed.ExpiresIn) * time.Second), parsed.Scope, nil
}

func (s *Server) authorizeAdmin(r *http.Request) bool {
	return constantTimeEqual(extractBearer(r.Header.Get("Authorization")), s.cfg.AdminSecret)
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAdmin(r) {
		writeOAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Server) handleAdminPauseResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	if !s.authorizeAdmin(r) {
		writeOAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
		return
	}
	s.updatePolicy(w, func(p *accessPolicy) { p.Paused = r.URL.Path == "/pause" })
}

func (s *Server) handleAdminTTL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	if !s.authorizeAdmin(r) {
		writeOAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid admin token")
		return
	}
	var body struct {
		TTLSeconds int64 `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid json body")
		return
	}
	s.updatePolicy(w, func(p *accessPolicy) {
		p.ExpiresAt = nil
		if body.TTLSeconds > 0 {
			t := s.nowFn().UTC().Add(time.Duration(body.TTLSeconds) * time.Second)
			p.ExpiresAt = &t
		}
	})
}

// Status returns a snapshot of broker state without any secret fields.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().UTC()
	st := Status{
		Email:        s.cfg.Auth.Email,
		Paused:       s.Paused,
		MintCount:    s.mintCount,
		RefreshCount: s.refreshCount,
		Scopes:       s.cfg.Auth.Scopes,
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
	if !s.cachedExpiry.IsZero() && s.cachedToken != "" {
		exp := s.cachedExpiry
		st.TokenExpiresAt = &exp
	}
	if s.lastMintAt != nil {
		t := *s.lastMintAt
		st.LastMintAt = &t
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

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
