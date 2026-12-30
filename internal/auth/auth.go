package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Microck/colab-share/internal/state"
)

const (
	ColabScope          = "https://www.googleapis.com/auth/colaboratory"
	DefaultAuthURI      = "https://accounts.google.com/o/oauth2/auth"
	DefaultTokenURI     = "https://oauth2.googleapis.com/token"
	DefaultTokenInfoURI = "https://oauth2.googleapis.com/tokeninfo"
	DefaultCCUInfoURI   = "https://colab.research.google.com/tun/m/ccu-info"
	RemoteRedirectURI   = "https://sdk.cloud.google.com/applicationdefaultauthcode.html"
)

// DefaultScopes matches google-colab-cli's runtime scopes while intentionally
// omitting Google Drive (drive.file) so guests cannot mount the host's Drive
// unless the host explicitly passes --allow-drive.
var DefaultScopes = []string{
	"openid",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/cloud-platform",
	ColabScope,
}

const DriveFileScope = "https://www.googleapis.com/auth/drive.file"

// Endpoints overrides Google OAuth/Colab URLs for local integration testing.
type Endpoints struct {
	AuthURI      string
	TokenURI     string
	TokenInfoURI string
	CCUInfoURI   string
}

func (e Endpoints) resolved() Endpoints {
	if e.AuthURI == "" {
		e.AuthURI = DefaultAuthURI
	}
	if e.TokenURI == "" {
		e.TokenURI = DefaultTokenURI
	}
	if e.TokenInfoURI == "" {
		e.TokenInfoURI = DefaultTokenInfoURI
	}
	if e.CCUInfoURI == "" {
		e.CCUInfoURI = DefaultCCUInfoURI
	}
	return e
}

// FlowSession holds the PKCE verifier and authorization URL for one interactive
// remote copy-paste OAuth2 login.
type FlowSession struct {
	AuthURL      string
	CodeVerifier string
	Scopes       []string
	ClientID     string
	ClientSecret string
	Endpoints    Endpoints
}

// TokenResponse represents the subset of Google's OAuth2 token response needed
// for storing refresh tokens and minting short-lived access tokens.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	TokenType    string `json:"token_type"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// TokenInfo represents Google's oauth2/tokeninfo metadata.
type TokenInfo struct {
	Email     string `json:"email"`
	Scope     string `json:"scope"`
	ExpiresIn string `json:"expires_in"`
	Audience  string `json:"aud"`
}

// CCUInfo mirrors the JSON returned by colab.research.google.com/tun/m/ccu-info.
type CCUInfo struct {
	CurrentBalance        float64  `json:"currentBalance"`
	ConsumptionRateHourly float64  `json:"consumptionRateHourly"`
	AssignmentsCount      int      `json:"assignmentsCount"`
	EligibleGpus          []string `json:"eligibleGpus,omitempty"`
	IneligibleGpus        []string `json:"ineligibleGpus,omitempty"`
	FreeCcuQuotaInfo      any      `json:"freeCcuQuotaInfo,omitempty"`
}

// StartRemoteFlow builds a PKCE-protected Google OAuth2 authorization URL using
// the remote copy-paste redirect URI.
func StartRemoteFlow(allowDrive bool, ep Endpoints) (*FlowSession, error) {
	ep = ep.resolved()
	// The copy-paste redirect belongs to the installed Colab CLI client.
	path := os.Getenv("COLAB_SHARE_OAUTH_CONFIG")
	if path == "" {
		path = installedClientConfig()
	}
	if path == "" {
		return nil, errors.New("could not find Google's Colab CLI, which a new login needs; install it with 'pip install google-colab-cli', or if you already have it, set COLAB_SHARE_OAUTH_CONFIG to the oauth_config.json in its colab_cli package")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var config struct {
		Installed struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"installed"`
	}
	if json.Unmarshal(raw, &config) != nil || config.Installed.ClientID == "" || config.Installed.ClientSecret == "" {
		return nil, errors.New("expected an installed OAuth client in COLAB_SHARE_OAUTH_CONFIG")
	}
	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, err
	}

	scopes := make([]string, len(DefaultScopes))
	copy(scopes, DefaultScopes)
	if allowDrive {
		scopes = append(scopes, DriveFileScope)
	}

	q := url.Values{}
	q.Set("client_id", config.Installed.ClientID)
	q.Set("redirect_uri", RemoteRedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	q.Set("token_usage", "remote")
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")

	return &FlowSession{
		AuthURL:      ep.AuthURI + "?" + q.Encode(),
		CodeVerifier: verifier,
		Scopes:       scopes,
		ClientID:     config.Installed.ClientID,
		ClientSecret: config.Installed.ClientSecret,
		Endpoints:    ep,
	}, nil
}

// installedClientConfig finds the client config inside the installed Colab CLI.
// pip, pipx and uv all put the command next to the packages it uses. A pyenv-style
// shim doesn't, so those need COLAB_SHARE_OAUTH_CONFIG.
func installedClientConfig() string {
	command, err := exec.LookPath("colab")
	if err != nil {
		return ""
	}
	if command, err = filepath.EvalSymlinks(command); err != nil {
		return ""
	}
	// Match inside the root only, because its own path may contain brackets.
	root := filepath.Dir(filepath.Dir(command))
	for _, packages := range []string{"lib/python*/site-packages", "lib/python*/dist-packages", "Lib/site-packages", "site-packages"} {
		found, _ := fs.Glob(os.DirFS(root), packages+"/colab_cli/oauth_config.json")
		if len(found) > 0 {
			return filepath.Join(root, filepath.FromSlash(found[len(found)-1]))
		}
	}
	return ""
}

// ExchangeCode swaps a pasted Google authorization code for a HostAuth record
// and verifies the signed-in Google email via tokeninfo.
func (f *FlowSession) ExchangeCode(ctx context.Context, code string) (*state.HostAuth, *TokenResponse, error) {
	cleanCode := strings.TrimSpace(code)
	if cleanCode == "" {
		return nil, nil, errors.New("authorization code is empty")
	}

	form := url.Values{}
	form.Set("code", cleanCode)
	form.Set("client_id", f.ClientID)
	form.Set("client_secret", f.ClientSecret)
	form.Set("redirect_uri", RemoteRedirectURI)
	form.Set("grant_type", "authorization_code")
	if f.CodeVerifier != "" {
		form.Set("code_verifier", f.CodeVerifier)
	}

	tok, err := postTokenForm(ctx, f.Endpoints.TokenURI, form)
	if err != nil {
		return nil, nil, err
	}
	if tok.RefreshToken == "" {
		return nil, nil, errors.New("google did not return a refresh_token; re-run auth and approve consent")
	}

	grantedScopes := f.Scopes
	if strings.TrimSpace(tok.Scope) != "" {
		grantedScopes = strings.Fields(tok.Scope)
	}

	email, grantedScopes := tokenIdentity(ctx, tok.AccessToken, f.Endpoints.TokenInfoURI, grantedScopes)
	if err := checkScopes(grantedScopes, slices.Contains(f.Scopes, DriveFileScope)); err != nil {
		return nil, nil, err
	}

	hostAuth := &state.HostAuth{
		ClientID:     f.ClientID,
		ClientSecret: f.ClientSecret,
		RefreshToken: tok.RefreshToken,
		TokenURI:     f.Endpoints.TokenURI,
		Scopes:       grantedScopes,
		Email:        email,
		Source:       "oauth2",
		UpdatedAt:    time.Now().UTC(),
	}
	return hostAuth, tok, nil
}

// RefreshAccessToken mints a fresh short-lived Google OAuth2 access token using
// the host's stored refresh credentials.
func RefreshAccessToken(ctx context.Context, creds *state.HostAuth) (*TokenResponse, error) {
	if creds == nil || creds.RefreshToken == "" {
		return nil, errors.New("missing refresh_token in host credentials")
	}
	tokenURI := creds.TokenURI
	if tokenURI == "" {
		tokenURI = DefaultTokenURI
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", creds.ClientID)
	form.Set("client_secret", creds.ClientSecret)
	form.Set("refresh_token", creds.RefreshToken)

	return postTokenForm(ctx, tokenURI, form)
}

// FetchTokenInfo resolves the email, scopes, and expiry for an access token.
func FetchTokenInfo(ctx context.Context, accessToken string, tokenInfoURI string) (*TokenInfo, error) {
	if tokenInfoURI == "" {
		tokenInfoURI = DefaultTokenInfoURI
	}
	u := tokenInfoURI + "?access_token=" + url.QueryEscape(accessToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch tokeninfo: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tokeninfo returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var info TokenInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("parse tokeninfo: %w", err)
	}
	return &info, nil
}

// FetchCCUInfo queries Google Colab's account compute-unit balance endpoint
// using a short-lived Bearer access token.
func FetchCCUInfo(ctx context.Context, accessToken string, ccuInfoURI string) (*CCUInfo, error) {
	if ccuInfoURI == "" {
		ccuInfoURI = DefaultCCUInfoURI
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ccuInfoURI+"?authuser=0", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Colab-Client-Agent", "colab-cli")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch colab ccu-info: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("colab ccu-info returned HTTP %d", resp.StatusCode)
	}

	// Colab tunnel API responses include Google's standard XSSI prefix.
	text := strings.TrimPrefix(string(body), ")]}'\n")
	var info CCUInfo
	if err := json.Unmarshal([]byte(text), &info); err != nil {
		return nil, fmt.Errorf("parse colab ccu-info: %w", err)
	}
	return &info, nil
}

// ImportAuthorizedUserFile reads an authorized_user JSON file (such as gcloud
// application_default_credentials.json or legacy colab-cli token.json), verifies
// it can refresh an access token, and returns a normalized HostAuth.
func ImportAuthorizedUserFile(ctx context.Context, path string, source string, allowDrive bool, ep Endpoints) (*state.HostAuth, *TokenResponse, error) {
	ep = ep.resolved()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read credentials file %q: %w", path, err)
	}
	var raw struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RefreshToken string `json:"refresh_token"`
		TokenURI     string `json:"token_uri"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("parse credentials file %q: %w", path, err)
	}
	if raw.RefreshToken == "" || raw.ClientID == "" {
		return nil, nil, fmt.Errorf("credentials file %q must contain client_id and refresh_token", path)
	}
	if raw.TokenURI != "" && raw.TokenURI != ep.TokenURI {
		return nil, nil, errors.New("unexpected OAuth token endpoint in credentials file")
	}

	hostAuth := &state.HostAuth{
		ClientID:     raw.ClientID,
		ClientSecret: raw.ClientSecret,
		RefreshToken: raw.RefreshToken,
		TokenURI:     ep.TokenURI,
		Source:       source,
		UpdatedAt:    time.Now().UTC(),
	}

	tok, err := RefreshAccessToken(ctx, hostAuth)
	if err != nil {
		return nil, nil, fmt.Errorf("verify imported credentials: %w", err)
	}
	hostAuth.Email, hostAuth.Scopes = tokenIdentity(ctx, tok.AccessToken, ep.TokenInfoURI, strings.Fields(tok.Scope))
	if err := checkScopes(hostAuth.Scopes, allowDrive); err != nil {
		return nil, nil, err
	}
	return hostAuth, tok, nil
}

func tokenIdentity(ctx context.Context, token, endpoint string, scopes []string) (string, []string) {
	info, err := FetchTokenInfo(ctx, token, endpoint)
	if err != nil {
		return "", scopes
	}
	if info.Scope != "" {
		scopes = strings.Fields(info.Scope)
	}
	return info.Email, scopes
}

func checkScopes(scopes []string, allowDrive bool) error {
	if !slices.Contains(scopes, ColabScope) {
		return errors.New("could not verify the required colaboratory scope")
	}
	for _, scope := range scopes {
		if !allowDrive && strings.HasPrefix(scope, "https://www.googleapis.com/auth/drive") {
			return errors.New("credentials grant Google Drive access. Use narrower credentials or explicitly pass --allow-drive")
		}
	}
	return nil
}

// DefaultADCPath returns the standard Google Cloud ADC file path on this host.
func DefaultADCPath() string {
	if env := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")); env != "" {
		return env
	}
	if xdg := strings.TrimSpace(os.Getenv("CLOUDSDK_CONFIG")); xdg != "" {
		return filepath.Join(xdg, "application_default_credentials.json")
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "gcloud", "application_default_credentials.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
}

// LegacyColabTokenPath returns the legacy plaintext token path used by older
// google-colab-cli releases.
func LegacyColabTokenPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "colab-cli", "token.json")
}

func postTokenForm(ctx context.Context, tokenURI string, form url.Values) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request google oauth token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read google oauth response: %w", err)
	}

	var tok TokenResponse
	_ = json.Unmarshal(body, &tok)
	if resp.StatusCode != http.StatusOK {
		detail := tok.ErrorDesc
		if detail == "" {
			detail = tok.Error
		}
		if detail == "" {
			detail = strings.TrimSpace(string(body))
		}
		return nil, fmt.Errorf("oauth token endpoint HTTP %d: %s", resp.StatusCode, detail)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("oauth token endpoint returned empty access_token")
	}
	return &tok, nil
}

func generatePKCE() (verifier string, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}
