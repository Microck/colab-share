package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Transport identifies how guests reach the sandbox SSH daemon.
type Transport string

const (
	TransportAuto          Transport = "auto"
	TransportSSH           Transport = "ssh"
	TransportTailscale     Transport = "tailscale"
	TransportBoth          Transport = "both"
	TransportTailscaleNode Transport = "tailscale-node"
	TransportWeb           Transport = "web"
)

// Endpoint describes one concrete host:port route into a share's sandbox.
type Endpoint struct {
	Kind string `json:"kind"` // tailscale-node | tailscale | ssh-public | ssh-lan | web
	Host string `json:"host"`
	Port int    `json:"port"`
}

// HostAuth holds the host's Google OAuth2 refresh credentials. This file lives
// strictly on the host (0600) and is mounted read-only ONLY into the broker
// container, never into the guest sandbox.
type HostAuth struct {
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	RefreshToken string    `json:"refresh_token"`
	TokenURI     string    `json:"token_uri"`
	Scopes       []string  `json:"scopes,omitempty"`
	Email        string    `json:"email,omitempty"`
	Source       string    `json:"source,omitempty"` // oauth2 | adc | file
	UpdatedAt    time.Time `json:"updated_at"`
}

// Share captures all durable metadata for one hosted Colab sandbox share.
type Share struct {
	Runtime         string     `json:"runtime"`
	Name            string     `json:"name"`
	CreatedAt       time.Time  `json:"created_at"`
	Transport       Transport  `json:"transport"`
	BindIP          string     `json:"bind_ip,omitempty"`
	Port            int        `json:"port,omitempty"`
	AdminPort       int        `json:"admin_port"`
	AdminSecret     string     `json:"admin_secret"`
	BrokerSecret    string     `json:"broker_secret"`
	TTLSeconds      int64      `json:"ttl_seconds,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	UnitLimit       float64    `json:"unit_limit,omitempty"`
	Memory          string     `json:"memory"`
	CPUs            string     `json:"cpus"`
	HostPublicKey   string     `json:"host_public_key"`
	HostFingerprint string     `json:"host_fingerprint"`
	// EphemeralKeySeed holds the 32-byte Ed25519 seed (hex) when colab-share
	// auto-generated an ephemeral guest keypair for frictionless invites.
	EphemeralKeySeed        string     `json:"ephemeral_key_seed,omitempty"`
	EphemeralKeyFingerprint string     `json:"ephemeral_key_fingerprint,omitempty"`
	Endpoints               []Endpoint `json:"endpoints"`
	TSHostname              string     `json:"ts_hostname,omitempty"`
	TSNodeDNS               string     `json:"ts_node_dns,omitempty"`
	TSNodeIP                string     `json:"ts_node_ip,omitempty"`
	NetworkName             string     `json:"network_name"`
	BrokerContainer         string     `json:"broker_container"`
	SandboxContainer        string     `json:"sandbox_container"`
	TSContainer             string     `json:"ts_container,omitempty"`
	WebContainer            string     `json:"web_container,omitempty"`
	TunnelContainer         string     `json:"tunnel_container,omitempty"`
	HomeVolume              string     `json:"home_volume"`
	TSVolume                string     `json:"ts_volume,omitempty"`
}

// ConnectionProfile stores a guest-side saved share profile created by
// 'colab-share connect <invite-token>'.
type ConnectionProfile struct {
	Name          string     `json:"name"`
	User          string     `json:"user"`
	Endpoints     []Endpoint `json:"endpoints"`
	HostPublicKey string     `json:"host_public_key"`
	IdentityPath  string     `json:"identity_path,omitempty"`
	KnownHosts    string     `json:"known_hosts"`
	SavedAt       time.Time  `json:"saved_at"`
}

// Store owns all local state under a single root directory so tests and
// multi-profile setups stay completely isolated.
type Store struct {
	Root string
}

var shareNameRe = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,31}$")

// ResolveRoot returns the state directory following precedence:
// explicit flag > COLAB_SHARE_STATE_DIR > $XDG_CONFIG_HOME/colab-share > ~/.config/colab-share.
func ResolveRoot(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return filepath.Abs(override)
	}
	if env := strings.TrimSpace(os.Getenv("COLAB_SHARE_STATE_DIR")); env != "" {
		return filepath.Abs(env)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "colab-share"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "colab-share"), nil
}

// OpenStore initializes the state directory with owner-only permissions (0700).
func OpenStore(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory %q: %w", root, err)
	}
	return &Store{Root: root}, nil
}

// ValidateShareName checks that a share name is safe for Docker names,
// volumes, Tailscale hostnames, and SSH config host aliases.
func ValidateShareName(name string) error {
	if !shareNameRe.MatchString(name) {
		return fmt.Errorf("invalid share name %q: use 1-32 lowercase letters, digits, or hyphens starting with a letter or digit", name)
	}
	return nil
}

// RandomHex returns n cryptographically random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func (s *Store) AuthPath() string {
	return filepath.Join(s.Root, "auth.json")
}

func (s *Store) SaveAuth(a *HostAuth) error {
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = time.Now().UTC()
	}
	return writeJSONAtomic(s.AuthPath(), a)
}

func (s *Store) LoadAuth() (*HostAuth, error) {
	var a HostAuth
	if err := readJSON(s.AuthPath(), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) DeleteAuth() error {
	err := os.Remove(s.AuthPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) ShareDir(name string) string {
	return filepath.Join(s.Root, "shares", name)
}

func (s *Store) SharePath(name string) string {
	return filepath.Join(s.ShareDir(name), "share.json")
}

func (s *Store) ShareAuthorizedKeysDir(name string) string {
	return filepath.Join(s.ShareDir(name), "ssh-auth")
}

func (s *Store) ShareAuthorizedKeysPath(name string) string {
	return filepath.Join(s.ShareAuthorizedKeysDir(name), "authorized_keys")
}

func (s *Store) ShareHostKeyDir(name string) string {
	return filepath.Join(s.ShareDir(name), "ssh-host")
}

func (s *Store) ShareHostKeyPath(name string) string {
	return filepath.Join(s.ShareHostKeyDir(name), "ssh_host_ed25519_key")
}

func (s *Store) ShareBrokerAuthDir(name string) string {
	return filepath.Join(s.ShareDir(name), "broker-auth")
}

func (s *Store) ShareBrokerAuthPath(name string) string {
	return filepath.Join(s.ShareBrokerAuthDir(name), "auth.json")
}

func (s *Store) ShareTSConfigDir(name string) string {
	return filepath.Join(s.ShareDir(name), "ts-config")
}

func (s *Store) SaveShare(sh *Share) error {
	if err := ValidateShareName(sh.Name); err != nil {
		return err
	}
	return writeJSONAtomic(s.SharePath(sh.Name), sh)
}

func (s *Store) LoadShare(name string) (*Share, error) {
	if err := ValidateShareName(name); err != nil {
		return nil, err
	}
	var sh Share
	if err := readJSON(s.SharePath(name), &sh); err != nil {
		return nil, err
	}
	return &sh, nil
}

func (s *Store) DeleteShareDir(name string) error {
	if err := ValidateShareName(name); err != nil {
		return err
	}
	return os.RemoveAll(s.ShareDir(name))
}

func (s *Store) ListShares() ([]*Share, error) {
	sharesRoot := filepath.Join(s.Root, "shares")
	entries, err := os.ReadDir(sharesRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read shares directory: %w", err)
	}
	var shares []*Share
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sh, err := s.LoadShare(e.Name())
		if err != nil {
			continue
		}
		shares = append(shares, sh)
	}
	sort.Slice(shares, func(i, j int) bool {
		return shares[i].Name < shares[j].Name
	})
	return shares, nil
}

// ResolveShare picks an explicit share name, or the sole existing share when
// omitted so single-share hosts never need to repeat the share name.
func (s *Store) ResolveShare(name string) (*Share, error) {
	if strings.TrimSpace(name) != "" {
		sh, err := s.LoadShare(strings.TrimSpace(name))
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("share %q not found (run 'colab-share ls' to see shares)", name)
		}
		return sh, err
	}
	shares, err := s.ListShares()
	if err != nil {
		return nil, err
	}
	switch len(shares) {
	case 0:
		return nil, errors.New("no active shares found (run 'colab-share up' to create one)")
	case 1:
		return shares[0], nil
	default:
		names := make([]string, len(shares))
		for i, sh := range shares {
			names[i] = sh.Name
		}
		return nil, fmt.Errorf("multiple shares exist (%s); specify one by name", strings.Join(names, ", "))
	}
}

func (s *Store) ConnectionDir(name string) string {
	return filepath.Join(s.Root, "connections", name)
}

func (s *Store) ConnectionPath(name string) string {
	return filepath.Join(s.ConnectionDir(name), "profile.json")
}

func (s *Store) SaveConnection(p *ConnectionProfile) error {
	if err := ValidateShareName(p.Name); err != nil {
		return err
	}
	if p.SavedAt.IsZero() {
		p.SavedAt = time.Now().UTC()
	}
	return writeJSONAtomic(s.ConnectionPath(p.Name), p)
}

func (s *Store) LoadConnection(name string) (*ConnectionProfile, error) {
	if err := ValidateShareName(name); err != nil {
		return nil, err
	}
	var p ConnectionProfile
	if err := readJSON(s.ConnectionPath(name), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListConnections() ([]*ConnectionProfile, error) {
	connRoot := filepath.Join(s.Root, "connections")
	entries, err := os.ReadDir(connRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read connections directory: %w", err)
	}
	var out []*ConnectionProfile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p, err := s.LoadConnection(e.Name())
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create parent directory for %q: %w", path, err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json for %q: %w", path, err)
	}
	data = append(data, '\n')
	return WritePrivateFile(path, data)
}

// WritePrivateFile replaces even a previously public file without exposing its new contents.
func WritePrivateFile(path string, contents []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".colab-share-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(contents)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func readJSON(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("parse %q: %w", path, err)
	}
	return nil
}
