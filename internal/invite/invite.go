package invite

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
)

const tokenPrefix = "cs1_"

var hostName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

// Payload is the compact, versioned structure encoded inside a cs1_ invite token.
// Carrying only the 32-byte Ed25519 key seed keeps invites single-line (~180 chars)
// while still pinning the sandbox's exact SSH host public key against MITM.
type Payload struct {
	Version   int              `json:"v"`
	Name      string           `json:"n"`
	User      string           `json:"u"`
	Endpoints []state.Endpoint `json:"e"`
	HostKey   string           `json:"h"`
	KeySeed   string           `json:"k,omitempty"` // raw base64url 32-byte ed25519 seed
}

// ProbeResult describes reachability and RTT for one candidate endpoint.
type ProbeResult struct {
	Endpoint  state.Endpoint `json:"endpoint"`
	Reachable bool           `json:"reachable"`
	LatencyMS int64          `json:"latency_ms,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// FromShare constructs an invite Payload from a Share record.
func FromShare(sh *state.Share, includeEphemeralKey bool) (*Payload, error) {
	if sh == nil {
		return nil, errors.New("nil share")
	}
	if len(sh.Endpoints) == 0 {
		return nil, fmt.Errorf("share %q has no endpoints", sh.Name)
	}
	p := &Payload{
		Version:   1,
		Name:      sh.Name,
		User:      "colab",
		Endpoints: sh.Endpoints,
		HostKey:   sh.HostPublicKey,
	}
	if includeEphemeralKey && sh.EphemeralKeySeed != "" {
		rawSeed, err := hex.DecodeString(sh.EphemeralKeySeed)
		if err != nil {
			return nil, fmt.Errorf("decode stored key seed: %w", err)
		}
		p.KeySeed = base64.RawURLEncoding.EncodeToString(rawSeed)
	}
	return p, nil
}

// Encode serializes a Payload into a single-line cs1_ token.
func Encode(p *Payload) (string, error) {
	if p == nil || p.Name == "" || len(p.Endpoints) == 0 {
		return "", errors.New("invite payload requires name and at least one endpoint")
	}
	if p.Version == 0 {
		p.Version = 1
	}
	if p.User == "" {
		p.User = "colab"
	}
	rawJSON, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal invite payload: %w", err)
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := gz.Write(rawJSON); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// Decode parses and validates a cs1_ invite token.
func Decode(token string) (*Payload, error) {
	clean := strings.TrimSpace(token)
	if !strings.HasPrefix(clean, tokenPrefix) {
		return nil, errors.New("invalid invite token: expected prefix cs1_")
	}
	compressed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(clean, tokenPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode invite token base64: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("decompress invite token: %w", err)
	}
	defer gz.Close()

	rawJSON, err := io.ReadAll(io.LimitReader(gz, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("read invite token payload: %w", err)
	}
	var p Payload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return nil, fmt.Errorf("parse invite token json: %w", err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported invite token version %d", p.Version)
	}
	if err := state.ValidateShareName(p.Name); err != nil {
		return nil, err
	}
	if p.User != "colab" || len(p.Endpoints) == 0 || len(p.Endpoints) > 64 {
		return nil, errors.New("invalid invite user or endpoint count")
	}
	// These fields will be inserted into OpenSSH config and known_hosts.
	key, err := sshkeys.ParsePublicKey(p.HostKey, "invite")
	if err != nil || key.KeyType != "ssh-ed25519" || key.PublicKey != p.HostKey {
		return nil, errors.New("invalid invite SSH host key")
	}
	for _, ep := range p.Endpoints {
		if ep.Port < 1 || ep.Port > 65535 || (net.ParseIP(ep.Host) == nil && !hostName.MatchString(ep.Host)) {
			return nil, errors.New("invalid invite host or port")
		}
		switch ep.Kind {
		case "ssh-public", "ssh-lan", "tailscale", "tailscale-node", "web":
		default:
			return nil, errors.New("unknown invite transport")
		}
	}
	return &p, nil
}

// IsToken reports whether s looks like an encoded cs1_ invite token.
func IsToken(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), tokenPrefix)
}

// ReconstructPrivateKey rebuilds the OpenSSH Ed25519 private key from an
// invite token's embedded 32-byte seed, returning nil when the share uses the
// guest's own SSH key (--github or --pubkey).
func (p *Payload) ReconstructPrivateKey() (*sshkeys.KeyPair, error) {
	if p.KeySeed == "" {
		return nil, nil
	}
	seed, err := base64.RawURLEncoding.DecodeString(p.KeySeed)
	if err != nil {
		return nil, fmt.Errorf("decode invite key seed: %w", err)
	}
	return sshkeys.FromSeed(seed, "colab-share-"+p.Name)
}

// ProbeEndpoints dials all candidate endpoints in parallel and returns results
// sorted by preference (reachable first, then Tailscale > LAN > Public, then RTT).
func ProbeEndpoints(ctx context.Context, endpoints []state.Endpoint, prefer string, timeout time.Duration) []ProbeResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	results := make([]ProbeResult, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func(idx int, endpoint state.Endpoint) {
			defer wg.Done()
			start := time.Now()
			dialer := net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(endpoint.Host, fmt.Sprintf("%d", endpoint.Port)))
			if err != nil {
				results[idx] = ProbeResult{Endpoint: endpoint, Reachable: false, Error: err.Error()}
				return
			}
			_ = conn.Close()
			results[idx] = ProbeResult{
				Endpoint:  endpoint,
				Reachable: true,
				LatencyMS: time.Since(start).Milliseconds(),
			}
		}(i, ep)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Reachable != results[j].Reachable {
			return results[i].Reachable
		}
		ri := endpointRank(results[i].Endpoint.Kind, prefer)
		rj := endpointRank(results[j].Endpoint.Kind, prefer)
		if ri != rj {
			return ri < rj
		}
		return results[i].LatencyMS < results[j].LatencyMS
	})
	return results
}

func endpointRank(kind, prefer string) int {
	switch prefer {
	case "ssh":
		switch kind {
		case "ssh-public":
			return 1
		case "ssh-lan":
			return 2
		case "tailscale-node":
			return 3
		case "tailscale":
			return 4
		}
	case "tailscale":
		switch kind {
		case "tailscale-node":
			return 1
		case "tailscale":
			return 2
		case "ssh-lan":
			return 3
		case "ssh-public":
			return 4
		}
	default:
		switch kind {
		case "tailscale-node":
			return 1
		case "tailscale":
			return 2
		case "ssh-lan":
			return 3
		case "ssh-public":
			return 4
		}
	}
	return 10
}

// RenderKnownHosts formats a pinned OpenSSH known_hosts file covering every
// endpoint so OpenSSH verifies the exact sandbox host key without TOFU prompts.
func RenderKnownHosts(endpoints []state.Endpoint, hostPubKey string) string {
	var b strings.Builder
	key := strings.TrimSpace(hostPubKey)
	if key == "" {
		return ""
	}
	seen := make(map[string]struct{}, len(endpoints))
	for _, ep := range endpoints {
		hostToken := ep.Host
		if ep.Port != 22 {
			hostToken = fmt.Sprintf("[%s]:%d", ep.Host, ep.Port)
		}
		if _, dup := seen[hostToken]; dup {
			continue
		}
		seen[hostToken] = struct{}{}
		b.WriteString(hostToken)
		b.WriteByte(' ')
		b.WriteString(key)
		b.WriteByte('\n')
	}
	return b.String()
}

// RenderSSHCommand formats a copy-pasteable standard ssh command.
func RenderSSHCommand(ep state.Endpoint, user, identityPath, knownHostsPath, proxyCommand string) string {
	parts := []string{"ssh"}
	if identityPath != "" {
		parts = append(parts, "-i", ShellQuote(identityPath))
	}
	if knownHostsPath != "" {
		parts = append(parts, "-o", "UserKnownHostsFile="+ShellQuote(knownHostsPath), "-o", "StrictHostKeyChecking=yes")
	}
	if proxyCommand != "" {
		parts = append(parts, "-o", ShellQuote("ProxyCommand="+proxyCommand))
	}
	if ep.Port != 22 {
		parts = append(parts, "-p", fmt.Sprintf("%d", ep.Port))
	}
	parts = append(parts, fmt.Sprintf("%s@%s", user, ep.Host))
	return strings.Join(parts, " ")
}

// RenderSSHConfig formats a clean ~/.ssh/config Host block for SSH, SCP, rsync,
// and VS Code Remote-SSH.
func RenderSSHConfig(alias string, ep state.Endpoint, user, identityPath, knownHostsPath, proxyCommand string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", alias)
	fmt.Fprintf(&b, "  HostName %s\n", ep.Host)
	fmt.Fprintf(&b, "  User %s\n", user)
	fmt.Fprintf(&b, "  Port %d\n", ep.Port)
	if identityPath != "" {
		fmt.Fprintf(&b, "  IdentityFile %q\n", identityPath)
		fmt.Fprintf(&b, "  IdentitiesOnly yes\n")
	}
	if knownHostsPath != "" {
		fmt.Fprintf(&b, "  UserKnownHostsFile %q\n", knownHostsPath)
		fmt.Fprintf(&b, "  StrictHostKeyChecking yes\n")
	}
	if proxyCommand != "" {
		fmt.Fprintf(&b, "  ProxyCommand %s\n", proxyCommand)
	}
	fmt.Fprintf(&b, "  ServerAliveInterval 30\n")
	return b.String()
}

// ShellQuote returns s safely quoted for a POSIX shell, leaving plain tokens unquoted.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\r'\"\\$`;&|<>()*?[]{}!#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
