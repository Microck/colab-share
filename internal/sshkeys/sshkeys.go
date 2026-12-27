package sshkeys

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// KeyPair holds an Ed25519 keypair in OpenSSH wire formats alongside the 32-byte
// seed so invite tokens can stay compact while reconstructing the exact key.
type KeyPair struct {
	Seed        []byte
	PrivatePEM  []byte
	PublicKey   string
	Fingerprint string
}

// AuthorizedEntry represents one validated public key line in authorized_keys.
type AuthorizedEntry struct {
	KeyType     string `json:"key_type"`
	PublicKey   string `json:"public_key"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source,omitempty"`
}

var githubUsernameRe = regexp.MustCompile("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$")

// GenerateEd25519 creates a fresh Ed25519 keypair with the given OpenSSH comment.
func GenerateEd25519(comment string) (*KeyPair, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate ed25519 seed: %w", err)
	}
	return FromSeed(seed, comment)
}

// FromSeed reconstructs an OpenSSH Ed25519 keypair deterministically from its
// 32-byte seed. Invite tokens carry only the seed to keep tokens single-line.
func FromSeed(seed []byte, comment string) (*KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed length: got %d, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal ssh public key: %w", err)
	}

	pemBlock, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("marshal openssh private key: %w", err)
	}

	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		pubLine = pubLine + " " + sanitizeComment(comment)
	}

	seedCopy := make([]byte, len(seed))
	copy(seedCopy, seed)

	return &KeyPair{
		Seed:        seedCopy,
		PrivatePEM:  pem.EncodeToMemory(pemBlock),
		PublicKey:   pubLine,
		Fingerprint: ssh.FingerprintSHA256(sshPub),
	}, nil
}

// ParsePublicKey validates a single OpenSSH authorized_keys line and strips any
// key options so a guest cannot inject command= or permitopen= directives.
func ParsePublicKey(line string, source string) (*AuthorizedEntry, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return nil, errors.New("empty or comment line")
	}

	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, fmt.Errorf("invalid ssh public key: %w", err)
	}

	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	cleanComment := sanitizeComment(comment)
	if cleanComment != "" {
		canonical = canonical + " " + cleanComment
	}

	return &AuthorizedEntry{
		KeyType:     pub.Type(),
		PublicKey:   canonical,
		Comment:     cleanComment,
		Fingerprint: ssh.FingerprintSHA256(pub),
		Source:      source,
	}, nil
}

// ParsePublicKeys reads all non-empty, non-comment SSH public keys from text.
func ParsePublicKeys(text string, source string) ([]AuthorizedEntry, error) {
	var entries []AuthorizedEntry
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry, err := ParsePublicKey(line, source)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if _, dup := seen[entry.Fingerprint]; dup {
			continue
		}
		seen[entry.Fingerprint] = struct{}{}
		entries = append(entries, *entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan public keys: %w", err)
	}
	return entries, nil
}

// LoadPublicKeyInput accepts either a raw OpenSSH public key string or a path
// to a file containing one or more public keys.
func LoadPublicKeyInput(input string) ([]AuthorizedEntry, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty public key input")
	}

	if looksLikeInlineKey(trimmed) {
		entry, err := ParsePublicKey(trimmed, "inline")
		if err != nil {
			return nil, err
		}
		return []AuthorizedEntry{*entry}, nil
	}

	expanded := expandHome(trimmed)
	data, err := os.ReadFile(expanded)
	if err != nil {
		return nil, fmt.Errorf("read public key file %q: %w", input, err)
	}
	entries, err := ParsePublicKeys(string(data), expanded)
	if err != nil {
		return nil, fmt.Errorf("parse public key file %q: %w", input, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no ssh public keys found in %q", input)
	}
	return entries, nil
}

// FetchGitHubKeys retrieves public SSH keys from https://github.com/<user>.keys.
// baseURL defaults to https://github.com when empty so tests can point at a
// local HTTP server without mocking.
func FetchGitHubKeys(ctx context.Context, username string, baseURL string) ([]AuthorizedEntry, error) {
	user := strings.TrimSpace(strings.TrimPrefix(username, "@"))
	if !githubUsernameRe.MatchString(user) {
		return nil, fmt.Errorf("invalid github username %q", username)
	}
	if baseURL == "" {
		baseURL = "https://github.com"
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/" + user + ".keys"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build github keys request: %w", err)
	}
	req.Header.Set("User-Agent", "colab-share")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch github keys for %q: %w", user, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("github user %q not found", user)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github returned HTTP %d for %q", resp.StatusCode, user)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read github keys response: %w", err)
	}

	entries, err := ParsePublicKeys(string(body), "github:"+user)
	if err != nil {
		return nil, fmt.Errorf("parse github keys for %q: %w", user, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("github user %q has no public ssh keys", user)
	}
	for i := range entries {
		if entries[i].Comment == "" {
			entries[i].Comment = "github:" + user
			entries[i].PublicKey = entries[i].PublicKey + " github:" + user
		}
	}
	return entries, nil
}

// ReadAuthorizedKeysFile parses an existing authorized_keys file. Missing files
// return an empty slice so callers can treat initialization idempotently.
func ReadAuthorizedKeysFile(path string) ([]AuthorizedEntry, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read authorized_keys: %w", err)
	}
	return ParsePublicKeys(string(data), path)
}

// WriteAuthorizedKeysFile atomically writes validated keys with mode 0644 so
// OpenSSH inside the container can read the bind-mounted file regardless of
// host/container UID mismatch, while the read-only mount prevents guest writes.
func WriteAuthorizedKeysFile(path string, entries []AuthorizedEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create authorized_keys directory: %w", err)
	}

	var b strings.Builder
	b.WriteString("# Managed by colab-share. Edit via 'colab-share keys'.\n")
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if _, dup := seen[entry.Fingerprint]; dup {
			continue
		}
		seen[entry.Fingerprint] = struct{}{}
		b.WriteString(strings.TrimSpace(entry.PublicKey))
		b.WriteByte('\n')
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write temporary authorized_keys: %w", err)
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod authorized_keys: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace authorized_keys: %w", err)
	}
	return nil
}

// MergeEntries combines existing and incoming entries deduplicating by fingerprint.
func MergeEntries(existing, incoming []AuthorizedEntry) ([]AuthorizedEntry, int) {
	seen := make(map[string]struct{}, len(existing))
	out := make([]AuthorizedEntry, 0, len(existing)+len(incoming))
	for _, e := range existing {
		seen[e.Fingerprint] = struct{}{}
		out = append(out, e)
	}
	added := 0
	for _, e := range incoming {
		if _, ok := seen[e.Fingerprint]; ok {
			continue
		}
		seen[e.Fingerprint] = struct{}{}
		out = append(out, e)
		added++
	}
	return out, added
}

// RemoveBySelector removes keys matching an exact fingerprint, fingerprint
// prefix, or comment. Returns the remaining entries and count removed.
func RemoveBySelector(entries []AuthorizedEntry, selector string) ([]AuthorizedEntry, int) {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return entries, 0
	}
	out := make([]AuthorizedEntry, 0, len(entries))
	removed := 0
	for _, e := range entries {
		if e.Fingerprint == sel || strings.HasPrefix(e.Fingerprint, sel) || e.Comment == sel {
			removed++
			continue
		}
		out = append(out, e)
	}
	return out, removed
}

func looksLikeInlineKey(s string) bool {
	prefixes := []string{
		"ssh-ed25519 ",
		"ssh-rsa ",
		"ecdsa-sha2-",
		"sk-ssh-ed25519@",
		"sk-ecdsa-sha2-",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func sanitizeComment(c string) string {
	c = strings.ReplaceAll(c, "\r", "")
	c = strings.ReplaceAll(c, "\n", "")
	return strings.TrimSpace(c)
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
