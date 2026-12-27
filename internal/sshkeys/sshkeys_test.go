package sshkeys

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestGenerateAndReconstructFromSeed(t *testing.T) {
	kp, err := GenerateEd25519("colab-share-test")
	if err != nil {
		t.Fatalf("GenerateEd25519 failed: %v", err)
	}
	if !strings.HasPrefix(kp.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected pubkey format: %q", kp.PublicKey)
	}
	if !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected fingerprint: %q", kp.Fingerprint)
	}

	signer, err := ssh.ParsePrivateKey(kp.PrivatePEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}
	if got := ssh.FingerprintSHA256(signer.PublicKey()); got != kp.Fingerprint {
		t.Fatalf("fingerprint mismatch: got %q want %q", got, kp.Fingerprint)
	}

	rebuilt, err := FromSeed(kp.Seed, "colab-share-test")
	if err != nil {
		t.Fatalf("FromSeed failed: %v", err)
	}
	if rebuilt.PublicKey != kp.PublicKey || rebuilt.Fingerprint != kp.Fingerprint {
		t.Fatalf("seed reconstruction mismatch: got %+v want %+v", rebuilt, kp)
	}
}

func TestParsePublicKeyStripsOptions(t *testing.T) {
	kp, err := GenerateEd25519("alice@laptop")
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	raw := "command=\"/bin/sh\",permitopen=\"127.0.0.1:80\" " + kp.PublicKey
	entry, err := ParsePublicKey(raw, "test")
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if strings.Contains(entry.PublicKey, "command=") || strings.Contains(entry.PublicKey, "permitopen=") {
		t.Fatalf("expected key options to be stripped, got %q", entry.PublicKey)
	}
	if entry.Fingerprint != kp.Fingerprint {
		t.Fatalf("fingerprint mismatch: %q vs %q", entry.Fingerprint, kp.Fingerprint)
	}
}

func TestFetchGitHubKeysRealHTTP(t *testing.T) {
	kp1, err := GenerateEd25519("")
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	kp2, err := GenerateEd25519("work")
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/octocat.keys":
			_, _ = w.Write([]byte(kp1.PublicKey + "\n" + kp2.PublicKey + "\n"))
		case "/empty.keys":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	keys, err := FetchGitHubKeys(context.Background(), "@octocat", srv.URL)
	if err != nil {
		t.Fatalf("FetchGitHubKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
	if keys[0].Comment != "github:octocat" {
		t.Fatalf("expected fallback github comment, got %q", keys[0].Comment)
	}

	if _, err := FetchGitHubKeys(context.Background(), "empty", srv.URL); err == nil {
		t.Fatal("expected error for user with no keys")
	}
	if _, err := FetchGitHubKeys(context.Background(), "missing", srv.URL); err == nil {
		t.Fatal("expected error for 404 user")
	}
	if _, err := FetchGitHubKeys(context.Background(), "../bad", srv.URL); err == nil {
		t.Fatal("expected error for invalid username")
	}
}

func TestAuthorizedKeysRoundTripAndRemoval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authorized_keys")

	kp1, _ := GenerateEd25519("alice")
	kp2, _ := GenerateEd25519("bob")
	e1, _ := ParsePublicKey(kp1.PublicKey, "inline")
	e2, _ := ParsePublicKey(kp2.PublicKey, "inline")

	merged, added := MergeEntries(nil, []AuthorizedEntry{*e1, *e2, *e1})
	if added != 2 || len(merged) != 2 {
		t.Fatalf("unexpected merge: added=%d len=%d", added, len(merged))
	}

	if err := WriteAuthorizedKeysFile(path, merged); err != nil {
		t.Fatalf("WriteAuthorizedKeysFile: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat authorized_keys: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("expected mode 0644, got %o", info.Mode().Perm())
	}

	readBack, err := ReadAuthorizedKeysFile(path)
	if err != nil {
		t.Fatalf("ReadAuthorizedKeysFile: %v", err)
	}
	if len(readBack) != 2 {
		t.Fatalf("expected 2 entries read back, got %d", len(readBack))
	}

	remaining, removed := RemoveBySelector(readBack, "alice")
	if removed != 1 || len(remaining) != 1 || remaining[0].Comment != "bob" {
		t.Fatalf("unexpected removal result: removed=%d remaining=%+v", removed, remaining)
	}
}
