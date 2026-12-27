package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Microck/colab-share/internal/auth"
	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
)

func TestCLIVersionHelpAndUsageExitCodes(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			Stdin:        strings.NewReader(""),
			Stdout:       &out,
			Stderr:       &errBuf,
			SkipPublicIP: true,
		}
		code := app.Run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	code, stdout, _ := run("--version")
	if code != 0 || !strings.Contains(stdout, "colab-share ") {
		t.Fatalf("--version failed: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = run("--version", "--json")
	if code != 0 || !strings.Contains(stdout, "\"version\"") {
		t.Fatalf("--version --json failed: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = run("--help")
	if code != 0 || !strings.Contains(stdout, "HOST COMMANDS:") {
		t.Fatalf("--help failed: code=%d stdout=%q", code, stdout)
	}

	code, _, stderr := run("nonexistent-subcommand")
	if code != 2 || !strings.Contains(stderr, "unknown command") {
		t.Fatalf("unknown command expected exit 2, got code=%d stderr=%q", code, stderr)
	}

	code, _, stderr = run("auth", "--no-input", "--state-dir", t.TempDir())
	if code != 2 || !strings.Contains(stderr, "--no-input") {
		t.Fatalf("auth --no-input expected exit 2, got code=%d stderr=%q", code, stderr)
	}

	code, _, stderr = run("connect", "not-a-valid-token", "--state-dir", t.TempDir())
	if code != 1 || !strings.Contains(stderr, "not found") {
		t.Fatalf("connect missing profile expected exit 1, got code=%d stderr=%q", code, stderr)
	}
}

func TestCLIAuthImportStatusAndLogout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.cli-test",
				"expires_in":   3600,
				"token_type":   "Bearer",
			})
		case "/tokeninfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email": "tester@example.com",
				"scope": "openid https://www.googleapis.com/auth/colaboratory",
			})
		case "/tun/m/ccu-info":
			_, _ = w.Write([]byte(")]}'\n{\"currentBalance\":42.25,\"consumptionRateHourly\":0.0,\"assignmentsCount\":0}"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	adcPath := filepath.Join(t.TempDir(), "adc.json")
	adcBody := `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`
	if err := os.WriteFile(adcPath, []byte(adcBody), 0o600); err != nil {
		t.Fatalf("write adc: %v", err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			Stdin:  strings.NewReader(""),
			Stdout: &out,
			Stderr: &errBuf,
			AuthEndpoints: auth.Endpoints{
				TokenURI:     srv.URL + "/token",
				TokenInfoURI: srv.URL + "/tokeninfo",
				CCUInfoURI:   srv.URL + "/tun/m/ccu-info",
			},
			SkipPublicIP: true,
		}
		all := append([]string{"--state-dir", stateDir}, args...)
		return app.Run(context.Background(), all), out.String(), errBuf.String()
	}

	code, stdout, stderr := run("auth", "--import-file", adcPath, "--json")
	if code != 0 {
		t.Fatalf("auth import failed: code=%d stderr=%s", code, stderr)
	}
	var importRes map[string]any
	if err := json.Unmarshal([]byte(stdout), &importRes); err != nil {
		t.Fatalf("parse import json: %v (%s)", err, stdout)
	}
	if importRes["email"] != "tester@example.com" {
		t.Fatalf("unexpected email: %+v", importRes)
	}

	code, stdout, stderr = run("auth", "--status", "--json")
	if code != 0 {
		t.Fatalf("auth status failed: code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "42.25") {
		t.Fatalf("expected CCU balance in auth status json, got %s", stdout)
	}

	code, stdout, stderr = run("doctor", "--json")
	if code != 0 {
		t.Fatalf("doctor failed: code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "tester@example.com") {
		t.Fatalf("expected email in doctor json, got %s", stdout)
	}

	code, _, stderr = run("auth", "--logout")
	if code != 0 {
		t.Fatalf("auth logout failed: code=%d stderr=%s", code, stderr)
	}

	code, _, _ = run("auth", "--status")
	if code != 1 {
		t.Fatalf("expected exit 1 after logout, got %d", code)
	}
}

func TestPrivateInviteExports(t *testing.T) {
	store, err := state.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := sshkeys.GenerateEd25519("host")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveShare(&state.Share{Name: "demo", HostPublicKey: key.PublicKey, EphemeralKeySeed: strings.Repeat("01", 32), Endpoints: []state.Endpoint{{Kind: "ssh-lan", Host: "localhost", Port: 2222}}}); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"summary", "token", "json", "pem"} {
		path := filepath.Join(t.TempDir(), "invite")
		var out, diagnostic bytes.Buffer
		app := App{Stdout: &out, Stderr: &diagnostic}
		if code := app.Run(t.Context(), []string{"--state-dir", store.Root, "invite", "demo", "--format", format, "--out", path}); code != 0 {
			t.Fatal(diagnostic.String())
		}
		b, err := os.ReadFile(path)
		if err != nil || len(b) == 0 || strings.Contains(out.String(), "cs1_") {
			t.Fatalf("export %s failed: %v", format, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("expected private %s file", format)
		}
	}
}
