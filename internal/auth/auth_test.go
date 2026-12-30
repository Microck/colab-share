package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRemoteOAuthFlowAndImport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "ya29.test-access",
					"expires_in":    3600,
					"refresh_token": "1//test-refresh",
					"scope":         "openid https://www.googleapis.com/auth/colaboratory",
					"token_type":    "Bearer",
				})
			case "refresh_token":
				if r.Form.Get("refresh_token") != "1//test-refresh" {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "ya29.refreshed",
					"expires_in":   3600,
					"token_type":   "Bearer",
				})
			default:
				http.Error(w, "bad grant", http.StatusBadRequest)
			}
		case "/tokeninfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email":      "owner@example.com",
				"scope":      "openid https://www.googleapis.com/auth/colaboratory",
				"expires_in": "3590",
			})
		case "/tun/m/ccu-info":
			if r.Header.Get("Authorization") != "Bearer ya29.refreshed" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(")]}'\n{\"currentBalance\":94.5,\"consumptionRateHourly\":1.96,\"assignmentsCount\":1,\"eligibleGpus\":[\"T4\",\"A100\"]}"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ep := Endpoints{
		AuthURI:      srv.URL + "/auth",
		TokenURI:     srv.URL + "/token",
		TokenInfoURI: srv.URL + "/tokeninfo",
		CCUInfoURI:   srv.URL + "/tun/m/ccu-info",
	}

	client := filepath.Join(t.TempDir(), "oauth_config.json")
	if err := os.WriteFile(client, []byte(`{"installed":{"client_id":"cid","client_secret":"csec"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COLAB_SHARE_OAUTH_CONFIG", client)
	flow, err := StartRemoteFlow(false, ep)
	if err != nil {
		t.Fatalf("StartRemoteFlow: %v", err)
	}
	if strings.Contains(flow.AuthURL, "drive.file") {
		t.Fatal("drive.file scope should be omitted by default")
	}
	if !strings.Contains(flow.AuthURL, "token_usage=remote") {
		t.Fatalf("missing token_usage=remote in auth url: %s", flow.AuthURL)
	}

	hostAuth, tok, err := flow.ExchangeCode(context.Background(), "good-code")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if hostAuth.Email != "owner@example.com" || hostAuth.RefreshToken != "1//test-refresh" || tok.AccessToken != "ya29.test-access" {
		t.Fatalf("unexpected exchange output: auth=%+v tok=%+v", hostAuth, tok)
	}

	refreshed, err := RefreshAccessToken(context.Background(), hostAuth)
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if refreshed.AccessToken != "ya29.refreshed" {
		t.Fatalf("unexpected refreshed token: %+v", refreshed)
	}

	ccu, err := FetchCCUInfo(context.Background(), refreshed.AccessToken, ep.CCUInfoURI)
	if err != nil {
		t.Fatalf("FetchCCUInfo: %v", err)
	}
	if ccu.CurrentBalance != 94.5 || ccu.AssignmentsCount != 1 {
		t.Fatalf("unexpected CCU info: %+v", ccu)
	}

	// Verify ADC file import against the same real loopback server.
	adcPath := filepath.Join(t.TempDir(), "adc.json")
	adcData := `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"1//test-refresh"}`
	if err := os.WriteFile(adcPath, []byte(adcData), 0o600); err != nil {
		t.Fatalf("write adc: %v", err)
	}
	imported, _, err := ImportAuthorizedUserFile(context.Background(), adcPath, "adc", false, ep)
	if err != nil {
		t.Fatalf("ImportAuthorizedUserFile: %v", err)
	}
	if imported.Email != "owner@example.com" {
		t.Fatalf("expected imported email owner@example.com, got %q", imported.Email)
	}
}

func TestImportChecksGrantedScopes(t *testing.T) {
	const colab = "https://www.googleapis.com/auth/colaboratory"
	scopes := colab + " " + DriveFileScope
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			io.WriteString(w, `{"access_token":"test"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"scope": scopes})
	}))
	defer srv.Close()
	ep := Endpoints{TokenURI: srv.URL + "/token", TokenInfoURI: srv.URL + "/tokeninfo"}
	path := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(path, []byte(`{"client_id":"test","refresh_token":"test","scopes":["openid"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		grant string
		allow bool
		want  string
	}{
		{colab + " " + DriveFileScope, false, "--allow-drive"},
		{colab + " " + DriveFileScope, true, ""},
		{"openid", true, "colaboratory"},
		{"", false, "scope"},
	} {
		scopes = tc.grant
		host, _, err := ImportAuthorizedUserFile(t.Context(), path, "adc", tc.allow, ep)
		if tc.want != "" {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("grant %q: %v", scopes, err)
			}
		} else if err != nil || strings.Join(host.Scopes, " ") != scopes {
			t.Fatalf("expected verified scopes, got %v, %v", host, err)
		}
	}
}

func TestFindsInstalledColabCLI(t *testing.T) {
	root := filepath.Join(t.TempDir(), "[project]") // brackets are glob syntax
	packages := filepath.Join(root, "tool", "lib", "python3.12", "site-packages", "colab_cli")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{packages, filepath.Join(root, "tool", "bin"), bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(packages, "oauth_config.json")
	name := "colab"
	if runtime.GOOS == "windows" {
		name = "colab.exe"
	}
	command := filepath.Join(root, "tool", "bin", name)
	for path, text := range map[string]string{
		config:  `{"installed":{"client_id":"cid","client_secret":"csec"}}`,
		command: "#!/bin/sh\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// uv and pipx link the command from a shared directory.
	if err := os.Symlink(command, filepath.Join(bin, name)); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are not allowed here: %v", err)
		}
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("COLAB_SHARE_OAUTH_CONFIG", "")
	flow, err := StartRemoteFlow(false, Endpoints{})
	if err != nil || flow.ClientID != "cid" {
		t.Fatalf("%+v %v", flow, err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := StartRemoteFlow(false, Endpoints{}); err == nil || !strings.Contains(err.Error(), "pip install google-colab-cli") {
		t.Fatalf("unhelpful error: %v", err)
	}
}
