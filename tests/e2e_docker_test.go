package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microck/colab-share/internal/auth"
	"github.com/Microck/colab-share/internal/cli"
	"github.com/Microck/colab-share/internal/container"
	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
)

// TestEndToEndDockerSandboxAndBroker exercises the complete host + guest
// lifecycle against real Docker containers, real OpenSSH, and real
// google-colab-cli without any mocks.
func TestEndToEndDockerSandboxAndBroker(t *testing.T) {
	rt, err := container.DetectRuntime(t.Context(), "auto")
	if err != nil {
		t.Fatalf("container runtime required for e2e test: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	const realRefreshSecret = "1//SUPER_SECRET_HOST_REFRESH_TOKEN_DO_NOT_LEAK"
	var upstreamRefreshCount atomic.Int32

	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen fake oauth server: %v", err)
	}
	oauthPort := ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("refresh_token") != realRefreshSecret {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusUnauthorized)
			return
		}
		n := upstreamRefreshCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("ya29.e2e-access-%d", n),
			"expires_in":   3600,
			"token_type":   "Bearer",
			"scope":        "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/colaboratory",
		})
	})
	mux.HandleFunc("/tokeninfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"email": "host-e2e@example.com",
			"scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/colaboratory",
		})
	})
	mux.HandleFunc("/tun/m/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ya29.e2e-access-") {
			http.Error(w, "missing authorization", 401)
			return
		}
		switch r.URL.Path {
		case "/tun/m/ccu-info":
			io.WriteString(w, `{"currentBalance":88.5,"consumptionRateHourly":1.5,"assignmentsCount":2}`)
		case "/tun/m/assignments":
			io.WriteString(w, `{"assignments":[
				{"endpoint":"host-a","accelerator":"T4","variant":1,"machineShape":0,"runtimeProxyInfo":{"url":"https://a.invalid","token":"a","tokenExpiresInSeconds":3600}},
				{"endpoint":"host-b","accelerator":"L4","variant":1,"machineShape":0,"runtimeProxyInfo":{"url":"https://b.invalid","token":"b","tokenExpiresInSeconds":3600}}
			]}`)
		default:
			http.NotFound(w, r)
		}
	})

	oauthSrv := &http.Server{Handler: mux}
	go func() { _ = oauthSrv.Serve(ln) }()
	defer oauthSrv.Close()

	hostStateDir := t.TempDir()
	guestStateDir := t.TempDir()
	guestHome := t.TempDir()
	t.Setenv("HOME", guestHome)

	hostOAuthBase := fmt.Sprintf("http://127.0.0.1:%d", oauthPort)
	containerOAuthTokenURI := fmt.Sprintf("http://host.docker.internal:%d/token", oauthPort)

	runHost := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:  strings.NewReader(""),
			Stdout: &out,
			Stderr: &errBuf,
			AuthEndpoints: auth.Endpoints{
				TokenURI:     hostOAuthBase + "/token",
				TokenInfoURI: hostOAuthBase + "/tokeninfo",
				CCUInfoURI:   hostOAuthBase + "/tun/m/ccu-info",
			},
			SkipPublicIP: true,
			ExtraHosts:   []string{"host.docker.internal:host-gateway"},
		}
		all := append([]string{"--state-dir", hostStateDir}, args...)
		return app.Run(ctx, all), out.String(), errBuf.String()
	}

	runGuestInput := func(input string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:        strings.NewReader(input),
			Stdout:       &out,
			Stderr:       &errBuf,
			SkipPublicIP: true,
		}
		all := append([]string{"--state-dir", guestStateDir}, args...)
		return app.Run(ctx, all), out.String(), errBuf.String()
	}

	runGuest := func(args ...string) (int, string, string) { return runGuestInput("", args...) }
	shareName := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	defer func() {
		_, _, _ = runHost("down", shareName, "--purge", "--force")
	}()

	// 1. Authenticate host via --import-file against our real loopback OAuth server.
	adcPath := filepath.Join(t.TempDir(), "adc.json")
	adcData := fmt.Sprintf(
		`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":%q,"token_uri":%q}`,
		realRefreshSecret, hostOAuthBase+"/token",
	)
	if err := os.WriteFile(adcPath, []byte(adcData), 0o600); err != nil {
		t.Fatalf("write adc: %v", err)
	}
	code, _, stderr := runHost("auth", "--import-file", adcPath)
	if code != 0 {
		t.Fatalf("host auth failed (code=%d): %s", code, stderr)
	}

	authJSONPath := filepath.Join(hostStateDir, "auth.json")
	rawAuth, err := os.ReadFile(authJSONPath)
	if err != nil {
		t.Fatalf("read auth.json: %v", err)
	}
	patchedAuth := strings.ReplaceAll(string(rawAuth), hostOAuthBase+"/token", containerOAuthTokenURI)
	if err := os.WriteFile(authJSONPath, []byte(patchedAuth), 0o600); err != nil {
		t.Fatalf("patch auth.json: %v", err)
	}

	// 2. Start the share with real Docker containers bound to 127.0.0.1.
	code, upStdout, upStderr := runHost("up", shareName, "--transport", "ssh", "--bind", "127.0.0.1", "--json")
	if code != 0 {
		t.Fatalf("colab-share up failed (code=%d): %s", code, upStderr)
	}

	var upRes struct {
		Share       string `json:"share"`
		InviteToken string `json:"invite_token"`
		Endpoints   []struct {
			Kind string `json:"kind"`
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(upStdout), &upRes); err != nil {
		t.Fatalf("parse up json: %v\nraw: %s", err, upStdout)
	}
	if upRes.InviteToken == "" || len(upRes.Endpoints) == 0 {
		t.Fatalf("missing invite token or endpoints: %+v", upRes)
	}
	t.Logf("Share %q running on %s:%d (invite token length: %d chars)", shareName, upRes.Endpoints[0].Host, upRes.Endpoints[0].Port, len(upRes.InviteToken))

	// Later commands must target the runtime chosen at creation, even when
	// both runtimes are installed and auto-detection would choose Docker.
	t.Setenv("COLAB_SHARE_RUNTIME", "auto")
	store, err := state.OpenStore(hostStateDir)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := store.LoadShare(shareName)
	if err != nil {
		t.Fatal(err)
	}
	if sh.Runtime != rt.Name {
		t.Fatalf("saved runtime %q, want %q", sh.Runtime, rt.Name)
	}
	if code, _, _ := runHost("up", shareName, "--transport", "ssh", "--bind", "127.0.0.1"); code == 0 {
		t.Fatal("up replaced a running share")
	}

	// 3. Guest connects via invite token: check non-root UID, zero caps, read-only rootfs, auto-generated Colab SSH key.
	code, out, stderr := runGuest("connect", upRes.InviteToken, "--", "sh", "-c",
		"test ! -r /etc/colab-share/private/hostkey/ssh_host_ed25519_key && test ! -r /run/colab-share/ssh_host_ed25519_key && id -u && grep '^CapEff:' /proc/self/status && test -f ~/.ssh/id_ed25519 && echo HAS_KEY && (touch /etc/pwned 2>/dev/null && echo WRITABLE || echo READONLY_ROOTFS)")
	if code != 0 {
		t.Fatalf("guest ssh security check failed (code=%d): stdout=%s stderr=%s", code, out, stderr)
	}
	for _, want := range []string{"1000", "0000000000000000", "HAS_KEY", "READONLY_ROOTFS"} {
		if !strings.Contains(out, want) {
			t.Fatalf("security invariant %q missing from sandbox output:\n%s", want, out)
		}
	}

	// Verify the real host refresh_token is nowhere in env or sandbox files.
	code, out, stderr = runGuest("connect", shareName, "--", "sh", "-c",
		fmt.Sprintf("(env; cat /run/colab-share/broker.json; ls -la /etc/colab-share/auth) | grep -q %q && echo LEAKED || echo CLEAN", realRefreshSecret))
	if code != 0 || !strings.Contains(out, "CLEAN") {
		t.Fatalf("refresh token leak check failed: code=%d out=%q stderr=%q", code, out, stderr)
	}

	// Verify SSH TCP port forwarding is blocked (AllowTcpForwarding no).
	guestIDPath := filepath.Join(guestStateDir, "connections", shareName, "id_ed25519")
	guestKHPath := filepath.Join(guestStateDir, "connections", shareName, "known_hosts")
	fwdCmd := exec.CommandContext(ctx, "ssh",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+guestKHPath,
		"-o", "ExitOnForwardFailure=yes",
		"-i", guestIDPath,
		"-p", fmt.Sprintf("%d", upRes.Endpoints[0].Port),
		"-W", "broker:8787",
		fmt.Sprintf("colab@%s", upRes.Endpoints[0].Host),
	)
	if msg, err := fwdCmd.CombinedOutput(); err == nil || !strings.Contains(string(msg), "administratively prohibited") {
		t.Fatalf("expected sshd to deny forwarding: %v, %s", err, msg)
	}

	// 4. Verify REAL google-colab-cli (colab_cli.auth.get_credentials) inside the
	// sandbox authenticates cleanly through BrokerKeyring -> broker -> loopback OAuth!
	pyCheck := `import json
from google.auth.transport.requests import Request
from colab_cli.auth import get_credentials
session = get_credentials()
creds = session.credentials
creds.refresh(Request())
print(json.dumps({
    "valid": creds.valid,
    "token": creds.token,
    "token_uri": creds.token_uri,
    "has_real_refresh": "SUPER_SECRET_HOST" in (creds.refresh_token or ""),
}))`
	code, out, stderr = runGuest("connect", shareName, "--", "python3", "-c", pyCheck)
	if code != 0 {
		t.Fatalf("real colab_cli get_credentials failed (code=%d):\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	var credOut struct {
		Valid          bool   `json:"valid"`
		Token          string `json:"token"`
		TokenURI       string `json:"token_uri"`
		HasRealRefresh bool   `json:"has_real_refresh"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &credOut); err != nil {
		t.Fatalf("parse colab_cli cred output: %v (raw=%q)", err, out)
	}
	if !credOut.Valid || !strings.HasPrefix(credOut.Token, "ya29.e2e-access-") || credOut.TokenURI != "http://broker:8787/token" || credOut.HasRealRefresh {
		t.Fatalf("unexpected colab_cli credentials: %+v", credOut)
	}

	// Verify real 'colab --help' and 'colab logout' (must not break host auth).
	code, out, stderr = runGuest("connect", shareName, "--", "colab", "--help")
	if code != 0 || !strings.Contains(out, "Colab CLI") {
		t.Fatalf("colab --help inside sandbox failed: code=%d out=%q stderr=%q", code, out, stderr)
	}
	code, _, stderr = runGuest("connect", shareName, "--", "colab", "logout")
	if code != 0 {
		t.Fatalf("colab logout failed: code=%d stderr=%q", code, stderr)
	}

	// 5. Verify host status telemetry shows real broker mints.
	code, stOut, stderr := runHost("status", shareName, "--json")
	if code != 0 {
		t.Fatalf("host status failed: code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stOut, "\"mint_count\": 2") {
		t.Fatalf("expected mint_count 2 in status json, got:\n%s", stOut)
	}

	// Exercise the installed CLI command handlers with independent state files.
	// Each job should see the other assignment as unnamed on this account.
	sessionCheck := fmt.Sprintf(`import sys
from colab_cli.common import state
from colab_cli.commands.session import sessions_command
from colab_cli.commands.usage import usage
from colab_cli.state import SessionState
job = sys.argv[1]
state.config_path = "/home/colab/work/" + job + ".json"
state.client.colab_domain = "http://host.docker.internal:%d"
state.store.add(SessionState(name=job, token="initial", url="https://example.invalid", endpoint="host-"+job))
usage()
sessions_command()
assert list(state.store.list()) == [job]
`, oauthPort)
	for _, job := range []string{"a", "b"} {
		code, out, stderr = runGuestInput(sessionCheck, "--no-input", "connect", shareName, "--", "python3", "-", job)
		if code != 0 || !strings.Contains(out, "88.50 compute units") || !strings.Contains(out, "["+job+"] host-"+job) || !strings.Contains(out, "[?] host-") {
			t.Fatalf("session %s: %d %q %s", job, code, out, stderr)
		}
	}
	code, out, stderr = runGuestInput("a b'c\n", "connect", shareName, "--", "sh", "-c", "cat; exit 42")
	if code != 42 || out != "a b'c\n" {
		t.Fatalf("SSH stdin/exit: %d %q %s", code, out, stderr)
	}
	if code, _, _ := runHost("auth", "--logout"); code == 0 {
		t.Fatal("logout ignored active broker")
	}

	// 6. Pause broker -> guest colab_cli must fail fast with clean host-denied message.
	code, _, stderr = runHost("pause", shareName)
	if code != 0 {
		t.Fatalf("host pause failed: code=%d stderr=%s", code, stderr)
	}
	if msg, err := exec.CommandContext(ctx, rt.Bin, "restart", sh.BrokerContainer).CombinedOutput(); err != nil {
		t.Fatalf("restart broker: %v %s", err, msg)
	}
	if err := container.NewBrokerClient(sh.AdminPort, sh.AdminSecret).WaitReady(ctx, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = runGuest("--no-input", "connect", shareName, "--", "colab", "usage")
	if code == 0 || strings.Contains(out, "authorization code") || !strings.Contains(stderr, "paused by host") {
		t.Fatalf("expected paused denial on guest colab call, got code=%d out=%q stderr=%q", code, out, stderr)
	}

	// 7. Resume broker -> guest colab_cli succeeds immediately again.
	code, _, stderr = runHost("resume", shareName)
	if code != 0 {
		t.Fatalf("host resume failed: code=%d stderr=%s", code, stderr)
	}
	code, out, stderr = runGuest("connect", shareName, "--", "python3", "-c", pyCheck)
	if code != 0 || !strings.Contains(out, "ya29.e2e-access-") {
		t.Fatalf("expected guest colab call to succeed after resume: code=%d out=%q stderr=%q", code, out, stderr)
	}

	// 7b. Live TTL update: set 1s expiry -> verify denial -> clear TTL -> verify recovery.
	code, _, stderr = runHost("ttl", shareName, "1s")
	if code != 0 {
		t.Fatalf("host ttl 1s failed: code=%d stderr=%s", code, stderr)
	}
	time.Sleep(1500 * time.Millisecond)
	code, out, stderr = runGuest("connect", shareName, "--", "python3", "-c", pyCheck)
	if code == 0 || !strings.Contains(stderr, "TTL has expired") {
		t.Fatalf("expected TTL expiry denial, got code=%d out=%q stderr=%q", code, out, stderr)
	}
	code, _, stderr = runHost("ttl", shareName, "0")
	if code != 0 {
		t.Fatalf("host ttl 0 failed: code=%d stderr=%s", code, stderr)
	}
	code, out, stderr = runGuest("connect", shareName, "--", "python3", "-c", pyCheck)
	if code != 0 || !strings.Contains(out, "ya29.e2e-access-") {
		t.Fatalf("expected guest colab call to recover after clearing TTL: code=%d out=%q stderr=%q", code, out, stderr)
	}

	// 8. Live key add & ephemeral key rotation WITHOUT restarting the container.
	extraKP, err := sshkeys.GenerateEd25519("friend-laptop")
	if err != nil {
		t.Fatalf("generate extra key: %v", err)
	}
	extraPriv := filepath.Join(t.TempDir(), "extra_id_ed25519")
	if err := os.WriteFile(extraPriv, extraKP.PrivatePEM, 0o600); err != nil {
		t.Fatalf("write extra key: %v", err)
	}
	code, _, stderr = runHost("keys", "add", shareName, "--pubkey", extraKP.PublicKey)
	if code != 0 {
		t.Fatalf("keys add failed: code=%d stderr=%s", code, stderr)
	}
	sshExtra := exec.CommandContext(ctx, "ssh",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+guestKHPath,
		"-o", "IdentitiesOnly=yes",
		"-i", extraPriv,
		"-p", fmt.Sprintf("%d", upRes.Endpoints[0].Port),
		fmt.Sprintf("colab@%s", upRes.Endpoints[0].Host),
		"echo", "EXTRA_KEY_OK",
	)
	extraOut, err := sshExtra.CombinedOutput()
	if err != nil || !strings.Contains(string(extraOut), "EXTRA_KEY_OK") {
		t.Fatalf("live-added key ssh failed: err=%v out=%s", err, string(extraOut))
	}

	if code, _, stderr := runHost("keys", "rm", shareName, extraKP.Fingerprint); code != 0 {
		t.Fatal(stderr)
	}
	if msg, err := exec.CommandContext(ctx, "ssh", sshExtra.Args[1:]...).CombinedOutput(); err == nil || !strings.Contains(string(msg), "Permission denied") {
		t.Fatalf("expected removed key to be rejected: %v %s", err, msg)
	}

	// Rotate ephemeral key -> old guest profile must now be rejected, new invite succeeds.
	code, rotOut, stderr := runHost("invite", shareName, "--rotate-key", "--format", "token")
	if code != 0 {
		t.Fatalf("invite --rotate-key failed: code=%d stderr=%s", code, stderr)
	}
	newToken := strings.TrimSpace(rotOut)
	code, _, _ = runGuest("connect", shareName, "--", "echo", "SHOULD_FAIL")
	if code == 0 {
		t.Fatal("expected old ephemeral key to be rejected after --rotate-key")
	}
	code, out, stderr = runGuest("connect", newToken, "--", "echo", "ROTATED_OK")
	if code != 0 || !strings.Contains(out, "ROTATED_OK") {
		t.Fatalf("new rotated token ssh failed: code=%d out=%q stderr=%q", code, out, stderr)
	}

	// 9. Verify SFTP/SCP file upload into /home/colab/work works cleanly.
	localFile := filepath.Join(t.TempDir(), "train.py")
	if err := os.WriteFile(localFile, []byte("print('hello colab')\n"), 0o644); err != nil {
		t.Fatalf("write train.py: %v", err)
	}
	scpCmd := exec.CommandContext(ctx, "scp",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+guestKHPath,
		"-o", "IdentitiesOnly=yes",
		"-i", guestIDPath,
		"-P", fmt.Sprintf("%d", upRes.Endpoints[0].Port),
		localFile,
		fmt.Sprintf("colab@%s:~/work/train.py", upRes.Endpoints[0].Host),
	)
	if out, err := scpCmd.CombinedOutput(); err != nil {
		t.Fatalf("scp upload failed: err=%v out=%s", err, string(out))
	}
	code, out, stderr = runGuest("connect", shareName, "--", "cat", "/home/colab/work/train.py")
	if code != 0 || !strings.Contains(out, "hello colab") {
		t.Fatalf("uploaded file verify failed: code=%d out=%q stderr=%q", code, out, stderr)
	}

	if code, _, stderr := runGuest("connect", shareName, "--save-only", "--ssh-config"); code != 0 {
		t.Fatal(stderr)
	}
	alias := "colab-share-" + shareName
	download := filepath.Join(t.TempDir(), "copy.py")
	if msg, err := exec.CommandContext(ctx, "scp", "-F", filepath.Join(guestHome, ".ssh", "config.d", alias+".conf"), alias+":work/train.py", download).CombinedOutput(); err != nil {
		t.Fatalf("scp via saved alias: %v %s", err, msg)
	}
	if got, err := os.ReadFile(download); err != nil || string(got) != "print('hello colab')\n" {
		t.Fatalf("bad download: %v %q", err, got)
	}

	// A regular down must remove the broker credential but keep the job files.
	if code, _, stderr := runHost("down", shareName); code != 0 {
		t.Fatal(stderr)
	}
	if _, err := os.Stat(store.ShareBrokerAuthPath(shareName)); !os.IsNotExist(err) {
		t.Fatal("broker auth remains after down")
	}
	code, upStdout, stderr = runHost("up", shareName, "--transport", "ssh", "--bind", "127.0.0.1", "--json")
	if code != 0 || json.Unmarshal([]byte(upStdout), &upRes) != nil {
		t.Fatalf("reopen share failed: %s", stderr)
	}
	code, out, stderr = runGuest("connect", upRes.InviteToken, "--", "cat", "work/train.py")
	if code != 0 || !strings.Contains(out, "hello colab") {
		t.Fatalf("missing retained file: %s", stderr)
	}
	if code, _, _ := runHost("down", shareName, "--purge", "--no-input"); code != 2 {
		t.Fatal("noninteractive purge requires force")
	}

	// 10. Clean teardown with --purge --force.
	code, _, stderr = runHost("down", shareName, "--purge", "--force")
	if code != 0 {
		t.Fatalf("down --purge failed: code=%d stderr=%s", code, stderr)
	}

	if err := exec.CommandContext(ctx, rt.Bin, "volume", "inspect", sh.HomeVolume).Run(); err == nil {
		t.Fatal("home volume remains after purge")
	}
}
