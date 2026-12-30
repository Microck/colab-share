package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microck/colab-share/internal/auth"
	"github.com/Microck/colab-share/internal/cli"
	"github.com/Microck/colab-share/internal/container"
	"github.com/Microck/colab-share/internal/state"
)

// TestWebLink opens a share through a real Cloudflare quick tunnel, using OpenSSH
// and Google's own CLI. Only Google's servers are simulated.
func TestWebLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	colab := startColab(t)
	colab.guestRate = 3600 // one unit per second

	// ssh starts colab-share as its ProxyCommand, so this test needs the binary.
	self := filepath.Join(t.TempDir(), "colab-share")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", self, "../cmd/colab-share").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	hostDir, guestDir, home := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	runWith := func(ctx context.Context, dir string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		app := &cli.App{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
			AuthEndpoints: auth.Endpoints{TokenInfoURI: fmt.Sprintf("http://127.0.0.1:%d/tokeninfo", colab.port)},
			SkipPublicIP:  true,
			ExtraHosts:    []string{"host.docker.internal:host-gateway"},
			ColabURL:      fmt.Sprintf("http://host.docker.internal:%d", colab.port),
			SelfPath:      self,
		}
		code := app.Run(ctx, append([]string{"--state-dir", dir, "--no-input"}, args...))
		return code, out.String(), errOut.String()
	}
	run := func(dir string, args ...string) (int, string, string) { return runWith(ctx, dir, args...) }
	must := func(dir string, args ...string) string {
		t.Helper()
		code, out, errOut := run(dir, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, errOut)
		}
		return out
	}

	store, err := state.OpenStore(hostDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAuth(&state.HostAuth{
		ClientID: "cid", ClientSecret: "csec", RefreshToken: realRefreshSecret,
		TokenURI: fmt.Sprintf("http://host.docker.internal:%d/token", colab.port),
	}); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("web-%d", time.Now().UnixNano())
	defer func() {
		// The test's own context may have run out.
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		runWith(cleanup, hostDir, "down", name, "--purge", "--force")
	}()

	var up struct {
		Link  string `json:"link"`
		Error string `json:"link_error"`
	}
	if err := json.Unmarshal([]byte(must(hostDir, "up", name, "--web", "--limit", "20", "--json")), &up); err != nil {
		t.Fatal(err)
	}
	if up.Error != "" {
		// Cloudflare sometimes needs far longer than the command waits.
		t.Logf("link not published yet: %s", up.Error)
		sh, err := store.LoadShare(name)
		if err == nil {
			err = container.WaitWebLink(ctx, sh, 30*time.Minute)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasPrefix(up.Link, "https://") || !strings.Contains(up.Link, ".trycloudflare.com/#cs1_") {
		t.Fatalf("unexpected link: %+v", up)
	}
	sh, err := store.LoadShare(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{sh.SandboxContainer, sh.WebContainer, sh.TunnelContainer} {
		if out, err := exec.CommandContext(ctx, sh.Runtime, "port", c).CombinedOutput(); err != nil || len(bytes.TrimSpace(out)) != 0 {
			t.Fatalf("%s publishes a host port: %v %s", c, err, out)
		}
	}
	if link := strings.TrimSpace(must(hostDir, "invite", name)); link != up.Link {
		t.Fatalf("invite printed %q, want %q", link, up.Link)
	}

	// The guest sees the share's units and not the host's 88.5.
	if out := must(guestDir, "connect", up.Link, "--", "colab", "usage"); !strings.Contains(out, "balance: 20.00 compute units") || !strings.Contains(out, "Active assignments: 0") {
		t.Fatalf("unexpected usage: %s", out)
	}
	must(guestDir, "connect", name, "--save-only", "--ssh-config")
	script := filepath.Join(home, "train.py")
	if err := os.WriteFile(script, []byte("print('hi')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := "colab-share-" + name
	if out, err := exec.CommandContext(ctx, "scp", "-F", filepath.Join(home, ".ssh", "config.d", alias+".conf"), script, alias+":work/").CombinedOutput(); err != nil {
		t.Fatalf("scp over the link: %v %s", err, out)
	}

	waitFor := func(want string, limit time.Duration) {
		t.Helper()
		for end := time.Now().Add(limit); colab.runtimes() != want; time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				_, logs, _ := run(hostDir, "logs", name, "--component", "broker")
				t.Fatalf("runtimes are %q, want %q\n%s", colab.runtimes(), want, logs)
			}
		}
	}

	// The units run out after about 20 seconds. Only the guest's runtime stops.
	must(guestDir, "connect", name, "--", "colab", "new", "-s", "a", "--gpu", "T4")
	started := time.Now()
	code, out, warning := run(guestDir, "connect", name, "--", "colab", "usage")
	if code != 0 || !strings.Contains(out, "Usage rate: 3600.00/hr") || !strings.Contains(out, "Active assignments: 1") || !strings.Contains(warning, "Download your results now") {
		t.Fatalf("usage while running: %d %s %s", code, out, warning)
	}
	waitFor("host-gpu", 40*time.Second)
	t.Logf("stopped %v after the start command returned", time.Since(started).Round(time.Second))
	if code, _, errOut := run(guestDir, "connect", name, "--", "colab", "new", "-s", "b"); code == 0 || !strings.Contains(errOut, "used all its compute units") {
		t.Fatalf("started a runtime without units: %d %s", code, errOut)
	}

	// The timer closes the link and stops what is still running.
	must(hostDir, "limit", name, "100000")
	must(guestDir, "connect", name, "--", "colab", "new", "-s", "c")
	must(hostDir, "ttl", name, "3s")
	waitFor("host-gpu", 20*time.Second)
	time.Sleep(6 * time.Second)
	if code, _, errOut := run(guestDir, "connect", name, "--", "true"); code == 0 || !strings.Contains(errOut, "has closed") {
		t.Fatalf("the link is still open: %d %s", code, errOut)
	}
	must(hostDir, "ttl", name, "0") // and the host can open it again
	time.Sleep(6 * time.Second)
	must(guestDir, "connect", name, "--", "test", "-f", "work/train.py")

	must(hostDir, "down", name, "--purge", "--force")
	left, err := exec.CommandContext(ctx, sh.Runtime, "ps", "-aq", "--filter", "name="+strings.TrimSuffix(sh.HomeVolume, "-home")).CombinedOutput()
	if err != nil || len(bytes.TrimSpace(left)) != 0 {
		t.Fatalf("containers left behind: %v %s", err, left)
	}
}
