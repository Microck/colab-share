package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	colabshare "github.com/Microck/colab-share"
	"github.com/Microck/colab-share/internal/state"
)

const (
	cloudflaredImage = "docker.io/cloudflare/cloudflared:2026.12.2"
	quickTunnelZone  = "trycloudflare.com"
	tunnelMetrics    = ":20241"
)

var quickTunnelHost = regexp.MustCompile(`^[a-z0-9-]+\.trycloudflare\.com$`)

// startWeb runs the browser terminal and the Cloudflare tunnel that publishes it.
// Neither container gets a credential, and neither publishes a port on the host.
func (r *Runtime) startWeb(ctx context.Context, opts StartOptions) error {
	sh := opts.Share
	tag, err := r.ensureWebImage(ctx, opts.Rebuild, opts.ProgressOut)
	if err != nil {
		return err
	}
	locked := []string{
		"-d",
		"--restart", "unless-stopped",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=64",
		"--network", sh.NetworkName,
	}
	web := append([]string{
		"--name", sh.WebContainer,
		"--network-alias", "web",
		"--memory=128m",
		"-e", "COLAB_SHARE_NAME=" + sh.Name,
		"-e", "COLAB_SHARE_SSH_ADDR=" + sh.SandboxContainer + ":2222",
	}, locked...)
	if _, err := runContainer(ctx, r.Bin, append(web, tag)); err != nil {
		return fmt.Errorf("start web page container: %w", err)
	}
	tunnel := append([]string{"--name", sh.TunnelContainer, "--memory=256m"}, locked...)
	tunnel = append(tunnel, cloudflaredImage, "tunnel", "--no-autoupdate", "--metrics", "0.0.0.0"+tunnelMetrics, "--url", "http://web:8080")
	if _, err := runContainer(ctx, r.Bin, tunnel); err != nil {
		return fmt.Errorf("start Cloudflare tunnel container: %w", err)
	}

	deadline := time.Now().Add(time.Minute)
	var lastErr error
	for time.Now().Before(deadline) {
		var host string
		if host, lastErr = r.TunnelHost(ctx, sh); lastErr == nil {
			sh.Endpoints = webEndpoints(host)
			return nil
		}
		// This can last more than 20 minutes, so stop instead of retrying.
		if strings.Contains(r.tunnelLogs(ctx, sh), "failed with status 429") {
			return errors.New("Cloudflare is limiting new links from your network; try again in an hour or so, or share over SSH without --web")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("Cloudflare did not return a link (%v):\n%s", lastErr, lastLines(r.tunnelLogs(ctx, sh), 20))
}

func webEndpoints(host string) []state.Endpoint {
	return []state.Endpoint{{Kind: "web", Host: host, Port: 443}}
}

// TunnelHost asks cloudflared for its current host name, which changes each time
// the container starts. The tunnel publishes no port on the host, so the sandbox
// makes the request. Don't read the name from cloudflared's log: that also holds
// the URLs of failed requests, which strangers can choose.
func (r *Runtime) TunnelHost(ctx context.Context, sh *state.Share) (string, error) {
	out, err := runCapture(ctx, r.Bin, "exec", "--user", "65534", sh.SandboxContainer,
		"curl", "-q", "-fsS", "--max-time", "3", "http://"+sh.TunnelContainer+tunnelMetrics+"/quicktunnel")
	if err != nil {
		return "", err
	}
	return parseTunnelHost(out)
}

func parseTunnelHost(reply string) (string, error) {
	var tunnel struct {
		Hostname string `json:"hostname"`
	}
	if err := json.Unmarshal([]byte(reply), &tunnel); err != nil {
		return "", err
	}
	if !quickTunnelHost.MatchString(tunnel.Hostname) {
		return "", fmt.Errorf("unexpected host name %q", tunnel.Hostname)
	}
	return tunnel.Hostname, nil
}

// RefreshWebLink updates the saved link if the tunnel restarted. It reports
// whether anything changed.
func (r *Runtime) RefreshWebLink(ctx context.Context, sh *state.Share) bool {
	host, err := r.TunnelHost(ctx, sh)
	if err != nil || (len(sh.Endpoints) > 0 && sh.Endpoints[0].Host == host) {
		return false
	}
	sh.Endpoints = webEndpoints(host)
	return true
}

func (r *Runtime) tunnelLogs(ctx context.Context, sh *state.Share) string {
	var out bytes.Buffer
	_ = r.Logs(ctx, sh.TunnelContainer, 200, false, &out, &out)
	return out.String()
}

func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// WaitWebLink waits until the link works from the internet.
//
// It asks Cloudflare's own name servers first. A new name can take minutes to
// appear, and an early "no such name" would stay in this machine's DNS cache.
func WaitWebLink(ctx context.Context, sh *state.Share, timeout time.Duration) error {
	if len(sh.Endpoints) == 0 {
		return errors.New("the share has no link yet")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host := sh.Endpoints[0].Host
	var lastErr error
	for {
		addr, err := lookupAtSource(ctx, host)
		if err == nil {
			err = checkWebLink(ctx, host, addr, sh.Name)
		}
		if err == nil {
			return nil
		}
		if ctx.Err() == nil {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return errors.Join(lastErr, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

func lookupAtSource(ctx context.Context, host string) (string, error) {
	servers, err := net.DefaultResolver.LookupNS(ctx, quickTunnelZone)
	if err != nil {
		return "", err
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(servers[0].Host, "53"))
	}}
	// The final dot stops the resolver from trying local search domains.
	addrs, err := resolver.LookupNetIP(ctx, "ip4", host+".")
	if err != nil {
		return "", err
	}
	return addrs[0].String(), nil
}

func checkWebLink(ctx context.Context, host, addr, name string) error {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(addr, "443"))
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/status", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var st struct {
		Name   string `json:"name"`
		Closed bool   `json:"closed"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&st) != nil || st.Name != name || st.Closed {
		return fmt.Errorf("the link answered HTTP %d but the page is not ready", resp.StatusCode)
	}
	return nil
}

func (r *Runtime) ensureWebImage(ctx context.Context, rebuild bool, out io.Writer) (string, error) {
	hash, err := hashEmbedFS(colabshare.WebImage, ".")
	if err != nil {
		return "", err
	}
	tag := "colab-share-web:" + hash[:12]
	if !rebuild && r.imageExists(ctx, tag) {
		return tag, nil
	}
	if out != nil {
		fmt.Fprintf(out, "Building web page image (%s)...\n", tag)
	}
	dir, err := os.MkdirTemp("", "colab-share-web-build-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	if err := extractEmbedFS(colabshare.WebImage, ".", dir); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, r.Bin, "build", "-f", filepath.Join(dir, "internal", "web", "Dockerfile"), "-t", tag, dir)
	if err := runBuildCommand(cmd, out); err != nil {
		return "", fmt.Errorf("build web page image: %w", err)
	}
	return tag, nil
}
