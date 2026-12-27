package container

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Microck/colab-share/internal/broker"
	"github.com/Microck/colab-share/internal/state"
)

//go:embed all:assets
var sandboxAssets embed.FS

// Runtime wraps a Docker-compatible CLI (docker or podman).
type Runtime struct {
	Bin           string `json:"bin"`
	Name          string `json:"name"`
	ServerVersion string `json:"server_version,omitempty"`
}

// StartOptions configures container creation for one share.
type StartOptions struct {
	Share       *state.Share
	HostAuth    *state.HostAuth
	Store       *state.Store
	Rebuild     bool
	TSAuthKey   string
	ExtraHosts  []string
	ColabURL    string
	ProgressOut io.Writer
	OnTSAuthURL func(url string)
}

// LiveStatus captures real-time container and broker state for a share.
type LiveStatus struct {
	SandboxRunning bool           `json:"sandbox_running"`
	SandboxState   string         `json:"sandbox_state"`
	BrokerRunning  bool           `json:"broker_running"`
	BrokerState    string         `json:"broker_state"`
	TSRunning      bool           `json:"ts_running,omitempty"`
	TSState        string         `json:"ts_state,omitempty"`
	WebState       string         `json:"web_state,omitempty"`
	TunnelState    string         `json:"tunnel_state,omitempty"`
	ActiveSSHSess  int            `json:"active_ssh_sessions"`
	Broker         *broker.Status `json:"broker,omitempty"`
	BrokerError    string         `json:"broker_error,omitempty"`
}

// DetectRuntime finds an available container CLI (docker or podman) and verifies
// its daemon is responsive.
func DetectRuntime(ctx context.Context, preference string) (*Runtime, error) {
	pref := strings.ToLower(strings.TrimSpace(preference))
	if pref == "" || pref == "auto" {
		if env := strings.ToLower(strings.TrimSpace(os.Getenv("COLAB_SHARE_RUNTIME"))); env != "" {
			pref = env
		}
	}

	candidates := []string{"docker", "podman"}
	if pref != "" && pref != "auto" {
		if pref != "docker" && pref != "podman" {
			return nil, fmt.Errorf("unknown container runtime %q", pref)
		}
		candidates = []string{pref}
	}

	var errs []string
	for _, name := range candidates {
		bin, err := exec.LookPath(name)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: not installed", name))
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := runCapture(tctx, bin, "version", "--format", "{{.Server.Version}}")
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: daemon unreachable (%s)", name, strings.TrimSpace(err.Error())))
			continue
		}
		return &Runtime{
			Bin:           bin,
			Name:          name,
			ServerVersion: strings.TrimSpace(out),
		}, nil
	}

	return nil, fmt.Errorf("no working container runtime found (%s); start Docker Desktop or Podman and retry", strings.Join(errs, "; "))
}

// ImageTags computes deterministic content-addressed tags for the embedded
// sandbox and broker images so rebuilds only trigger when assets change.
func ImageTags() (sandboxTag string, brokerTag string, err error) {
	sHash, err := hashEmbedFS(sandboxAssets, "assets")
	if err != nil {
		return "", "", err
	}
	bHash, err := hashEmbedFS(broker.BuildAssets, ".")
	if err != nil {
		return "", "", err
	}
	return "colab-share-sandbox:" + sHash[:12], "colab-share-broker:" + bHash[:12], nil
}

// EnsureImages builds the broker and sandbox images when missing or when
// rebuild is true.
func (r *Runtime) EnsureImages(ctx context.Context, rebuild bool, out io.Writer) (sandboxTag, brokerTag string, err error) {
	sandboxTag, brokerTag, err = ImageTags()
	if err != nil {
		return "", "", err
	}

	if rebuild || !r.imageExists(ctx, brokerTag) {
		if out != nil {
			fmt.Fprintf(out, "Building auth broker image (%s)...\n", brokerTag)
		}
		if err := r.buildBrokerImage(ctx, brokerTag, out); err != nil {
			return "", "", fmt.Errorf("build broker image: %w", err)
		}
	}

	if rebuild || !r.imageExists(ctx, sandboxTag) {
		if out != nil {
			fmt.Fprintf(out, "Building Colab CLI sandbox image (%s)...\n", sandboxTag)
		}
		if err := r.buildSandboxImage(ctx, sandboxTag, out); err != nil {
			return "", "", fmt.Errorf("build sandbox image: %w", err)
		}
	}

	return sandboxTag, brokerTag, nil
}

// StartShare launches the isolated network, broker, optional Tailscale node
// sidecar, and hardened SSH sandbox for a share.
func (r *Runtime) StartShare(ctx context.Context, opts StartOptions) error {
	sh := opts.Share
	if sh == nil || opts.HostAuth == nil || opts.Store == nil {
		return errors.New("StartShare requires share, host auth, and store")
	}

	sandboxTag, brokerTag, err := r.EnsureImages(ctx, opts.Rebuild, opts.ProgressOut)
	if err != nil {
		return err
	}

	// 1. Private bridge network isolating broker <-> sandbox traffic.
	if _, err := runCapture(ctx, r.Bin, "network", "create", sh.NetworkName); err != nil {
		return fmt.Errorf("create network %s: %w", sh.NetworkName, err)
	}

	// 2. Stage broker-only OAuth credentials. Host isolation is enforced by the
	// 0700 state root (~/.config/colab-share); the mounted leaf directory and
	// file use 0755/0444 so non-root uid 65532 inside the scratch broker
	// container can traverse and read /run/secrets/auth.json on Linux and macOS.
	brokerAuthDir := opts.Store.ShareBrokerAuthDir(sh.Name)
	if err := os.MkdirAll(brokerAuthDir, 0o755); err != nil {
		return fmt.Errorf("create broker auth dir: %w", err)
	}
	if err := os.Chmod(brokerAuthDir, 0o755); err != nil {
		return fmt.Errorf("chmod broker auth dir: %w", err)
	}
	authBytes, err := json.MarshalIndent(opts.HostAuth, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal broker auth: %w", err)
	}
	brokerAuthFile := opts.Store.ShareBrokerAuthPath(sh.Name)
	if err := state.WritePrivateFile(brokerAuthFile, authBytes); err != nil {
		return fmt.Errorf("write broker auth file: %w", err)
	}
	if err := os.Chmod(brokerAuthFile, 0o444); err != nil {
		return err
	}

	// 3. Start isolated auth broker container (scratch, non-root, zero caps).
	brokerArgs := []string{
		"-d",
		"--name", sh.BrokerContainer,
		"--restart", "unless-stopped",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--memory=64m",
		"--cpus=0.5",
		"--pids-limit=32",
		"--network", sh.NetworkName,
		"--network-alias", "broker",
		"-p", fmt.Sprintf("127.0.0.1:%d:8788", sh.AdminPort),
		"-v", brokerAuthDir + ":/run/secrets:ro",
		"-e", "COLAB_SHARE_AUTH_FILE=/run/secrets/auth.json",
	}
	if sh.ExpiresAt != nil {
		brokerArgs = append(brokerArgs, "-e", "COLAB_SHARE_EXPIRES_AT="+sh.ExpiresAt.UTC().Format(time.RFC3339))
	}
	for _, hostMap := range opts.ExtraHosts {
		brokerArgs = append(brokerArgs, "--add-host", hostMap)
	}
	if sh.UnitLimit > 0 {
		brokerArgs = append(brokerArgs, "-e", fmt.Sprintf("COLAB_SHARE_LIMIT=%g", sh.UnitLimit))
	}
	if opts.ColabURL != "" {
		brokerArgs = append(brokerArgs, "-e", "COLAB_SHARE_COLAB_URL="+opts.ColabURL)
	}
	brokerArgs = append(brokerArgs, brokerTag)

	if _, err := runContainer(ctx, r.Bin, brokerArgs, "COLAB_SHARE_BROKER_SECRET="+sh.BrokerSecret, "COLAB_SHARE_ADMIN_SECRET="+sh.AdminSecret); err != nil {
		return fmt.Errorf("start broker container: %w", err)
	}

	bc := NewBrokerClient(sh.AdminPort, sh.AdminSecret)
	if err := bc.WaitReady(ctx, 10*time.Second); err != nil {
		return err
	}

	// 4. Optional isolated Tailscale userspace node sidecar.
	if sh.Transport == state.TransportTailscaleNode {
		if err := r.startTailscaleSidecar(ctx, opts); err != nil {
			return err
		}
	}

	// 5. Start hardened SSH + Colab CLI sandbox container.
	// Note: rootfs is read-only; only /home/colab volume and bounded tmpfs
	// mounts (/tmp, /run) are writable. Capabilities are limited to the exact
	// minimal set required by OpenSSH privilege separation and volume init.
	sandboxArgs := []string{
		"-d",
		"--name", sh.SandboxContainer,
		"--restart", "unless-stopped",
		"--read-only",
		"--cap-drop=ALL",
		"--cap-add=CHOWN",
		"--cap-add=DAC_OVERRIDE",
		"--cap-add=FOWNER",
		"--cap-add=SETUID",
		"--cap-add=SETGID",
		"--cap-add=SYS_CHROOT",
		"--security-opt=no-new-privileges:true",
		"--memory=" + sh.Memory,
		"--cpus=" + sh.CPUs,
		"--pids-limit=128",
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
		"--tmpfs", "/run:rw,nosuid,nodev,size=16m",
		"-v", sh.HomeVolume + ":/home/colab",
		"-v", opts.Store.ShareAuthorizedKeysDir(sh.Name) + ":/etc/colab-share/auth:ro",
		"-v", opts.Store.ShareHostKeyDir(sh.Name) + ":/etc/colab-share/private/hostkey:ro",
		"-e", "COLAB_SHARE_BROKER_URL=http://broker:8787",
		"-e", "COLAB_SHARE_NAME=" + sh.Name,
	}
	if sh.Transport == state.TransportTailscaleNode {
		sandboxArgs = append(sandboxArgs, "--network", "container:"+sh.TSContainer)
	} else {
		sandboxArgs = append(sandboxArgs, "--network", sh.NetworkName, "--hostname", "sandbox")
		if sh.Transport != state.TransportWeb {
			bind := sh.BindIP
			if bind == "" {
				bind = "0.0.0.0"
			}
			sandboxArgs = append(sandboxArgs, "-p", fmt.Sprintf("%s:%d:2222", bind, sh.Port))
		}
		for _, hostMap := range opts.ExtraHosts {
			sandboxArgs = append(sandboxArgs, "--add-host", hostMap)
		}
	}
	sandboxArgs = append(sandboxArgs, sandboxTag)

	if _, err := runContainer(ctx, r.Bin, sandboxArgs, "COLAB_SHARE_BROKER_TOKEN="+sh.BrokerSecret); err != nil {
		return fmt.Errorf("start sandbox container: %w", err)
	}

	// Wait until sshd is accepting connections before returning to the user.
	switch sh.Transport {
	case state.TransportTailscaleNode, state.TransportWeb:
		if err := r.waitContainerSSH(ctx, sh.SandboxContainer, 15*time.Second); err != nil {
			return err
		}
	default:
		probeHost := sh.BindIP
		if probeHost == "" || probeHost == "0.0.0.0" || probeHost == "::" {
			probeHost = "127.0.0.1"
		}
		if err := waitSSHBanner(ctx, net.JoinHostPort(probeHost, fmt.Sprintf("%d", sh.Port)), 20*time.Second); err != nil {
			return fmt.Errorf("sandbox sshd did not become ready on %s:%d: %w", probeHost, sh.Port, err)
		}
	}

	if sh.Transport == state.TransportWeb {
		return r.startWeb(ctx, opts)
	}
	return nil
}

func (r *Runtime) startTailscaleSidecar(ctx context.Context, opts StartOptions) error {
	sh := opts.Share
	tsConfigDir := opts.Store.ShareTSConfigDir(sh.Name)
	if err := os.MkdirAll(tsConfigDir, 0o755); err != nil {
		return fmt.Errorf("create tailscale config dir: %w", err)
	}
	serveCfg := map[string]any{
		"TCP": map[string]any{
			"22": map[string]string{
				"TCPForward": "127.0.0.1:2222",
			},
		},
	}
	serveJSON, _ := json.MarshalIndent(serveCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(tsConfigDir, "serve.json"), serveJSON, 0o644); err != nil {
		return fmt.Errorf("write tailscale serve.json: %w", err)
	}

	if opts.ProgressOut != nil {
		fmt.Fprintf(opts.ProgressOut, "Starting isolated Tailscale node (%s)...\n", sh.TSHostname)
	}

	args := []string{
		"-d",
		"--name", sh.TSContainer,
		"--hostname", sh.TSHostname,
		"--restart", "unless-stopped",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--memory=128m",
		"--pids-limit=64",
		"--network", sh.NetworkName,
		"-v", sh.TSVolume + ":/var/lib/tailscale",
		"-v", tsConfigDir + ":/config:ro",
		"-e", "TS_USERSPACE=true",
		"-e", "TS_HOSTNAME=" + sh.TSHostname,
		"-e", "TS_STATE_DIR=/var/lib/tailscale",
		"-e", "TS_SERVE_CONFIG=/config/serve.json",
		"-e", "TS_ACCEPT_DNS=false",
	}
	var secrets []string
	if opts.TSAuthKey != "" {
		secrets = append(secrets, "TS_AUTHKEY="+opts.TSAuthKey)
	}
	args = append(args, "docker.io/tailscale/tailscale:stable")

	if _, err := runContainer(ctx, r.Bin, args, secrets...); err != nil {
		return fmt.Errorf("start tailscale sidecar container: %w", err)
	}

	// Poll until Tailscale reports Running, surfacing interactive AuthURL once.
	deadline := time.Now().Add(3 * time.Minute)
	shownAuthURL := ""
	for time.Now().Before(deadline) {
		out, err := runCapture(ctx, r.Bin, "exec", sh.TSContainer, "tailscale", "status", "--json")
		if err == nil {
			var st struct {
				BackendState string `json:"BackendState"`
				AuthURL      string `json:"AuthURL"`
				Self         *struct {
					DNSName      string   `json:"DNSName"`
					TailscaleIPs []string `json:"TailscaleIPs"`
				} `json:"Self"`
			}
			if json.Unmarshal([]byte(out), &st) == nil {
				if st.AuthURL != "" && st.AuthURL != shownAuthURL {
					shownAuthURL = st.AuthURL
					if opts.OnTSAuthURL != nil {
						opts.OnTSAuthURL(st.AuthURL)
					}
				}
				if st.BackendState == "Running" && st.Self != nil && len(st.Self.TailscaleIPs) > 0 {
					sh.TSNodeDNS = strings.TrimSuffix(st.Self.DNSName, ".")
					sh.TSNodeIP = st.Self.TailscaleIPs[0]
					sh.Endpoints = nil
					if sh.TSNodeDNS != "" {
						sh.Endpoints = append(sh.Endpoints, state.Endpoint{Kind: "tailscale-node", Host: sh.TSNodeDNS, Port: 22})
					}
					if sh.TSNodeIP != "" {
						sh.Endpoints = append(sh.Endpoints, state.Endpoint{Kind: "tailscale-node", Host: sh.TSNodeIP, Port: 22})
					}
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
	return errors.New("timed out waiting for isolated Tailscale node to authenticate (check 'colab-share logs')")
}

// InspectShare checks live container states, active SSH session count, and
// broker telemetry for a share.
func (r *Runtime) InspectShare(ctx context.Context, sh *state.Share) LiveStatus {
	live := LiveStatus{}
	live.SandboxState, live.SandboxRunning = r.containerState(ctx, sh.SandboxContainer)
	live.BrokerState, live.BrokerRunning = r.containerState(ctx, sh.BrokerContainer)
	if sh.TSContainer != "" {
		live.TSState, live.TSRunning = r.containerState(ctx, sh.TSContainer)
	}
	if sh.WebContainer != "" {
		live.WebState, _ = r.containerState(ctx, sh.WebContainer)
		live.TunnelState, _ = r.containerState(ctx, sh.TunnelContainer)
	}
	if live.SandboxRunning {
		live.ActiveSSHSess = r.countSSHSessions(ctx, sh.SandboxContainer)
	}
	if live.BrokerRunning && sh.AdminPort > 0 {
		bc := NewBrokerClient(sh.AdminPort, sh.AdminSecret)
		if st, err := bc.Status(ctx); err == nil {
			live.Broker = st
		} else {
			live.BrokerError = err.Error()
		}
	}
	return live
}

// StopShare removes all containers and the private network for a share.
// When purge is true, persistent home and Tailscale volumes are also deleted.
func (r *Runtime) StopShare(ctx context.Context, sh *state.Share, store *state.Store, purge bool) error {
	var failures []error
	remove := func(name string, args ...string) {
		if name == "" {
			return
		}
		_, err := runCapture(ctx, r.Bin, append(args, name)...)
		if err != nil && !strings.Contains(err.Error(), "No such ") && !strings.Contains(err.Error(), " "+name+" not found") && !strings.HasSuffix(err.Error(), ": network not found") {
			failures = append(failures, err)
		}
	}
	for _, name := range []string{sh.TunnelContainer, sh.WebContainer, sh.SandboxContainer, sh.BrokerContainer, sh.TSContainer} {
		remove(name, "rm", "-fv")
	}
	remove(sh.NetworkName, "network", "rm")
	if purge {
		remove(sh.HomeVolume, "volume", "rm", "-f")
		remove(sh.TSVolume, "volume", "rm", "-f")
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	return os.RemoveAll(store.ShareBrokerAuthDir(sh.Name))
}

// Logs streams container stdout/stderr to the provided writers.
func (r *Runtime) Logs(ctx context.Context, containerName string, tail int, follow bool, stdout, stderr io.Writer) error {
	args := []string{"logs", "--tail", fmt.Sprintf("%d", tail)}
	if follow {
		args = append(args, "-f")
	}
	args = append(args, containerName)
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

func (r *Runtime) containerState(ctx context.Context, name string) (string, bool) {
	if name == "" {
		return "missing", false
	}
	out, err := runCapture(ctx, r.Bin, "inspect", "--format", "{{.State.Status}}", name)
	if err != nil {
		return "stopped", false
	}
	st := strings.TrimSpace(out)
	return st, st == "running"
}

func (r *Runtime) countSSHSessions(ctx context.Context, containerName string) int {
	out, err := runCapture(ctx, r.Bin, "top", containerName, "-eo", "args")
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "sshd: colab@") {
			count++
		}
	}
	return count
}

func (r *Runtime) imageExists(ctx context.Context, tag string) bool {
	_, err := runCapture(ctx, r.Bin, "image", "inspect", tag)
	return err == nil
}

func (r *Runtime) buildSandboxImage(ctx context.Context, tag string, out io.Writer) error {
	tmpDir, err := os.MkdirTemp("", "colab-share-sandbox-build-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if err := extractEmbedFS(sandboxAssets, "assets", tmpDir); err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, r.Bin, "build", "-f", filepath.Join(tmpDir, "Dockerfile.sandbox"), "-t", tag, tmpDir)
	return runBuildCommand(cmd, out)
}

func (r *Runtime) buildBrokerImage(ctx context.Context, tag string, out io.Writer) error {
	tmpDir, err := os.MkdirTemp("", "colab-share-broker-build-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	// Stage the exact embedded stdlib-only broker package into a minimal Go module.
	goMod := "module github.com/Microck/colab-share\n\ngo 1.27\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "internal", "broker", "cmd"), 0o755); err != nil {
		return err
	}

	copyEmbedded := func(src, dst string) error {
		data, err := broker.BuildAssets.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(tmpDir, dst), data, 0o644)
	}
	for _, name := range []string{"server.go", "proxy.go", "meter.go"} {
		if err := copyEmbedded(name, filepath.Join("internal", "broker", name)); err != nil {
			return err
		}
	}
	if err := copyEmbedded("cmd/main.go", filepath.Join("internal", "broker", "cmd", "main.go")); err != nil {
		return err
	}
	if err := copyEmbedded("Dockerfile", "Dockerfile"); err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, r.Bin, "build", "-f", filepath.Join(tmpDir, "Dockerfile"), "-t", tag, tmpDir)
	return runBuildCommand(cmd, out)
}

func runBuildCommand(cmd *exec.Cmd, out io.Writer) error {
	var buf bytes.Buffer
	if out != nil {
		cmd.Stdout = io.MultiWriter(out, &buf)
		cmd.Stderr = io.MultiWriter(out, &buf)
	} else {
		cmd.Stdout = &buf
		cmd.Stderr = &buf
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w\n%s", err, strings.TrimSpace(buf.String()))
	}
	return nil
}

func (r *Runtime) waitContainerSSH(ctx context.Context, containerName string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, err := runCapture(ctx, r.Bin, "exec", containerName, "python3", "-c",
			"import socket; s=socket.create_connection(('127.0.0.1',2222),1); s.settimeout(1); b=s.recv(16); s.close(); assert b.startswith(b'SSH-2.0-')")
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return errors.New("sandbox sshd inside container did not become ready in time")
}

// waitSSHBanner verifies sshd itself is emitting its SSH-2.0 identification
// banner rather than just checking TCP connect, because Docker's userland proxy
// accepts TCP handshakes before the container entrypoint execs sshd.
func waitSSHBanner(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
			buf := make([]byte, 16)
			n, rerr := conn.Read(buf)
			_ = conn.Close()
			if rerr == nil && strings.HasPrefix(string(buf[:n]), "SSH-2.0-") {
				return nil
			}
			if rerr != nil {
				lastErr = rerr
			} else {
				lastErr = fmt.Errorf("unexpected banner %q", string(buf[:n]))
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return lastErr
}

// Pass values through the environment so process listings contain only variable names.
func runContainer(ctx context.Context, bin string, args []string, secrets ...string) (string, error) {
	flags := []string{"run"}
	for _, secret := range secrets {
		name, _, _ := strings.Cut(secret, "=")
		flags = append(flags, "-e", name)
	}
	cmd := exec.CommandContext(ctx, bin, append(flags, args...)...)
	cmd.Env = append(os.Environ(), secrets...)
	return capture(cmd)
}

func runCapture(ctx context.Context, bin string, args ...string) (string, error) {
	return capture(exec.CommandContext(ctx, bin, args...))
}

func capture(cmd *exec.Cmd) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s %s: %s", filepath.Base(cmd.Path), cmd.Args[1], msg)
	}
	return stdout.String(), nil
}

func hashEmbedFS(efs embed.FS, root string) (string, error) {
	var paths []string
	err := fs.WalkDir(efs, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		data, err := efs.ReadFile(p)
		if err != nil {
			return "", err
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractEmbedFS(efs embed.FS, root, dstDir string) error {
	return fs.WalkDir(efs, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := efs.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
