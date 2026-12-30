package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Microck/colab-share/internal/auth"
	"github.com/Microck/colab-share/internal/container"
	"github.com/Microck/colab-share/internal/invite"
	"github.com/Microck/colab-share/internal/netdetect"
	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
)

func (a *App) cmdDoctor(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("doctor", "USAGE:\n  colab-share doctor [--json]\n")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}

	rt, rtErr := container.DetectRuntime(ctx, opts.Runtime)
	netRep := netdetect.Probe(ctx, netdetect.Options{
		SkipPublicIPProbe: a.SkipPublicIP,
		PublicIPURLs:      a.PublicIPURLs,
	})

	store, storeErr := a.openStore(opts)
	var hostAuth *state.HostAuth
	var authErr string
	var ccu *auth.CCUInfo
	if storeErr == nil {
		if loaded, err := store.LoadAuth(); err == nil {
			hostAuth = loaded
			if tok, err := auth.RefreshAccessToken(ctx, loaded); err == nil {
				if info, err := auth.FetchCCUInfo(ctx, tok.AccessToken, a.AuthEndpoints.CCUInfoURI); err == nil {
					ccu = info
				}
			} else {
				authErr = err.Error()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			authErr = err.Error()
		}
	}

	payload := map[string]any{
		"runtime":     rt,
		"runtime_err": errString(rtErr),
		"auth": map[string]any{
			"configured": hostAuth != nil,
			"email":      authEmail(hostAuth),
			"source":     authSource(hostAuth),
			"scopes":     authScopes(hostAuth),
			"error":      authErr,
			"ccu":        ccu,
		},
		"network": netRep,
	}

	if opts.JSON {
		return a.writeJSON(payload)
	}

	fmt.Fprintln(a.Stdout, "colab-share doctor")
	fmt.Fprintln(a.Stdout, "")
	if rt != nil {
		fmt.Fprintf(a.Stdout, "  Container runtime : ok (%s %s)\n", rt.Name, rt.ServerVersion)
	} else {
		fmt.Fprintf(a.Stdout, "  Container runtime : missing (%v)\n", rtErr)
	}

	switch {
	case hostAuth != nil && authErr == "":
		extra := ""
		if ccu != nil {
			extra = fmt.Sprintf(", %.2f CCU available, %d active runtime(s)", ccu.CurrentBalance, ccu.AssignmentsCount)
		}
		fmt.Fprintf(a.Stdout, "  Google Colab auth : ok (%s via %s%s)\n", nonEmpty(hostAuth.Email, "authenticated"), nonEmpty(hostAuth.Source, "oauth2"), extra)
	case hostAuth != nil && authErr != "":
		fmt.Fprintf(a.Stdout, "  Google Colab auth : error (%s)\n", authErr)
	default:
		fmt.Fprintln(a.Stdout, "  Google Colab auth : not configured (run 'colab-share auth')")
	}

	if netRep.Tailscale.Running {
		fmt.Fprintf(a.Stdout, "  Tailscale         : running (%s / %s)\n", netRep.Tailscale.IPv4, nonEmpty(netRep.Tailscale.DNSName, "no-magicdns"))
	} else if netRep.Tailscale.Installed {
		fmt.Fprintf(a.Stdout, "  Tailscale         : installed but not running (%s)\n", nonEmpty(netRep.Tailscale.BackendState, "stopped"))
	} else {
		fmt.Fprintln(a.Stdout, "  Tailscale         : not installed (isolated --transport tailscale-node still works via container)")
	}

	fmt.Fprintf(a.Stdout, "  Network posture   : %s", netRep.Posture)
	if len(netRep.LANIPs) > 0 {
		fmt.Fprintf(a.Stdout, " (LAN: %s", strings.Join(netRep.LANIPs, ", "))
		if netRep.PublicIP != "" {
			fmt.Fprintf(a.Stdout, ", Public: %s", netRep.PublicIP)
		}
		fmt.Fprint(a.Stdout, ")")
	} else if netRep.PublicIP != "" {
		fmt.Fprintf(a.Stdout, " (Public: %s)", netRep.PublicIP)
	}
	fmt.Fprintln(a.Stdout, "")

	fmt.Fprintf(a.Stdout, "  Recommended mode  : --transport %s (bind %s)\n", netRep.RecommendedTransport, netRep.RecommendedBindIP)
	fmt.Fprintf(a.Stdout, "  Reason            : %s\n", netRep.Reason)
	if netRep.Hint != "" {
		fmt.Fprintf(a.Stdout, "  Tip               : %s\n", netRep.Hint)
	}
	return nil
}

func (a *App) cmdAuth(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("auth", `USAGE:
  colab-share auth [flags]

FLAGS:
  --import-adc             Import existing gcloud ADC credentials
  --import-file <path>     Import an authorized_user JSON file
  --allow-drive            Permit Google Drive access for login or import

A new login uses the client config of the installed Colab CLI.
Set COLAB_SHARE_OAUTH_CONFIG to use another one.
  --status                 Verify current host auth and show CCU balance
  --logout                 Remove stored host OAuth credentials
`)
	var importADC, allowDrive, statusOnly, logout bool
	var importFile string
	fs.BoolVar(&importADC, "import-adc", false, "Import gcloud ADC")
	fs.StringVar(&importFile, "import-file", "", "Import authorized_user JSON file")
	fs.BoolVar(&allowDrive, "allow-drive", false, "Allow Google Drive scope")
	fs.BoolVar(&statusOnly, "status", false, "Show auth status")
	fs.BoolVar(&logout, "logout", false, "Clear stored host credentials")

	flagArgs, posArgs := reorderFlags(args, map[string]bool{"--import-file": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	if len(posArgs) > 0 {
		return usageErr("unexpected argument %q", posArgs[0])
	}

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}

	if logout {
		shares, err := store.ListShares()
		if err != nil {
			return err
		}
		for _, sh := range shares {
			if _, err := os.Stat(store.ShareBrokerAuthPath(sh.Name)); err == nil {
				return failErr("run 'colab-share down %s' before logging out", sh.Name)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if err := store.DeleteAuth(); err != nil {
			return err
		}
		if opts.JSON {
			return a.writeJSON(map[string]any{"logged_out": true})
		}
		fmt.Fprintln(a.Stdout, "Cleared stored host Google Colab credentials.")
		return nil
	}

	if statusOnly {
		loaded, err := store.LoadAuth()
		if errors.Is(err, os.ErrNotExist) {
			if opts.JSON {
				return a.writeJSON(map[string]any{"configured": false})
			}
			return failErr("not authenticated (run 'colab-share auth')")
		}
		if err != nil {
			return err
		}
		tok, refreshErr := auth.RefreshAccessToken(ctx, loaded)
		var ccu *auth.CCUInfo
		if refreshErr == nil {
			ccu, _ = auth.FetchCCUInfo(ctx, tok.AccessToken, a.AuthEndpoints.CCUInfoURI)
		}
		if opts.JSON {
			return a.writeJSON(map[string]any{
				"configured": true,
				"email":      loaded.Email,
				"source":     loaded.Source,
				"scopes":     loaded.Scopes,
				"valid":      refreshErr == nil,
				"error":      errString(refreshErr),
				"ccu":        ccu,
			})
		}
		if refreshErr != nil {
			return failErr("stored credentials for %s failed refresh: %v", nonEmpty(loaded.Email, "unknown"), refreshErr)
		}
		fmt.Fprintf(a.Stdout, "Authenticated: %s (source: %s)\n", nonEmpty(loaded.Email, "unknown"), loaded.Source)
		if ccu != nil {
			fmt.Fprintf(a.Stdout, "CCU balance  : %.2f (rate: %.2f/hr, active runtimes: %d)\n", ccu.CurrentBalance, ccu.ConsumptionRateHourly, ccu.AssignmentsCount)
		}
		return nil
	}

	if importADC {
		adcPath := auth.DefaultADCPath()
		if adcPath == "" {
			return failErr("could not locate gcloud ADC credentials path")
		}
		return a.importAndSaveAuth(ctx, store, opts, adcPath, "adc", allowDrive)
	}

	if importFile != "" {
		return a.importAndSaveAuth(ctx, store, opts, importFile, "file", allowDrive)
	}

	hostAuth, err := a.runInteractiveAuth(ctx, store, opts, allowDrive)
	if err != nil {
		return err
	}
	if opts.JSON {
		return a.writeJSON(map[string]any{
			"authenticated": true,
			"email":         hostAuth.Email,
			"source":        hostAuth.Source,
			"scopes":        hostAuth.Scopes,
		})
	}
	fmt.Fprintf(a.Stdout, "Authenticated host as %s.\nNext: run 'colab-share up' to start an isolated sandbox.\n", nonEmpty(hostAuth.Email, "Google Colab user"))
	return nil
}

func (a *App) importAndSaveAuth(ctx context.Context, store *state.Store, opts GlobalOptions, path, source string, allowDrive bool) error {
	hostAuth, tok, err := auth.ImportAuthorizedUserFile(ctx, path, source, allowDrive, a.AuthEndpoints)
	if err != nil {
		return failErr("%v", err)
	}
	if err := store.SaveAuth(hostAuth); err != nil {
		return err
	}
	ccu, _ := auth.FetchCCUInfo(ctx, tok.AccessToken, a.AuthEndpoints.CCUInfoURI)
	if opts.JSON {
		return a.writeJSON(map[string]any{
			"authenticated": true,
			"email":         hostAuth.Email,
			"source":        hostAuth.Source,
			"scopes":        hostAuth.Scopes,
			"ccu":           ccu,
		})
	}
	fmt.Fprintf(a.Stdout, "Imported host credentials for %s from %s.\n", nonEmpty(hostAuth.Email, "Google Colab user"), path)
	if ccu != nil {
		fmt.Fprintf(a.Stdout, "CCU balance: %.2f (active runtimes: %d)\n", ccu.CurrentBalance, ccu.AssignmentsCount)
	}
	return nil
}

func (a *App) runInteractiveAuth(ctx context.Context, store *state.Store, opts GlobalOptions, allowDrive bool) (*state.HostAuth, error) {
	if opts.NoInput {
		return nil, usageErr("interactive auth disabled by --no-input; pass --import-adc or --import-file <path>")
	}

	// Offer one-key import when existing gcloud ADC or legacy colab-cli token exists.
	candidates := []struct {
		label  string
		path   string
		source string
	}{
		{"Google ADC", auth.DefaultADCPath(), "adc"},
		{"legacy colab-cli token", auth.LegacyColabTokenPath(), "file"},
	}
	for _, cand := range candidates {
		if cand.path == "" || !a.isInteractive(opts) {
			continue
		}
		if _, err := os.Stat(cand.path); err != nil {
			continue
		}
		ans, _ := a.promptLine(fmt.Sprintf("Found existing %s at %s. Import it? [y/N]: ", cand.label, cand.path))
		if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
			hostAuth, _, err := auth.ImportAuthorizedUserFile(ctx, cand.path, cand.source, allowDrive, a.AuthEndpoints)
			if err == nil {
				if err := store.SaveAuth(hostAuth); err != nil {
					return nil, err
				}
				return hostAuth, nil
			}
			fmt.Fprintf(a.Stderr, "%s import failed (%v); continuing...\n", cand.label, err)
		}
	}

	flow, err := auth.StartRemoteFlow(allowDrive, a.AuthEndpoints)
	if err != nil {
		return nil, err
	}

	fmt.Fprintln(a.Stderr, "\nOpen this URL in your browser to authorize Google Colab on this host:")
	fmt.Fprintf(a.Stderr, "\n  %s\n\n", flow.AuthURL)
	if !allowDrive {
		fmt.Fprintln(a.Stderr, "(Google Drive scope is omitted by default so guests cannot access your Drive.)")
	}
	code, err := a.promptLine("Paste the authorization code from Google: ")
	if err != nil {
		return nil, err
	}
	if code == "" {
		return nil, usageErr("no authorization code entered")
	}

	hostAuth, _, err := flow.ExchangeCode(ctx, code)
	if err != nil {
		return nil, failErr("OAuth code exchange failed: %v", err)
	}
	if err := store.SaveAuth(hostAuth); err != nil {
		return nil, err
	}
	return hostAuth, nil
}

func (a *App) cmdUp(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("up", `USAGE:
  colab-share up [name] [flags]

FLAGS:
  --web                    Print a link that opens the sandbox in a browser, through a Cloudflare tunnel
  --limit <units>          Compute units this share may spend (default: no limit)
  --transport <mode>       auto | ssh | tailscale | both | tailscale-node (default: auto)
  --port <port>            Host SSH port for ssh/tailscale/both (default: auto from 2222)
  --bind <ip>              Override host bind address
  --pubkey <key-or-path>   Authorize guest SSH public key or file (repeatable)
  --github <username>      Fetch and authorize SSH public keys from GitHub (repeatable)
  --ttl <duration>         Stop the share's runtimes and block Colab after this long (e.g. 4h, 30m; 0 = no timer)
  --memory <limit>         Sandbox memory limit (default: 512m)
  --cpus <limit>           Sandbox CPU limit (default: 1)
  --ts-authkey-file <path> Read Tailscale auth key for --transport tailscale-node from file
  --ts-hostname <name>     Tailscale node hostname for tailscale-node (default: colab-share-<name>)
  --rebuild                Rebuild broker and sandbox images even if cached
`)
	var transportStr, bindIP, ttlStr, memory, cpus, tsAuthKeyFile, tsHostname string
	var port int
	var rebuild, web bool
	var limitStr string
	var pubkeys, githubUsers stringSliceFlag

	fs.BoolVar(&web, "web", false, "Share through a browser link")
	fs.StringVar(&limitStr, "limit", "0", "Compute-unit limit")
	fs.StringVar(&transportStr, "transport", "auto", "Transport mode")
	fs.IntVar(&port, "port", 0, "Host SSH port")
	fs.StringVar(&bindIP, "bind", "", "Bind IP override")
	fs.Var(&pubkeys, "pubkey", "Guest SSH public key or file")
	fs.Var(&githubUsers, "github", "GitHub username for SSH keys")
	fs.StringVar(&ttlStr, "ttl", "", "Auto-expire auth broker after duration")
	fs.StringVar(&memory, "memory", "512m", "Sandbox memory limit")
	fs.StringVar(&cpus, "cpus", "1", "Sandbox CPU limit")
	fs.StringVar(&tsAuthKeyFile, "ts-authkey-file", "", "File containing Tailscale auth key")
	fs.StringVar(&tsHostname, "ts-hostname", "", "Tailscale device hostname")
	fs.BoolVar(&rebuild, "rebuild", false, "Force image rebuild")

	flagArgs, posArgs := reorderFlags(args, map[string]bool{
		"--limit":           true,
		"--transport":       true,
		"--port":            true,
		"--bind":            true,
		"--pubkey":          true,
		"--github":          true,
		"--ttl":             true,
		"--memory":          true,
		"--cpus":            true,
		"--ts-authkey-file": true,
		"--ts-hostname":     true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	if len(posArgs) > 1 {
		return usageErr("expected at most one share name, got %v", posArgs)
	}
	if web && (transportStr != "auto" || bindIP != "" || port != 0) {
		return usageErr("--web opens no SSH port, so it can't be used with --transport, --bind or --port")
	}
	unitLimit, err := parseUnits(limitStr)
	if err != nil {
		return err
	}

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}

	shareName := ""
	if len(posArgs) == 1 {
		shareName = strings.TrimSpace(posArgs[0])
	} else {
		existing, _ := store.ListShares()
		if len(existing) == 0 {
			shareName = "default"
		} else {
			suffix, err := state.RandomHex(2)
			if err != nil {
				return err
			}
			shareName = "share-" + suffix
		}
	}
	if err := state.ValidateShareName(shareName); err != nil {
		return usageErr("%v", err)
	}

	previous, err := store.LoadShare(shareName)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if previous != nil {
		if opts.Runtime != "" && opts.Runtime != "auto" && opts.Runtime != previous.Runtime {
			return failErr("share %q belongs to %s", shareName, previous.Runtime)
		}
		opts.Runtime = previous.Runtime
		if _, err := os.Stat(store.ShareBrokerAuthPath(shareName)); err == nil {
			return failErr("share %q is already configured. Run 'colab-share down %s' before restarting it", shareName, shareName)
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	rt, err := container.DetectRuntime(ctx, opts.Runtime)
	if err != nil {
		return failErr("%v", err)
	}

	hostAuth, err := store.LoadAuth()
	if errors.Is(err, os.ErrNotExist) {
		if !a.isInteractive(opts) {
			return failErr("host Google Colab auth is not configured; run 'colab-share auth' (or 'colab-share auth --import-adc') first")
		}
		fmt.Fprintln(a.Stderr, "No host Google Colab auth found yet. Starting one-time login...")
		hostAuth, err = a.runInteractiveAuth(ctx, store, opts, false)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	var ttlSeconds int64
	var expiresAt *time.Time
	if strings.TrimSpace(ttlStr) != "" && strings.TrimSpace(ttlStr) != "0" {
		d, err := time.ParseDuration(strings.TrimSpace(ttlStr))
		if err != nil || d <= 0 {
			return usageErr("invalid --ttl %q (examples: 2h, 45m, 24h)", ttlStr)
		}
		ttlSeconds = int64(d.Seconds())
		t := time.Now().UTC().Add(d)
		expiresAt = &t
	}

	transport := state.Transport(strings.ToLower(strings.TrimSpace(transportStr)))
	var netRep netdetect.Report
	if web {
		transport = state.TransportWeb
	} else {
		netRep = netdetect.Probe(ctx, netdetect.Options{
			SkipPublicIPProbe: a.SkipPublicIP,
			PublicIPURLs:      a.PublicIPURLs,
		})
	}
	switch transport {
	case state.TransportWeb:
		if !web {
			return usageErr("use --web instead of --transport web")
		}
	case state.TransportAuto:
		transport = netRep.RecommendedTransport
		if bindIP == "" && transport != state.TransportTailscaleNode {
			bindIP = netRep.RecommendedBindIP
		}
	case state.TransportSSH, state.TransportTailscale, state.TransportBoth, state.TransportTailscaleNode:
	default:
		return usageErr("invalid --transport %q (expected auto, ssh, tailscale, both, or tailscale-node)", transportStr)
	}

	if (transport == state.TransportTailscale || transport == state.TransportBoth) && (!netRep.Tailscale.Running || netRep.Tailscale.IPv4 == "") {
		return failErr("host Tailscale is not running (state: %s); run 'tailscale up' or use --transport tailscale-node for an isolated container node", nonEmpty(netRep.Tailscale.BackendState, "unavailable"))
	}

	if transport == state.TransportTailscale && bindIP != "" && bindIP != netRep.Tailscale.IPv4 {
		return usageErr("tailscale transport requires the host Tailscale address")
	}
	if bindIP == "" && transport != state.TransportTailscaleNode {
		switch transport {
		case state.TransportTailscale:
			bindIP = netRep.Tailscale.IPv4
		case state.TransportSSH, state.TransportBoth:
			bindIP = "0.0.0.0"
		}
	}

	if transport != state.TransportTailscaleNode && !web {
		if port == 0 {
			freePort, err := netdetect.PickFreePort(bindIP, 2222)
			if err != nil {
				return failErr("%v", err)
			}
			port = freePort
		} else if port < 1 || port > 65535 {
			return usageErr("invalid --port %d", port)
		}
	}

	adminPort, err := netdetect.PickFreePort("127.0.0.1", 0)
	if err != nil {
		return failErr("pick admin loopback port: %v", err)
	}
	brokerSecret, err := state.RandomHex(24)
	if err != nil {
		return err
	}
	adminSecret, err := state.RandomHex(24)
	if err != nil {
		return err
	}

	hostKP, err := sshkeys.GenerateEd25519("colab-share-host-" + shareName)
	if err != nil {
		return err
	}
	hostKeyDir := store.ShareHostKeyDir(shareName)
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		return fmt.Errorf("create host key dir: %w", err)
	}
	if err := state.WritePrivateFile(store.ShareHostKeyPath(shareName), hostKP.PrivatePEM); err != nil {
		return fmt.Errorf("write sandbox ssh host key: %w", err)
	}

	var authorized []sshkeys.AuthorizedEntry
	for _, pk := range pubkeys {
		entries, err := sshkeys.LoadPublicKeyInput(pk)
		if err != nil {
			return usageErr("load --pubkey %q: %v", pk, err)
		}
		authorized, _ = sshkeys.MergeEntries(authorized, entries)
	}
	for _, ghUser := range githubUsers {
		entries, err := sshkeys.FetchGitHubKeys(ctx, ghUser, a.GitHubBaseURL)
		if err != nil {
			return failErr("%v", err)
		}
		authorized, _ = sshkeys.MergeEntries(authorized, entries)
	}

	var ephemeralSeedHex, ephemeralFP string
	// The link carries its own key, because a browser can't use the guest's.
	if len(authorized) == 0 || web {
		ephemeralKP, err := sshkeys.GenerateEd25519("colab-share-ephemeral-" + shareName)
		if err != nil {
			return err
		}
		entry, err := sshkeys.ParsePublicKey(ephemeralKP.PublicKey, "ephemeral")
		if err != nil {
			return err
		}
		authorized = append(authorized, *entry)
		ephemeralSeedHex = hex.EncodeToString(ephemeralKP.Seed)
		ephemeralFP = ephemeralKP.Fingerprint
	}
	if err := sshkeys.WriteAuthorizedKeysFile(store.ShareAuthorizedKeysPath(shareName), authorized); err != nil {
		return err
	}

	tsAuthKey := strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	if tsAuthKeyFile != "" {
		raw, err := os.ReadFile(tsAuthKeyFile)
		if err != nil {
			return failErr("read --ts-authkey-file: %v", err)
		}
		tsAuthKey = strings.TrimSpace(string(raw))
	}

	if tsHostname == "" {
		tsHostname = "colab-share-" + shareName
	}

	// Scope Docker names to this share even if another state directory uses the same name.
	var prefix string
	if previous != nil {
		prefix = strings.TrimSuffix(previous.HomeVolume, "-home")
	} else {
		id, err := state.RandomHex(6)
		if err != nil {
			return err
		}
		prefix = "colab-share-" + shareName + "-" + id
	}
	sh := &state.Share{
		Runtime:                 rt.Name,
		Name:                    shareName,
		CreatedAt:               time.Now().UTC(),
		Transport:               transport,
		BindIP:                  bindIP,
		Port:                    port,
		AdminPort:               adminPort,
		AdminSecret:             adminSecret,
		BrokerSecret:            brokerSecret,
		TTLSeconds:              ttlSeconds,
		ExpiresAt:               expiresAt,
		UnitLimit:               unitLimit,
		Memory:                  memory,
		CPUs:                    cpus,
		HostPublicKey:           hostKP.PublicKey,
		HostFingerprint:         hostKP.Fingerprint,
		EphemeralKeySeed:        ephemeralSeedHex,
		EphemeralKeyFingerprint: ephemeralFP,
		Endpoints:               netdetect.BuildEndpoints(transport, bindIP, port, netRep),
		TSHostname:              tsHostname,
		NetworkName:             prefix + "-net",
		BrokerContainer:         prefix + "-broker",
		SandboxContainer:        prefix + "-sandbox",
		HomeVolume:              prefix + "-home",
	}
	if previous != nil {
		sh.TSVolume = previous.TSVolume
	}
	if transport == state.TransportTailscaleNode {
		sh.TSContainer = prefix + "-ts"
		sh.TSVolume = prefix + "-ts"
	}
	if web {
		sh.WebContainer = prefix + "-web"
		sh.TunnelContainer = prefix + "-tunnel"
	}

	var buildStream io.Writer
	if !opts.Quiet && !opts.JSON {
		if web {
			fmt.Fprintf(a.Stderr, "Starting %q. The first run builds the images, which takes a few minutes.\n", sh.Name)
		} else {
			fmt.Fprintf(a.Stderr, "Preparing share %q (transport: %s, runtime: %s)...\n", sh.Name, sh.Transport, rt.Name)
		}
		if opts.Verbose {
			buildStream = a.Stderr
		}
	}

	// Save resource names before starting so an interrupted setup can be cleaned up.
	if err := store.SaveShare(sh); err != nil {
		return err
	}
	err = rt.StartShare(ctx, container.StartOptions{
		Share:       sh,
		HostAuth:    hostAuth,
		Store:       store,
		Rebuild:     rebuild,
		TSAuthKey:   tsAuthKey,
		ExtraHosts:  a.ExtraHosts,
		ColabURL:    a.ColabURL,
		ProgressOut: buildStream,
		OnTSAuthURL: func(authURL string) {
			fmt.Fprintf(a.Stderr, "\nAuthorize isolated Tailscale node %q in your browser:\n  %s\n\nWaiting for Tailscale approval...\n", sh.TSHostname, authURL)
		},
	})
	if err == nil && (web || transport == state.TransportTailscaleNode) {
		err = store.SaveShare(sh)
	}
	var linkErr error
	if err == nil && web {
		if !opts.Quiet && !opts.JSON {
			fmt.Fprintln(a.Stderr, "Waiting for Cloudflare to publish the link. This can take a few seconds or several minutes...")
		}
		linkErr = container.WaitWebLink(ctx, sh, webLinkWait)
		err = ctx.Err() // Ctrl+C cancels the share, unlike a slow link
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return errors.Join(err, rt.StopShare(cleanup, sh, store, false))
	}

	invPayload, err := invite.FromShare(sh, sh.EphemeralKeySeed != "")
	if err != nil {
		return err
	}
	invToken, err := invite.Encode(invPayload)
	if err != nil {
		return err
	}

	if opts.JSON {
		result := map[string]any{
			"share":            sh.Name,
			"transport":        sh.Transport,
			"endpoints":        sh.Endpoints,
			"host_fingerprint": sh.HostFingerprint,
			"authorized_keys":  len(authorized),
			"ephemeral_key":    sh.EphemeralKeySeed != "",
			"expires_at":       sh.ExpiresAt,
			"unit_limit":       sh.UnitLimit,
			"invite_token":     invToken,
			"connect_command":  "colab-share connect " + invToken,
		}
		if web {
			result["link"] = webLink(sh, invToken)
			result["link_error"] = errString(linkErr)
		}
		return a.writeJSON(result)
	}
	if web {
		a.printWebSummary(sh, invToken, linkErr)
		return nil
	}

	a.printShareSummary(sh, invToken, len(authorized), netRep)
	return nil
}

// Cloudflare has taken over 20 minutes to publish a link. After this wait, `up`
// prints it anyway, and `status` tells the host when it works.
const webLinkWait = 3 * time.Minute

func webLink(sh *state.Share, token string) string {
	return "https://" + sh.Endpoints[0].Host + "/#" + token
}

func (a *App) printWebSummary(sh *state.Share, token string, linkErr error) {
	fmt.Fprintf(a.Stdout, "\nSend this to %s privately. Anyone with the full link can use the share.\n\n  %s\n\n", sh.Name, webLink(sh, token))
	if linkErr != nil {
		fmt.Fprintf(a.Stdout, "Cloudflare hasn't published the link yet. This can take 20 minutes or more.\nRun colab-share status %s to see when it works. Keep the share running until then.\n\n", sh.Name)
	}
	if sh.UnitLimit > 0 {
		fmt.Fprintf(a.Stdout, "They can spend %g compute units.\n", sh.UnitLimit)
	}
	if sh.ExpiresAt != nil {
		fmt.Fprintf(a.Stdout, "It closes at %s and stops their runtimes.\n", sh.ExpiresAt.Local().Format("15:04 on Mon 2 Jan"))
	}
	fmt.Fprintf(a.Stdout, "To close it now, run colab-share down %s\n", sh.Name)
}

// parseUnits reads a compute-unit limit. Zero means no limit.
func parseUnits(text string) (float64, error) {
	units, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil || units < 0 || math.IsInf(units, 0) || math.IsNaN(units) {
		return 0, usageErr("invalid compute-unit limit %q (examples: 20, 7.5, 0 for no limit)", text)
	}
	return units, nil
}

func (a *App) printShareSummary(sh *state.Share, invToken string, keyCount int, netRep netdetect.Report) {
	fmt.Fprintf(a.Stdout, "\nShare %q is running.\n\n", sh.Name)
	fmt.Fprintf(a.Stdout, "  Transport        : %s\n", sh.Transport)
	fmt.Fprintf(a.Stdout, "  Host fingerprint : %s\n", sh.HostFingerprint)
	fmt.Fprintf(a.Stdout, "  Authorized keys  : %d", keyCount)
	if sh.EphemeralKeySeed != "" {
		fmt.Fprint(a.Stdout, " (ephemeral invite key embedded)")
	}
	fmt.Fprintln(a.Stdout, "")
	if sh.ExpiresAt != nil {
		fmt.Fprintf(a.Stdout, "  Runtimes stop at : %s\n", sh.ExpiresAt.Local().Format(time.RFC3339))
	}
	if sh.UnitLimit > 0 {
		fmt.Fprintf(a.Stdout, "  Compute units    : %g\n", sh.UnitLimit)
	}

	fmt.Fprintln(a.Stdout, "  Endpoints        :")
	for _, ep := range sh.Endpoints {
		fmt.Fprintf(a.Stdout, "    - %-14s %s:%d\n", ep.Kind, ep.Host, ep.Port)
	}

	fmt.Fprintln(a.Stdout, "\nSend to your friend (1-command connect with auto Tailscale/SSH probing):")
	fmt.Fprintf(a.Stdout, "  colab-share connect %s\n", invToken)

	if len(sh.Endpoints) > 0 {
		primary := sh.Endpoints[0]
		fmt.Fprintln(a.Stdout, "\nOr connect with plain ssh (zero install on friend's machine):")
		if sh.EphemeralKeySeed != "" {
			fmt.Fprintf(a.Stdout, "  1. Export key:  colab-share invite %s --format pem --out %s.pem\n", sh.Name, sh.Name)
			fmt.Fprintf(a.Stdout, "  2. Friend runs: %s\n", invite.RenderSSHCommand(primary, "colab", sh.Name+".pem", "", ""))
		} else {
			fmt.Fprintf(a.Stdout, "  %s\n", invite.RenderSSHCommand(primary, "colab", "", "", ""))
		}
	}

	if sh.Transport == state.TransportTailscaleNode {
		fmt.Fprintf(a.Stdout, "\nTailscale sharing:\n  Share ONLY device %q in https://login.tailscale.com/admin/machines\n  (your host machine is never exposed).\n", sh.TSHostname)
	} else if sh.Transport == state.TransportSSH && netRep.Posture == netdetect.PostureNAT && netRep.PublicIP != "" && len(netRep.LANIPs) > 0 {
		fmt.Fprintf(a.Stdout, "\nNAT note:\n  LAN access works immediately (%s:%d). For friends outside your LAN,\n  forward TCP %s:%d -> %s:%d on your router, or re-run with --transport tailscale-node.\n",
			netRep.LANIPs[0], sh.Port, netRep.PublicIP, sh.Port, netRep.LANIPs[0], sh.Port)
	}

	fmt.Fprintf(a.Stdout, "\nHost controls:\n  colab-share status %s   |  colab-share pause %s   |  colab-share down %s\n", sh.Name, sh.Name, sh.Name)
}

func (a *App) cmdList(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("ls", "USAGE:\n  colab-share ls [--json|--plain]\n")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}
	shares, err := store.ListShares()
	if err != nil {
		return err
	}
	runtimes := map[string]*container.Runtime{}

	type row struct {
		Name        string                `json:"name"`
		Transport   state.Transport       `json:"transport"`
		State       string                `json:"state"`
		AuthState   string                `json:"auth_state"`
		ActiveSSH   int                   `json:"active_ssh_sessions"`
		PrimaryHost string                `json:"primary_endpoint,omitempty"`
		Live        *container.LiveStatus `json:"live,omitempty"`
	}

	rows := make([]row, 0, len(shares))
	for _, sh := range shares {
		r := row{
			Name:      sh.Name,
			Transport: sh.Transport,
			State:     "unknown",
			AuthState: "unknown",
		}
		if len(sh.Endpoints) > 0 {
			r.PrimaryHost = fmt.Sprintf("%s:%d", sh.Endpoints[0].Host, sh.Endpoints[0].Port)
		}
		rt, checked := runtimes[sh.Runtime]
		if !checked {
			rt, _ = container.DetectRuntime(ctx, sh.Runtime)
			runtimes[sh.Runtime] = rt
		}
		if rt != nil {
			live := rt.InspectShare(ctx, sh)
			r.Live = &live
			r.State = live.SandboxState
			r.ActiveSSH = live.ActiveSSHSess
			switch {
			case live.Broker == nil:
				r.AuthState = "broker-" + live.BrokerState
			case live.Broker.Paused:
				r.AuthState = "paused"
			case live.Broker.Expired:
				r.AuthState = "expired"
			default:
				r.AuthState = "active"
			}
		}
		rows = append(rows, r)
	}

	if opts.JSON {
		return a.writeJSON(rows)
	}
	if len(rows) == 0 {
		if !opts.Plain {
			fmt.Fprintln(a.Stdout, "No shares found. Run 'colab-share up' to create one.")
		}
		return nil
	}
	if opts.Plain {
		for _, r := range rows {
			fmt.Fprintf(a.Stdout, "%s\t%s\t%s\t%s\t%d\t%s\n", r.Name, r.Transport, r.State, r.AuthState, r.ActiveSSH, r.PrimaryHost)
		}
		return nil
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTRANSPORT\tSANDBOX\tAUTH\tSSH\tENDPOINT")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", r.Name, r.Transport, r.State, r.AuthState, r.ActiveSSH, r.PrimaryHost)
	}
	return tw.Flush()
}

func (a *App) cmdStatus(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("status", "USAGE:\n  colab-share status [name] [--json]\n")
	flagArgs, posArgs := reorderFlags(args, nil)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	store, sh, err := a.resolveOptionalShare(opts, posArgs)
	if err != nil {
		return err
	}
	rt, err := container.DetectRuntime(ctx, sh.Runtime)
	if err != nil {
		return failErr("%v", err)
	}

	if err := refreshWebLink(ctx, rt, store, sh); err != nil {
		return err
	}
	live := rt.InspectShare(ctx, sh)
	linkState := ""
	if sh.WebContainer != "" {
		linkState = "working"
		if err := container.WaitWebLink(ctx, sh, 5*time.Second); err != nil {
			linkState = "not reachable from the internet"
		}
		if live.Broker != nil && live.Broker.Expired {
			linkState = "closed"
		}
	}
	keys, _ := sshkeys.ReadAuthorizedKeysFile(store.ShareAuthorizedKeysPath(sh.Name))

	if opts.JSON {
		return a.writeJSON(map[string]any{
			"share":            sh.Name,
			"transport":        sh.Transport,
			"endpoints":        sh.Endpoints,
			"host_fingerprint": sh.HostFingerprint,
			"authorized_keys":  len(keys),
			"link_state":       linkState,
			"live":             live,
		})
	}

	fmt.Fprintf(a.Stdout, "Share: %s\n", sh.Name)
	fmt.Fprintf(a.Stdout, "  Sandbox         : %s (memory: %s, cpus: %s)\n", live.SandboxState, sh.Memory, sh.CPUs)
	fmt.Fprintf(a.Stdout, "  Broker          : %s\n", live.BrokerState)
	if sh.TSContainer != "" {
		fmt.Fprintf(a.Stdout, "  Tailscale node  : %s (%s)\n", live.TSState, nonEmpty(sh.TSNodeDNS, sh.TSHostname))
	}
	if sh.WebContainer != "" {
		fmt.Fprintf(a.Stdout, "  Web link        : %s (page: %s, tunnel: %s)\n", linkState, live.WebState, live.TunnelState)
	}
	fmt.Fprintf(a.Stdout, "  Active SSH      : %d session(s)\n", live.ActiveSSHSess)
	fmt.Fprintf(a.Stdout, "  Authorized keys : %d\n", len(keys))
	fmt.Fprintf(a.Stdout, "  Host key        : %s\n", sh.HostFingerprint)

	if live.Broker != nil {
		authState := "active"
		if live.Broker.Paused {
			authState = "PAUSED"
		} else if live.Broker.Expired {
			authState = "EXPIRED"
		}
		fmt.Fprintf(a.Stdout, "  Auth broker     : %s (account: %s, Colab requests: %d, token refreshes: %d)\n",
			authState, nonEmpty(live.Broker.Email, "unknown"), live.Broker.RequestCount, live.Broker.RefreshCount)
		if live.Broker.ExpiresAt != nil {
			fmt.Fprintf(a.Stdout, "  TTL remaining   : %ds (expires %s)\n",
				live.Broker.TTLRemainingSeconds, live.Broker.ExpiresAt.Local().Format(time.RFC3339))
		}
		units := fmt.Sprintf("%.2f used", live.Broker.UnitsUsed)
		if live.Broker.UnitLimit > 0 {
			units = fmt.Sprintf("%.2f of %g used", live.Broker.UnitsUsed, live.Broker.UnitLimit)
		}
		fmt.Fprintf(a.Stdout, "  Compute units   : %s (now %.2f/hr)\n", units, live.Broker.UnitsPerHour)
	} else if live.BrokerError != "" {
		fmt.Fprintf(a.Stdout, "  Auth broker     : unreachable (%s)\n", live.BrokerError)
	}

	fmt.Fprintln(a.Stdout, "  Endpoints       :")
	for _, ep := range sh.Endpoints {
		fmt.Fprintf(a.Stdout, "    - %-14s %s:%d\n", ep.Kind, ep.Host, ep.Port)
	}
	return nil
}

// refreshWebLink saves the new link after the tunnel restarts.
func refreshWebLink(ctx context.Context, rt *container.Runtime, store *state.Store, sh *state.Share) error {
	if sh.Transport != state.TransportWeb || !rt.RefreshWebLink(ctx, sh) {
		return nil
	}
	return store.SaveShare(sh)
}

func (a *App) cmdLimit(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("limit", `USAGE:
  colab-share limit [name] <units | 0>

Sets the total compute units a share may spend, counting what it has used.
When they run out, the share's runtimes stop.

EXAMPLES:
  colab-share limit alex 20
  colab-share limit alex 0     Remove the limit
`)
	flagArgs, posArgs := reorderFlags(args, nil)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	if len(posArgs) < 1 || len(posArgs) > 2 {
		return usageErr("usage: colab-share limit [name] <units | 0>")
	}
	units, err := parseUnits(posArgs[len(posArgs)-1])
	if err != nil {
		return err
	}
	store, sh, err := a.resolveOptionalShare(opts, posArgs[:len(posArgs)-1])
	if err != nil {
		return err
	}
	st, err := container.NewBrokerClient(sh.AdminPort, sh.AdminSecret).SetLimit(ctx, units)
	if err != nil {
		return failErr("update the limit for %q: %v", sh.Name, err)
	}
	sh.UnitLimit = units
	if err := store.SaveShare(sh); err != nil {
		return err
	}
	switch {
	case opts.JSON:
		return a.writeJSON(map[string]any{"share": sh.Name, "status": st})
	case units == 0:
		fmt.Fprintf(a.Stdout, "Removed the compute-unit limit for %q. It has used %.2f.\n", sh.Name, st.UnitsUsed)
	case st.UnitsUsed >= units:
		fmt.Fprintf(a.Stdout, "%q has already used %.2f compute units, so its runtimes are stopping.\n", sh.Name, st.UnitsUsed)
	default:
		fmt.Fprintf(a.Stdout, "%q can spend %g compute units and has used %.2f.\n", sh.Name, units, st.UnitsUsed)
	}
	return nil
}

func (a *App) cmdPauseResume(ctx context.Context, opts GlobalOptions, args []string, pause bool) error {
	verb := "resume"
	if pause {
		verb = "pause"
	}
	fs := a.newFlagSet(verb, fmt.Sprintf("USAGE:\n  colab-share %s [name] [--json]\n", verb))
	flagArgs, posArgs := reorderFlags(args, nil)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	_, sh, err := a.resolveOptionalShare(opts, posArgs)
	if err != nil {
		return err
	}

	bc := container.NewBrokerClient(sh.AdminPort, sh.AdminSecret)
	var st any
	if pause {
		st, err = bc.Pause(ctx)
	} else {
		st, err = bc.Resume(ctx)
	}
	if err != nil {
		return failErr("%s broker for %q failed: %v", verb, sh.Name, err)
	}

	if opts.JSON {
		return a.writeJSON(map[string]any{"share": sh.Name, "status": st})
	}
	if pause {
		fmt.Fprintf(a.Stdout, "Paused auth broker for %q. New Colab CLI calls inside the sandbox will be denied.\n", sh.Name)
	} else {
		fmt.Fprintf(a.Stdout, "Resumed auth broker for %q.\n", sh.Name)
	}
	return nil
}

func (a *App) cmdTTL(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("ttl", "USAGE:\n  colab-share ttl [name] <duration | 0>\n\nEXAMPLES:\n  colab-share ttl 4h\n  colab-share ttl alex 30m\n  colab-share ttl alex 0     Clear expiry (unlimited)\n")
	flagArgs, posArgs := reorderFlags(args, nil)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}

	var name, durStr string
	switch len(posArgs) {
	case 1:
		durStr = posArgs[0]
	case 2:
		name = posArgs[0]
		durStr = posArgs[1]
	default:
		return usageErr("usage: colab-share ttl [name] <duration | 0>")
	}

	var ttlSecs int64
	if strings.TrimSpace(durStr) != "0" && strings.TrimSpace(durStr) != "none" {
		d, err := time.ParseDuration(strings.TrimSpace(durStr))
		if err != nil || d <= 0 {
			return usageErr("invalid duration %q (examples: 30m, 4h, 0)", durStr)
		}
		ttlSecs = int64(d.Seconds())
		if ttlSecs == 0 {
			ttlSecs = 1
		}
	}

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}
	sh, err := store.ResolveShare(name)
	if err != nil {
		return failErr("%v", err)
	}

	bc := container.NewBrokerClient(sh.AdminPort, sh.AdminSecret)
	st, err := bc.SetTTL(ctx, ttlSecs)
	if err != nil {
		return failErr("update TTL for %q: %v", sh.Name, err)
	}
	sh.TTLSeconds = ttlSecs
	sh.ExpiresAt = st.ExpiresAt
	if err := store.SaveShare(sh); err != nil {
		return err
	}

	if opts.JSON {
		return a.writeJSON(map[string]any{"share": sh.Name, "status": st})
	}
	if st.ExpiresAt == nil {
		fmt.Fprintf(a.Stdout, "Cleared the timer for %q.\n", sh.Name)
	} else {
		fmt.Fprintf(a.Stdout, "%q now closes at %s and stops its runtimes.\n", sh.Name, st.ExpiresAt.Local().Format(time.RFC3339))
	}
	return nil
}

func (a *App) cmdLogs(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("logs", `USAGE:
  colab-share logs [name] [flags]

FLAGS:
  --component <name>   sandbox | broker | tailscale | web | tunnel (default: sandbox)
  --tail <n>           Number of lines to show (default: 100)
  -f, --follow         Stream live logs
`)
	var component string
	var tail int
	var follow bool
	fs.StringVar(&component, "component", "sandbox", "Container component")
	fs.IntVar(&tail, "tail", 100, "Tail lines")
	fs.BoolVar(&follow, "follow", false, "Follow logs")
	fs.BoolVar(&follow, "f", false, "Follow logs")

	flagArgs, posArgs := reorderFlags(args, map[string]bool{"--component": true, "--tail": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	_, sh, err := a.resolveOptionalShare(opts, posArgs)
	if err != nil {
		return err
	}
	rt, err := container.DetectRuntime(ctx, sh.Runtime)
	if err != nil {
		return failErr("%v", err)
	}

	target := sh.SandboxContainer
	switch strings.ToLower(component) {
	case "sandbox":
		target = sh.SandboxContainer
	case "broker":
		target = sh.BrokerContainer
	case "tailscale", "ts":
		if sh.TSContainer == "" {
			return failErr("share %q does not use an isolated Tailscale node container", sh.Name)
		}
		target = sh.TSContainer
	case "web", "tunnel":
		if sh.WebContainer == "" {
			return failErr("share %q has no web link", sh.Name)
		}
		target = sh.WebContainer
		if strings.EqualFold(component, "tunnel") {
			target = sh.TunnelContainer
		}
	default:
		return usageErr("invalid --component %q (expected sandbox, broker, tailscale, web, or tunnel)", component)
	}

	return rt.Logs(ctx, target, tail, follow, a.Stdout, a.Stderr)
}

func (a *App) cmdDown(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("down", `USAGE:
  colab-share down [name] [flags]

Stops the Colab runtimes this share started, then removes its containers.

FLAGS:
  --purge        Also delete persistent workspace volume (/home/colab) and share state
  -f, --force    Skip confirmation prompt for --purge
`)
	var purge, force bool
	fs.BoolVar(&purge, "purge", false, "Delete persistent volumes and share metadata")
	fs.BoolVar(&force, "force", false, "Skip confirmation")
	fs.BoolVar(&force, "f", false, "Skip confirmation")

	flagArgs, posArgs := reorderFlags(args, nil)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	store, sh, err := a.resolveOptionalShare(opts, posArgs)
	if err != nil {
		return err
	}

	if purge && !force {
		if !a.isInteractive(opts) {
			return usageErr("--purge permanently deletes the sandbox home volume; pass --force when running non-interactively")
		}
		ans, err := a.promptLine(fmt.Sprintf("Permanently delete share %q and its /home/colab volume? [y/N]: ", sh.Name))
		if err != nil {
			return err
		}
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Fprintln(a.Stderr, "Aborted.")
			return nil
		}
	}

	rt, err := container.DetectRuntime(ctx, sh.Runtime)
	if err != nil {
		return failErr("%v", err)
	}

	// The broker's credential file exists only while the share is up. Access is
	// removed even if Colab can't be reached, and the error comes at the end.
	stopped := []string{}
	var releaseErr error
	if _, err := os.Stat(store.ShareBrokerAuthPath(sh.Name)); err == nil {
		released, err := container.NewBrokerClient(sh.AdminPort, sh.AdminSecret).Release(ctx)
		switch {
		case err != nil:
			releaseErr = err
		case len(released.Failed) > 0:
			releaseErr = errors.New(strings.Join(released.Failed, "; "))
		}
		if released != nil {
			stopped = released.Stopped
		}
	}

	if err := rt.StopShare(ctx, sh, store, purge); err != nil {
		return errors.Join(failErr("%v", err), releaseErr)
	}
	if purge {
		if err := store.DeleteShareDir(sh.Name); err != nil {
			return err
		}
	}

	if releaseErr != nil {
		return failErr("share %q is closed, but some of its Colab runtimes may still be running: %v. Check them with 'colab sessions'", sh.Name, releaseErr)
	}
	if opts.JSON {
		return a.writeJSON(map[string]any{
			"share":            sh.Name,
			"stopped":          true,
			"stopped_runtimes": stopped,
			"purged":           purge,
		})
	}
	if len(stopped) > 0 {
		fmt.Fprintf(a.Stdout, "Stopped Colab runtimes: %s\n", strings.Join(stopped, ", "))
	}
	if purge {
		fmt.Fprintf(a.Stdout, "Stopped and purged share %q (containers, network, volumes, and state removed).\n", sh.Name)
	} else {
		fmt.Fprintf(a.Stdout, "Stopped share %q (broker and sandbox removed; /home/colab volume kept for restart). Pass --purge to wipe everything.\n", sh.Name)
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func authEmail(a *state.HostAuth) string {
	if a == nil {
		return ""
	}
	return a.Email
}

func authSource(a *state.HostAuth) string {
	if a == nil {
		return ""
	}
	return a.Source
}

func authScopes(a *state.HostAuth) []string {
	if a == nil {
		return nil
	}
	return a.Scopes
}
