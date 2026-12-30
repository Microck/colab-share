package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Microck/colab-share/internal/container"
	"github.com/Microck/colab-share/internal/invite"
	"github.com/Microck/colab-share/internal/sshkeys"
	"github.com/Microck/colab-share/internal/state"
	"github.com/Microck/colab-share/internal/web"
)

func (a *App) cmdInvite(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("invite", `USAGE:
  colab-share invite [name] [flags]

FLAGS:
  --format <fmt>     summary | link | token | ssh | ssh-config | pem | json (default: summary)
  --out <path>       Write output to a private file (0600)
  --rotate-key       Replace the ephemeral guest keypair live without restarting
`)
	var format, outPath string
	var rotateKey bool
	fs.StringVar(&format, "format", "summary", "Output format")
	fs.StringVar(&outPath, "out", "", "Output file path")
	fs.BoolVar(&rotateKey, "rotate-key", false, "Rotate ephemeral guest key")

	flagArgs, posArgs := reorderFlags(args, map[string]bool{"--format": true, "--out": true})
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

	isWeb := sh.Transport == state.TransportWeb
	if isWeb {
		rt, err := container.DetectRuntime(ctx, sh.Runtime)
		if err != nil {
			return failErr("%v", err)
		}
		if err := refreshWebLink(ctx, rt, store, sh); err != nil {
			return err
		}
	}

	if rotateKey {
		authPath := store.ShareAuthorizedKeysPath(sh.Name)
		existing, err := sshkeys.ReadAuthorizedKeysFile(authPath)
		if err != nil {
			return err
		}
		if sh.EphemeralKeyFingerprint != "" {
			existing, _ = sshkeys.RemoveBySelector(existing, sh.EphemeralKeyFingerprint)
		}
		newKP, err := sshkeys.GenerateEd25519("colab-share-ephemeral-" + sh.Name)
		if err != nil {
			return err
		}
		entry, err := sshkeys.ParsePublicKey(newKP.PublicKey, "ephemeral")
		if err != nil {
			return err
		}
		merged, _ := sshkeys.MergeEntries(existing, []sshkeys.AuthorizedEntry{*entry})
		if err := sshkeys.WriteAuthorizedKeysFile(authPath, merged); err != nil {
			return err
		}
		sh.EphemeralKeySeed = hex.EncodeToString(newKP.Seed)
		sh.EphemeralKeyFingerprint = newKP.Fingerprint
		if err := store.SaveShare(sh); err != nil {
			return err
		}
		if !opts.Quiet && !opts.JSON {
			fmt.Fprintf(a.Stderr, "Rotated ephemeral key for %q (previous invite key revoked immediately).\n", sh.Name)
		}
	}

	payload, err := invite.FromShare(sh, sh.EphemeralKeySeed != "")
	if err != nil {
		return err
	}
	token, err := invite.Encode(payload)
	if err != nil {
		return err
	}

	if opts.JSON {
		format = "json"
	}
	format = strings.ToLower(format)
	switch {
	case isWeb && sh.EphemeralKeySeed == "":
		return failErr("the link's key was removed; run 'colab-share invite %s --rotate-key' to make a new one", sh.Name)
	case isWeb && (format == "ssh" || format == "ssh-config"):
		return usageErr("share %q has no SSH port; the guest can run 'colab-share connect <link> --ssh-config' instead", sh.Name)
	case isWeb && format == "summary":
		format = "link"
	case !isWeb && format == "link":
		return usageErr("share %q has no web link; start it with --web", sh.Name)
	}
	var output string
	switch format {
	case "link":
		output = webLink(sh, token) + "\n"
	case "json":
		fields := map[string]any{
			"share":           sh.Name,
			"invite_token":    token,
			"connect_command": "colab-share connect " + token,
			"endpoints":       sh.Endpoints,
			"host_public_key": sh.HostPublicKey,
			"ephemeral_key":   sh.EphemeralKeySeed != "",
		}
		if isWeb {
			fields["link"] = webLink(sh, token)
		}
		raw, err := json.MarshalIndent(fields, "", "  ")
		if err != nil {
			return err
		}
		output = string(raw) + "\n"
	case "token":
		output = token + "\n"
	case "ssh":
		if len(sh.Endpoints) == 0 {
			return failErr("share %q has no endpoints", sh.Name)
		}
		idHint := ""
		if sh.EphemeralKeySeed != "" {
			idHint = sh.Name + ".pem"
		}
		output = invite.RenderSSHCommand(sh.Endpoints[0], "colab", idHint, "", "") + "\n"
	case "ssh-config":
		if len(sh.Endpoints) == 0 {
			return failErr("share %q has no endpoints", sh.Name)
		}
		idHint := ""
		if sh.EphemeralKeySeed != "" {
			idHint = "~/.ssh/colab-share-" + sh.Name + ".pem"
		}
		output = invite.RenderSSHConfig("colab-share-"+sh.Name, sh.Endpoints[0], "colab", idHint, "", "")
	case "pem":
		if sh.EphemeralKeySeed == "" {
			return failErr("share %q uses guest-supplied public keys and has no ephemeral private key to export", sh.Name)
		}
		kp, err := payload.ReconstructPrivateKey()
		if err != nil {
			return err
		}
		output = string(kp.PrivatePEM)
	case "summary":
		var b strings.Builder
		fmt.Fprintf(&b, "Share: %s\n", sh.Name)
		fmt.Fprintf(&b, "1-command connect:\n  colab-share connect %s\n", token)
		if len(sh.Endpoints) > 0 {
			if sh.EphemeralKeySeed != "" {
				fmt.Fprintf(&b, "\nPlain ssh (zero install on friend's machine):\n  colab-share invite %s --format pem --out %s.pem\n  %s\n",
					sh.Name, sh.Name, invite.RenderSSHCommand(sh.Endpoints[0], "colab", sh.Name+".pem", "", ""))
			} else {
				fmt.Fprintf(&b, "\nPlain ssh:\n  %s\n", invite.RenderSSHCommand(sh.Endpoints[0], "colab", "", "", ""))
			}
		}
		output = b.String()
	default:
		return usageErr("invalid --format %q (expected summary, link, token, ssh, ssh-config, pem, or json)", format)
	}

	if outPath != "" {
		if err := state.WritePrivateFile(outPath, []byte(output)); err != nil {
			return failErr("write %q: %v", outPath, err)
		}
		if !opts.Quiet && !opts.JSON {
			fmt.Fprintf(a.Stdout, "Wrote %s (0600).\n", outPath)
		}
		return nil
	}

	fmt.Fprint(a.Stdout, output)
	return nil
}

func (a *App) cmdKeys(ctx context.Context, opts GlobalOptions, args []string) error {
	usage := `USAGE:
  colab-share keys ls [name]
  colab-share keys add [name] (--pubkey <key-or-file> | --github <user>)
  colab-share keys rm [name] <fingerprint-or-comment>
`
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.Stdout, usage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}

	switch sub {
	case "ls", "list":
		fs := a.newFlagSet("keys ls", usage)
		flagArgs, posArgs := reorderFlags(rest, nil)
		if err := fs.Parse(flagArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return usageErr("%v", err)
		}
		name := ""
		if len(posArgs) > 1 {
			return usageErr("expected at most one share name")
		}
		if len(posArgs) == 1 {
			name = posArgs[0]
		}
		sh, err := store.ResolveShare(name)
		if err != nil {
			return failErr("%v", err)
		}
		entries, err := sshkeys.ReadAuthorizedKeysFile(store.ShareAuthorizedKeysPath(sh.Name))
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.writeJSON(entries)
		}
		if opts.Plain {
			for _, e := range entries {
				fmt.Fprintf(a.Stdout, "%s\t%s\t%s\n", e.Fingerprint, e.KeyType, e.Comment)
			}
			return nil
		}
		if len(entries) == 0 {
			fmt.Fprintf(a.Stdout, "No authorized keys for share %q.\n", sh.Name)
			return nil
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "FINGERPRINT\tTYPE\tCOMMENT")
		for _, e := range entries {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", e.Fingerprint, e.KeyType, e.Comment)
		}
		return tw.Flush()

	case "add":
		fs := a.newFlagSet("keys add", usage)
		var pubkeys, ghUsers stringSliceFlag
		fs.Var(&pubkeys, "pubkey", "SSH public key or file")
		fs.Var(&ghUsers, "github", "GitHub username")
		flagArgs, posArgs := reorderFlags(rest, map[string]bool{"--pubkey": true, "--github": true})
		if err := fs.Parse(flagArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return usageErr("%v", err)
		}
		if len(pubkeys) == 0 && len(ghUsers) == 0 {
			return usageErr("pass --pubkey <key-or-file> or --github <username>")
		}
		name := ""
		if len(posArgs) > 1 {
			return usageErr("expected at most one share name")
		}
		if len(posArgs) == 1 {
			name = posArgs[0]
		}
		sh, err := store.ResolveShare(name)
		if err != nil {
			return failErr("%v", err)
		}
		authPath := store.ShareAuthorizedKeysPath(sh.Name)
		existing, err := sshkeys.ReadAuthorizedKeysFile(authPath)
		if err != nil {
			return err
		}
		var incoming []sshkeys.AuthorizedEntry
		for _, pk := range pubkeys {
			e, err := sshkeys.LoadPublicKeyInput(pk)
			if err != nil {
				return usageErr("%v", err)
			}
			incoming = append(incoming, e...)
		}
		for _, u := range ghUsers {
			e, err := sshkeys.FetchGitHubKeys(ctx, u, a.GitHubBaseURL)
			if err != nil {
				return failErr("%v", err)
			}
			incoming = append(incoming, e...)
		}
		merged, added := sshkeys.MergeEntries(existing, incoming)
		if err := sshkeys.WriteAuthorizedKeysFile(authPath, merged); err != nil {
			return err
		}
		if opts.JSON {
			return a.writeJSON(map[string]any{"share": sh.Name, "added": added, "total": len(merged)})
		}
		fmt.Fprintf(a.Stdout, "Added %d key(s) to share %q (%d total). Active immediately without restart.\n", added, sh.Name, len(merged))
		return nil

	case "rm", "remove", "revoke":
		fs := a.newFlagSet("keys rm", usage)
		flagArgs, posArgs := reorderFlags(rest, nil)
		if err := fs.Parse(flagArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return usageErr("%v", err)
		}
		var name, selector string
		switch len(posArgs) {
		case 1:
			selector = posArgs[0]
		case 2:
			name = posArgs[0]
			selector = posArgs[1]
		default:
			return usageErr("usage: colab-share keys rm [name] <fingerprint-or-comment>")
		}
		sh, err := store.ResolveShare(name)
		if err != nil {
			return failErr("%v", err)
		}
		authPath := store.ShareAuthorizedKeysPath(sh.Name)
		existing, err := sshkeys.ReadAuthorizedKeysFile(authPath)
		if err != nil {
			return err
		}
		remaining, removed := sshkeys.RemoveBySelector(existing, selector)
		if removed == 0 {
			return failErr("no authorized key matched %q in share %q", selector, sh.Name)
		}
		if err := sshkeys.WriteAuthorizedKeysFile(authPath, remaining); err != nil {
			return err
		}
		// Clear stored ephemeral seed if the ephemeral key itself was revoked.
		if sh.EphemeralKeyFingerprint != "" {
			stillPresent := false
			for _, e := range remaining {
				if e.Fingerprint == sh.EphemeralKeyFingerprint {
					stillPresent = true
					break
				}
			}
			if !stillPresent {
				sh.EphemeralKeySeed = ""
				sh.EphemeralKeyFingerprint = ""
				if err := store.SaveShare(sh); err != nil {
					return err
				}
			}
		}
		if opts.JSON {
			return a.writeJSON(map[string]any{"share": sh.Name, "removed": removed, "total": len(remaining)})
		}
		fmt.Fprintf(a.Stdout, "Removed %d key(s) from share %q (%d remaining). Effective immediately.\n", removed, sh.Name, len(remaining))
		return nil

	default:
		return usageErr("unknown keys subcommand %q (expected ls, add, or rm)", sub)
	}
}

func (a *App) cmdConnect(ctx context.Context, opts GlobalOptions, args []string) error {
	fs := a.newFlagSet("connect", `USAGE:
  colab-share connect <link | invite-token | saved-name> [flags] [-- command [args...]]

FLAGS:
  --save-only              Save profile and print ssh/scp/config details without connecting
  --ssh-config             Write Host alias into ~/.ssh/config.d/colab-share-<name>.conf
  --transport <mode>       auto | tailscale | ssh (default: auto)
  --timeout <duration>     Endpoint probe timeout (default: 3s)
`)
	var saveOnly, writeSSHConfig bool
	var preferTransport, timeoutStr string
	fs.BoolVar(&saveOnly, "save-only", false, "Save profile without opening ssh")
	fs.BoolVar(&writeSSHConfig, "ssh-config", false, "Write ~/.ssh/config.d/colab-share.conf entry")
	fs.StringVar(&preferTransport, "transport", "auto", "Preferred route")
	fs.StringVar(&timeoutStr, "timeout", "3s", "Probe timeout")

	// Split trailing "-- remote command..." before flag parsing.
	var localArgs, remoteCmd []string
	for i, arg := range args {
		if arg == "--" {
			localArgs = args[:i]
			remoteCmd = args[i+1:]
			break
		}
	}
	if remoteCmd == nil {
		localArgs = args
	}

	flagArgs, posArgs := reorderFlags(localArgs, map[string]bool{"--transport": true, "--timeout": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr("%v", err)
	}
	timeout, err := time.ParseDuration(timeoutStr)
	if err != nil || timeout <= 0 {
		return usageErr("invalid --timeout %q", timeoutStr)
	}

	store, err := a.openStore(opts)
	if err != nil {
		return err
	}

	if preferTransport != "auto" && preferTransport != "ssh" && preferTransport != "tailscale" {
		return usageErr("invalid --transport %q", preferTransport)
	}
	if len(posArgs) != 1 {
		if saved, err := store.ListConnections(); err == nil && len(saved) > 0 {
			names := make([]string, len(saved))
			for i, p := range saved {
				names[i] = p.Name
			}
			return usageErr("expected an invite token (cs1_...) or saved share name (saved: %s)", strings.Join(names, ", "))
		}
		return usageErr("expected an invite token (cs1_...) or saved share name")
	}

	target := strings.TrimSpace(posArgs[0])
	if strings.HasPrefix(target, "https://") {
		_, target, _ = strings.Cut(target, "#")
		if !invite.IsToken(target) {
			return usageErr("the link is incomplete; copy all of it, including everything after the #, and put it in quotes")
		}
	}
	var profile *state.ConnectionProfile

	if invite.IsToken(target) {
		payload, err := invite.Decode(target)
		if err != nil {
			return usageErr("%v", err)
		}
		connDir := store.ConnectionDir(payload.Name)
		if err := os.MkdirAll(connDir, 0o700); err != nil {
			return err
		}

		identityPath := ""
		if kp, err := payload.ReconstructPrivateKey(); err != nil {
			return err
		} else if kp != nil {
			identityPath = filepath.Join(connDir, "id_ed25519")
			if err := state.WritePrivateFile(identityPath, kp.PrivatePEM); err != nil {
				return fmt.Errorf("write guest identity key: %w", err)
			}
		}

		knownHostsPath := filepath.Join(connDir, "known_hosts")
		khContent := invite.RenderKnownHosts(payload.Endpoints, payload.HostKey)
		if err := state.WritePrivateFile(knownHostsPath, []byte(khContent)); err != nil {
			return fmt.Errorf("write known_hosts: %w", err)
		}

		profile = &state.ConnectionProfile{
			Name:          payload.Name,
			User:          payload.User,
			Endpoints:     payload.Endpoints,
			HostPublicKey: payload.HostKey,
			IdentityPath:  identityPath,
			KnownHosts:    knownHostsPath,
			SavedAt:       time.Now().UTC(),
		}
		if err := store.SaveConnection(profile); err != nil {
			return err
		}
	} else {
		loaded, err := store.LoadConnection(target)
		if errors.Is(err, os.ErrNotExist) {
			return failErr("saved connection %q not found; pass a cs1_... invite token from the host", target)
		}
		if err != nil {
			return err
		}
		profile = loaded
	}

	results := invite.ProbeEndpoints(ctx, profile.Endpoints, preferTransport, timeout)
	var chosen *invite.ProbeResult
	for i := range results {
		if results[i].Reachable {
			chosen = &results[i]
			break
		}
	}

	if writeSSHConfig {
		ep := profile.Endpoints[0]
		if chosen != nil {
			ep = chosen.Endpoint
		}
		cfgPath, includeHint, err := writeUserSSHConfig(profile.Name, ep, profile.User, profile.IdentityPath, profile.KnownHosts, a.proxyCommand(ep))
		if err != nil {
			return failErr("write ssh config: %v", err)
		}
		if !opts.Quiet && !opts.JSON {
			fmt.Fprintf(a.Stderr, "Saved SSH Host alias 'colab-share-%s' to %s.\n", profile.Name, cfgPath)
			if includeHint {
				fmt.Fprintln(a.Stderr, "Note: add 'Include config.d/*.conf' at the top of ~/.ssh/config to activate it.")
			}
		}
	}

	if saveOnly {
		ep := profile.Endpoints[0]
		if chosen != nil {
			ep = chosen.Endpoint
		}
		sshCmd := invite.RenderSSHCommand(ep, profile.User, profile.IdentityPath, profile.KnownHosts, a.proxyCommand(ep))
		if opts.JSON {
			return a.writeJSON(map[string]any{
				"profile":     profile,
				"probes":      results,
				"selected":    ep,
				"reachable":   chosen != nil,
				"ssh_command": sshCmd,
			})
		}
		fmt.Fprintf(a.Stdout, "Saved connection %q.\n", profile.Name)
		if chosen != nil {
			fmt.Fprintf(a.Stdout, "Best route : %s (%s:%d, %dms)\n", chosen.Endpoint.Kind, chosen.Endpoint.Host, chosen.Endpoint.Port, chosen.LatencyMS)
		} else {
			fmt.Fprintln(a.Stdout, "Warning    : none of the advertised endpoints answered the TCP probe yet.")
		}
		fmt.Fprintf(a.Stdout, "Connect    : colab-share connect %s\n", profile.Name)
		fmt.Fprintf(a.Stdout, "Raw ssh    : %s\n", sshCmd)
		return nil
	}

	if chosen == nil {
		var tried []string
		for _, r := range results {
			tried = append(tried, fmt.Sprintf("%s %s:%d (%s)", r.Endpoint.Kind, r.Endpoint.Host, r.Endpoint.Port, r.Error))
		}
		return failErr("could not reach any sandbox endpoint:\n  - %s\nIf the host uses Tailscale, verify Tailscale is running on this machine.", strings.Join(tried, "\n  - "))
	}

	if !opts.Quiet && len(remoteCmd) == 0 {
		fmt.Fprintf(a.Stderr, "Connecting to %q via %s (%s:%d, %dms)...\n",
			profile.Name, chosen.Endpoint.Kind, chosen.Endpoint.Host, chosen.Endpoint.Port, chosen.LatencyMS)
	}

	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return failErr("local 'ssh' client not found on PATH")
	}

	sshArgs := []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", fmt.Sprintf("UserKnownHostsFile=%q", profile.KnownHosts),
		"-o", "GlobalKnownHostsFile=none",
		"-o", "ForwardAgent=no",
		"-o", "ControlPath=none",
		"-o", "ServerAliveInterval=30",
	}
	if opts.NoInput {
		sshArgs = append(sshArgs, "-o", "BatchMode=yes")
	}
	if profile.IdentityPath != "" {
		sshArgs = append(sshArgs, "-i", profile.IdentityPath, "-o", "IdentitiesOnly=yes")
	}
	if proxy := a.proxyCommand(chosen.Endpoint); proxy != "" {
		sshArgs = append(sshArgs, "-o", "ProxyCommand="+proxy)
	}
	if chosen.Endpoint.Port != 22 {
		sshArgs = append(sshArgs, "-p", fmt.Sprintf("%d", chosen.Endpoint.Port))
	}
	sshArgs = append(sshArgs, fmt.Sprintf("%s@%s", profile.User, chosen.Endpoint.Host))
	// OpenSSH joins multiple remote arguments with spaces before handing them to
	// the remote shell. Preserve a single argument as a raw shell line, and
	// POSIX-quote multi-argument argv so flags and quotes survive intact.
	if len(remoteCmd) == 1 {
		sshArgs = append(sshArgs, remoteCmd[0])
	} else if len(remoteCmd) > 1 {
		quoted := make([]string, len(remoteCmd))
		for i, arg := range remoteCmd {
			quoted[i] = invite.ShellQuote(arg)
		}
		sshArgs = append(sshArgs, strings.Join(quoted, " "))
	}

	cmd := exec.CommandContext(ctx, sshBin, sshArgs...)
	cmd.Stdin = a.Stdin
	cmd.Stdout = a.Stdout
	cmd.Stderr = a.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &ExitError{Code: exitErr.ExitCode()}
		}
		return failErr("ssh failed: %v", err)
	}
	return nil
}

// proxyCommand lets ssh reach a share that has only a web link.
func (a *App) proxyCommand(ep state.Endpoint) string {
	if ep.Kind != "web" {
		return ""
	}
	self := strings.ReplaceAll(a.SelfPath, "%", "%%") // ssh expands % itself
	if runtime.GOOS == "windows" {
		return `"` + self + `" web-proxy ` + ep.Host
	}
	return invite.ShellQuote(self) + " web-proxy " + ep.Host
}

// cmdWebProxy connects ssh's standard input and output to a share's web link.
func (a *App) cmdWebProxy(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usageErr("usage: colab-share web-proxy <host>")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := web.Dial(dialCtx, args[0])
	cancel()
	if err != nil {
		return failErr("%v", err)
	}
	defer conn.Close()
	// Return when either side ends. ssh closes its side when the session is over.
	done := make(chan error, 2)
	go func() { _, err := io.Copy(conn, a.Stdin); done <- err }()
	go func() { _, err := io.Copy(a.Stdout, conn); done <- err }()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

func writeUserSSHConfig(name string, ep state.Endpoint, user, identityPath, knownHostsPath, proxyCommand string) (string, bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	confDir := filepath.Join(home, ".ssh", "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return "", false, err
	}
	target := filepath.Join(confDir, "colab-share-"+name+".conf")
	block := invite.RenderSSHConfig("colab-share-"+name, ep, user, identityPath, knownHostsPath, proxyCommand)
	if err := state.WritePrivateFile(target, []byte(block)); err != nil {
		return "", false, err
	}

	mainCfg, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	needsInclude := err != nil || !strings.Contains(string(mainCfg), "config.d")
	return target, needsInclude, nil
}
