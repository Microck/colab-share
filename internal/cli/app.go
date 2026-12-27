package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"golang.org/x/term"

	"github.com/Microck/colab-share/internal/auth"
	"github.com/Microck/colab-share/internal/state"
)

// Version is set at release build time via -ldflags, which only works on a
// variable with no computed value. Otherwise init uses Go's own record of the
// module version, which covers `go install`.
var Version string

func init() {
	if Version != "" {
		return
	}
	Version = "dev"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = info.Main.Version
	}
}

// ExitError carries a structured CLI exit code without printing stack traces.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

func usageErr(format string, args ...any) error {
	return &ExitError{Code: 2, Err: fmt.Errorf(format, args...)}
}

func failErr(format string, args ...any) error {
	return &ExitError{Code: 1, Err: fmt.Errorf(format, args...)}
}

// GlobalOptions holds flags accepted before or after the subcommand name.
type GlobalOptions struct {
	JSON     bool
	Plain    bool
	Quiet    bool
	Verbose  bool
	NoColor  bool
	NoInput  bool
	StateDir string
	Runtime  string
}

// App owns I/O streams and injectable endpoints so CLI commands can be tested
// directly in-process as well as via the compiled binary.
type App struct {
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	AuthEndpoints auth.Endpoints
	GitHubBaseURL string
	PublicIPURLs  []string
	SkipPublicIP  bool
	ExtraHosts    []string
	ColabURL      string
	SelfPath      string // this program, for ssh to run as its ProxyCommand
}

func NewApp() *App {
	self, _ := os.Executable()
	return &App{
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
		SelfPath: self,
	}
}

// Run parses global flags, dispatches the subcommand, and returns an exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	err := a.dispatch(ctx, args)
	if err == nil {
		return 0
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		if exitErr.Err != nil {
			fmt.Fprintf(a.Stderr, "error: %s\n", exitErr.Err.Error())
		}
		return exitErr.Code
	}
	fmt.Fprintf(a.Stderr, "error: %s\n", err.Error())
	return 1
}

func (a *App) dispatch(ctx context.Context, args []string) error {
	opts, cmdName, rest, showHelp, showVersion, err := parseGlobalArgs(args)
	if err != nil {
		return usageErr("%v", err)
	}
	if showVersion {
		if opts.JSON {
			return a.writeJSON(map[string]string{"version": Version})
		}
		fmt.Fprintf(a.Stdout, "colab-share %s\n", Version)
		return nil
	}
	if showHelp && cmdName == "" {
		a.printRootHelp()
		return nil
	}
	if cmdName == "" {
		a.printRootHelp()
		return nil
	}
	if cmdName == "help" {
		if len(rest) == 0 {
			a.printRootHelp()
			return nil
		}
		return a.dispatch(ctx, []string{rest[0], "--help"})
	}
	if showHelp {
		rest = append([]string{"--help"}, rest...)
	}

	switch cmdName {
	case "version":
		if opts.JSON {
			return a.writeJSON(map[string]string{"version": Version})
		}
		fmt.Fprintf(a.Stdout, "colab-share %s\n", Version)
		return nil
	case "doctor":
		return a.cmdDoctor(ctx, opts, rest)
	case "auth":
		return a.cmdAuth(ctx, opts, rest)
	case "up":
		return a.cmdUp(ctx, opts, rest)
	case "ls", "list":
		return a.cmdList(ctx, opts, rest)
	case "status":
		return a.cmdStatus(ctx, opts, rest)
	case "invite":
		return a.cmdInvite(ctx, opts, rest)
	case "keys":
		return a.cmdKeys(ctx, opts, rest)
	case "pause":
		return a.cmdPauseResume(ctx, opts, rest, true)
	case "resume":
		return a.cmdPauseResume(ctx, opts, rest, false)
	case "ttl":
		return a.cmdTTL(ctx, opts, rest)
	case "limit":
		return a.cmdLimit(ctx, opts, rest)
	case "logs":
		return a.cmdLogs(ctx, opts, rest)
	case "down", "stop":
		return a.cmdDown(ctx, opts, rest)
	case "connect", "ssh":
		return a.cmdConnect(ctx, opts, rest)
	case "web-proxy": // ssh runs this. It isn't listed in the help.
		return a.cmdWebProxy(ctx, rest)
	default:
		return usageErr("unknown command %q (run 'colab-share --help' to see available commands)", cmdName)
	}
}

// parseGlobalArgs extracts global flags whether they appear before or after
// the subcommand (stopping before "--" so remote commands stay untouched).
func parseGlobalArgs(args []string) (GlobalOptions, string, []string, bool, bool, error) {
	var opts GlobalOptions
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		opts.NoColor = true
	}

	var cmdName string
	var rest []string
	var showHelp, showVersion bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case arg == "-h" || arg == "--help":
			showHelp = true
		case arg == "--version":
			showVersion = true
		case arg == "--json":
			opts.JSON = true
		case arg == "--plain":
			opts.Plain = true
		case arg == "-q" || arg == "--quiet":
			opts.Quiet = true
		case arg == "-v" || arg == "--verbose":
			opts.Verbose = true
		case arg == "--no-color":
			opts.NoColor = true
		case arg == "--no-input":
			opts.NoInput = true
		case arg == "--state-dir":
			if i+1 >= len(args) {
				return opts, "", nil, false, false, errors.New("--state-dir requires a path")
			}
			i++
			opts.StateDir = args[i]
		case strings.HasPrefix(arg, "--state-dir="):
			opts.StateDir = strings.TrimPrefix(arg, "--state-dir=")
		case arg == "--runtime":
			if i+1 >= len(args) {
				return opts, "", nil, false, false, errors.New("--runtime requires auto|docker|podman")
			}
			i++
			opts.Runtime = args[i]
		case strings.HasPrefix(arg, "--runtime="):
			opts.Runtime = strings.TrimPrefix(arg, "--runtime=")
		default:
			if cmdName == "" && !strings.HasPrefix(arg, "-") {
				cmdName = arg
			} else {
				rest = append(rest, arg)
			}
		}
	}
	return opts, cmdName, rest, showHelp, showVersion, nil
}

func (a *App) openStore(opts GlobalOptions) (*state.Store, error) {
	root, err := state.ResolveRoot(opts.StateDir)
	if err != nil {
		return nil, err
	}
	return state.OpenStore(root)
}

func (a *App) resolveOptionalShare(opts GlobalOptions, posArgs []string) (*state.Store, *state.Share, error) {
	if len(posArgs) > 1 {
		return nil, nil, usageErr("expected at most one share name")
	}
	store, err := a.openStore(opts)
	if err != nil {
		return nil, nil, err
	}
	name := ""
	if len(posArgs) == 1 {
		name = posArgs[0]
	}
	sh, err := store.ResolveShare(name)
	if err != nil {
		return nil, nil, failErr("%v", err)
	}
	return store, sh, nil
}

func (a *App) writeJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) isInteractive(opts GlobalOptions) bool {
	if opts.NoInput {
		return false
	}
	f, ok := a.Stdin.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func (a *App) promptLine(label string) (string, error) {
	fmt.Fprint(a.Stderr, label)
	reader := bufio.NewReader(a.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *App) newFlagSet(name string, usageText string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, usageText)
	}
	return fs
}

func (a *App) printRootHelp() {
	fmt.Fprint(a.Stdout, `colab-share - Share Google Colab CCUs safely via an isolated SSH sandbox

USAGE:
  colab-share [global flags] <command> [flags]

HOST COMMANDS:
  doctor                  Check Docker/Podman, Google Colab auth, NAT, SSH, and Tailscale
  auth                    Authenticate Google Colab on this host (OAuth2 or ADC import)
  up [name]               Start an isolated Colab sandbox + auth broker and print invite
  ls                      List active and stopped shares
  status [name]           Show share health, endpoints, active SSH sessions, and broker stats
  invite [name]           Print or export invite token, ssh command, ssh config, or .pem key
  keys <ls|add|rm> [name] Manage authorized guest SSH keys live without restarting
  pause [name]            Block all Colab account calls from the guest
  resume [name]           Allow Colab calls again
  ttl [name] <dur|0>      Change or clear when the share closes and stops its runtimes
  limit [name] <units|0>  Change or remove the compute units the share may spend
  logs [name]             View a container's logs
  down [name]             Stop the share and its Colab runtimes (--purge also wipes its files)

GUEST COMMANDS:
  connect <link|invite|name>  Pin the host key, pick a route, and open SSH

GLOBAL FLAGS:
  --json                  Machine-readable JSON output on stdout
  --plain                 Stable line-oriented output where supported
  --state-dir <path>      Override state directory (default: ~/.config/colab-share)
  --runtime <mode>        Container runtime: auto | docker | podman
  --no-input              Disable interactive prompts
  --no-color              Disable colored output
  -q, --quiet             Suppress progress messages
  -v, --verbose           Show detailed build/runtime logs
  --version               Print version
  -h, --help              Show help

EXAMPLES:
  colab-share doctor
  colab-share up                              Start a share with auto-detected SSH/Tailscale
  colab-share up alex --github alexdev        Authorize a friend's GitHub SSH keys directly
  colab-share up alex --web --limit 20 --ttl 4h   Print a link that opens in a browser
  colab-share up demo --transport tailscale-node --ttl 4h
  colab-share connect cs1_...                 Friend connects with auto route selection
  colab-share connect demo -- colab usage     Run one Colab command through a saved share
`)
}

// stringSliceFlag lets flags like --pubkey and --github be passed multiple times.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// reorderFlags allows flags to appear after positional arguments so commands
// like 'colab-share up myshare --ttl 4h' parse cleanly with Go's stdlib flag.
func reorderFlags(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, arg)
		}
	}
	return flags, pos
}
