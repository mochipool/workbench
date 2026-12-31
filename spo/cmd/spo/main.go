//go:build linux || darwin

// Command spo is the composition root: it wires adapters to use cases and
// does nothing else. The block producer's start-up helper, `spo node-keys`, is
// apart from it, in package nodekeys.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/cmd/spo/nodekeys"
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/fido2cli"
	"github.com/mochipool/workbench/spo/internal/adapters/toolchain"
	"github.com/mochipool/workbench/spo/internal/platform/execx"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// minLockedBuffers is the least number of page-sized secret buffers the
// locked-memory budget must allow.
const minLockedBuffers = 64

// version and commit are set at build time with -ldflags (tools/build-release.sh,
// tools/spo.nix).
var (
	version = "dev"
	commit  = ""
)

// buildTags are the -tags the binary was built with, as the Go toolchain
// recorded them.
func buildTags() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "-tags" {
				return s.Value
			}
		}
	}
	return ""
}

// main gives the process to the block producer's start-up helper when its first
// argument names it, and otherwise runs the command tree, which cannot write a
// key in clear. The helper comes first, before any configuration, workspace,
// unlock or toolchain code, and never returns here. internal/archtest pins this
// function.
//
// spec: SPO-Xcustody-INV-620, SPO-Xcustody-INV-621
func main() {
	if code, mine := nodekeys.Main(os.Args[1:]); mine {
		os.Exit(code)
	}
	os.Exit(run())
}

func run() int {
	// Before anything can hold a key: no core dumps, not ptrace-able (E4).
	if err := secret.HardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "spo: cannot harden the process:", err)
		return 1
	}
	// Locked memory: every secret lives in locked pages, so the limit is
	// read once, up front, and a budget too small to work with is refused
	// with the remedy instead of failing in the middle of a command.
	if err := secret.Init(); err != nil {
		fmt.Fprintln(os.Stderr, "spo:", cli.MemlockAdvice+": "+err.Error())
		return 1
	}
	if b := secret.Budget(); !b.Unlimited && b.Limit < minLockedBuffers*uint64(os.Getpagesize()) {
		fmt.Fprintf(os.Stderr, "spo: the locked-memory limit (RLIMIT_MEMLOCK) leaves %d bytes for secrets, fewer than the %d buffers spo needs. %s\n",
			b.Limit, minLockedBuffers, cli.MemlockAdvice)
		return 1
	}
	defer secret.Purge()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	deps, err := buildDeps(os.Stdout, os.Stderr, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "spo:", err)
		return 1
	}

	root := buildRoot(deps)
	args := os.Args[1:]
	if dir := os.Getenv(envWorkspace); dir != "" {
		args = append([]string{"--workspace=" + dir}, args...) // a -C after it wins
	}
	if isTerminal(int(os.Stdin.Fd())) && isTerminal(int(os.Stdout.Fd())) {
		args = homeArgs(buildRoot(deps), args, os.Getenv("TERM"))
	}
	if err := cli.Execute(ctx, root, args, os.Stdout); err != nil {
		if errors.Is(err, secret.ErrMemoryLimit) {
			err = errors.New(cli.MemlockAdvice)
		}
		fmt.Fprintln(os.Stderr, "spo:", cli.SafeMessage(err))
		return cli.ExitCode(err)
	}
	return 0
}

// envWorkspace is the workspace directory when there is no -C.
const envWorkspace = "SPO_WORKSPACE"

// homeArgs is the command line of a person at a terminal who named no command: the
// terminal UI. Anything else, a mistake and a question for help included, is left as it is,
// and so is a terminal that cannot show a full screen. probe is a command tree that is not
// run. The caller has seen that both ends are terminals: a script gets the help text, as
// always.
//
// spec: SPO-Xmail-IF-032
func homeArgs(probe *cobra.Command, args []string, term string) []string {
	if term == "" || term == "dumb" {
		return args
	}
	if c, _, err := probe.Find(args); err != nil || c != probe {
		return args
	}
	probe.InitDefaultHelpFlag()
	probe.InitDefaultVersionFlag()
	if err := probe.ParseFlags(args); err != nil || probe.Flags().NArg() > 0 || probe.Flags().Changed("help") || probe.Flags().Changed("version") {
		return args
	}
	return append(append([]string(nil), args...), "tui")
}

// buildRoot is the command tree of the binary: the tree of the cli package, the
// marks the terminal UI reads, the completion and the tui command.
func buildRoot(deps cli.Deps) *cobra.Command {
	root := cli.NewRoot(deps)
	cli.MarkForUI(root)
	cli.AttachCompletion(root, deps)
	root.AddCommand(tuiCommand(buildDeps))
	return root
}

// buildDeps wires the adapters to the command tree and loads the toolchain.
// The TUI calls it for every command it runs, with its own terminal and
// output, so a command's output and progress lines reach the TUI and never
// the real terminal.
func buildDeps(out, errw io.Writer, term cli.Terminal) (cli.Deps, error) {
	deps := newDeps(out, errw, term)
	named := os.Getenv(toolchain.EnvVar)
	manifest, err := toolchain.Load(named)
	switch {
	case err == nil:
		tc := toolchain.New(manifest, execx.OS{})
		deps.Factors = &fido2cli.Source{Tools: tc, Runner: execx.OS{}}
		deps.Toolchain, deps.Tools, deps.Release = tc, tc.Names(), tc.Release()
		deps.Genesis = func(network string) (string, string, bool) {
			n, ok := tc.Genesis(network)
			return n.ShelleyGenesis, n.ByronGenesis, ok
		}
	case errors.Is(err, toolchain.ErrNoManifest):
		deps.Toolchain, deps.NoManifest = noToolchain{err: err}, named == ""
	default:
		return deps, err
	}
	return deps, nil
}

// noToolchain refuses every tool when the binary runs without a manifest.
type noToolchain struct{ err error }

func (n noToolchain) Tool(context.Context, ports.ToolName) (ports.Tool, error) {
	if n.err != nil {
		return ports.Tool{}, n.err
	}
	return ports.Tool{}, toolchain.ErrNoManifest
}
