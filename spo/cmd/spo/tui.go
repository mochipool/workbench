//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/config"
	"github.com/mochipool/workbench/spo/internal/adapters/tui"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/tty"
)

// depsBuilder makes the dependencies of one command tree with the given
// output and terminal.
type depsBuilder func(out, errw io.Writer, term cli.Terminal) (cli.Deps, error)

// tuiFactory is what the TUI is given to build the command tree: the same
// cli.NewRoot the binary runs, over dependencies whose terminal and output
// are the TUI's (ADR 0009). It builds nothing else, so a command added to
// the CLI is in the TUI.
func tuiFactory(build depsBuilder) tui.Factory {
	return func(t tui.Terminal, out, errw io.Writer) (*cobra.Command, error) {
		deps, err := build(out, errw, t)
		if err != nil {
			return nil, err
		}
		root := cli.NewRoot(deps)
		cli.MarkForUI(root)
		return root, nil
	}
}

// tuiCommand is `spo tui`.
func tuiCommand(build depsBuilder) *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Open the terminal UI: the same commands as menus and forms",
		Long: `Open a full-screen terminal UI over the command tree. Every command is a menu
entry; a form is generated from its usage line and flags; running it asks its
questions (passphrase, confirmations) in a modal, exactly as the command
phrases them. The TUI has no behaviour of its own: whatever a command refuses,
confirms or records is what you get on the command line.

A session with your peers (spo session) can run in the background while you work:
s starts and stops it, and the inbox, the outbox and the peers have a screen each.

The global flags (-C DIR, --accept-rollback) apply to everything you do in it.
The workspace is not opened until a command needs it, and stays open while a
session runs. spo without a command opens this UI at a terminal.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !isTerminal(int(os.Stdin.Fd())) || !isTerminal(int(os.Stdout.Fd())) {
				return errors.New("spo tui needs a terminal on standard input and output; use the commands directly in scripts")
			}
			globals, dir, err := sessionFlags(cmd)
			if err != nil {
				return err
			}
			build, desk := sharing(build)
			look := tuiLook(dir)
			return tui.Run(cmd.Context(), tui.Options{
				Desk:     desk,
				Factory:  tuiFactory(build),
				Globals:  globals,
				Status:   func() tui.Status { return workspaceStatus(dir, globals) },
				StartDir: dir,
				Lock:     tuiLock(dir),
				Names:    tuiNames(build, dir, globals),
				Theme:    look.Theme,
				Glyphs:   look.Glyphs,
				Motion:   look.Motion,
				Cards:    look.Cards == "on", Activity: look.Activity == "on", Companion: look.Companion == "on",
			})
		},
	}
}

// defaultIdleLock is how long the TUI waits for a key before it locks.
const defaultIdleLock = 15 * time.Minute

// idleLockOff warns that the screen never locks on its own.
const idleLockOff = "the idle lock is OFF ([tui] idle_lock = 0): whoever sits down here can read and send. ctrl+l locks now"

// tuiLock reads [tui] of config.toml. A file that cannot be read gives the
// defaults: the lock is on.
//
// spec: SPO-Xmail-IF-046
func tuiLock(dir string) *tui.LockOptions {
	l := &tui.LockOptions{After: defaultIdleLock, StopSession: true, Command: []string{"unlock-check"}}
	cfg, err := loadConfig(dir)
	if err != nil || cfg.TUI == nil {
		return l
	}
	if n := cfg.TUI.IdleLock; n != nil {
		l.After = time.Duration(*n) * time.Minute
		if *n == 0 {
			l.Notice = idleLockOff
		}
	}
	l.StopSession = cfg.TUI.LockedSession != "keep"
	return l
}

// tuiLook reads the look of [tui] in config.toml: its theme, glyphs and motion. A
// file that cannot be read, or none of these keys, gives "auto", "auto", "on".
//
// spec: SPO-Xmail-IF-705
func tuiLook(dir string) cli.TUIConfig {
	l := cli.TUIConfig{Theme: "auto", Glyphs: "auto", Motion: "on"}
	cfg, err := loadConfig(dir)
	if err != nil || cfg.TUI == nil {
		return l
	}
	l.Cards, l.Activity, l.Companion = cfg.TUI.Cards, cfg.TUI.Activity, cfg.TUI.Companion
	for _, v := range []struct {
		to   *string
		from string
	}{{&l.Theme, cfg.TUI.Theme}, {&l.Glyphs, cfg.TUI.Glyphs}, {&l.Motion, cfg.TUI.Motion}} {
		if v.from != "" {
			*v.to = v.from
		}
	}
	return l
}

// sharing makes every command tree of one program run use the same open workspace
// (cli.Shared), and returns where its lists are read.
func sharing(build depsBuilder) (depsBuilder, *cli.Shared) {
	shared := cli.NewShared()
	return func(out, errw io.Writer, term cli.Terminal) (cli.Deps, error) {
		deps, err := build(out, errw, term)
		deps.Shared = shared
		return deps, err
	}, shared
}

// tuiNames is how the TUI learns the names the workspace holds, for
// completion: the CLI's own listing (names only), over the session's global
// flags. It gets a passphrase only when the operator asks the TUI to unlock
// the names; without one a sealed workspace is not opened.
func tuiNames(build depsBuilder, dir string, globals []string) tui.NameLister {
	has := func(flag string) bool {
		for _, g := range globals {
			if g == flag+"=true" {
				return true
			}
		}
		return false
	}
	upstream, rollback := has("--upstream-layout"), has("--accept-rollback")
	store := storeFlagOf(globals)
	return func(ctx context.Context, pass *secret.Buffer) (map[string][]string, error) {
		deps, err := build(io.Discard, io.Discard, nil)
		if err != nil {
			return nil, err
		}
		names, err := cli.WorkspaceNames(ctx, deps, dir, store, upstream, rollback, pass)
		if errors.Is(err, cli.ErrSealed) {
			return nil, tui.ErrLocked
		}
		return names, err
	}
}

// storeFlagOf is --store among the session's global flags.
func storeFlagOf(globals []string) string {
	for _, g := range globals {
		if v, ok := strings.CutPrefix(g, "--store="); ok {
			return v
		}
	}
	return ""
}

func isTerminal(fd int) bool {
	return tty.IsTerminal(fd)
}

// sessionFlags turns the global flags given on the command line into the
// arguments every command of the session starts with, and returns the
// workspace directory.
func sessionFlags(cmd *cobra.Command) (args []string, dir string, err error) {
	dir = "."
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Name == "help" {
			return
		}
		if f.Name == "passphrase-fd" {
			err = errors.New("--passphrase-fd does not apply to the TUI: it asks for the passphrase when a command needs it")
			return
		}
		args = append(args, "--"+f.Name+"="+f.Value.String())
		if f.Name == "workspace" {
			dir = f.Value.String()
		}
	})
	return args, dir, err
}

const setupUnfinished = "the setup is not finished: run init"

// workspaceStatus reads the header without opening the workspace: config.toml is
// public, and whether the sealed file exists is a stat.
func workspaceStatus(dir string, globals []string) tui.Status {
	s := tui.Status{Workspace: dir}
	for _, g := range globals {
		if g == "--upstream-layout=true" {
			s.State = "upstream layout (keys unsealed)"
			s.NoCredential = true
		}
	}
	cfg, err := loadConfig(dir)
	switch {
	case err == nil:
		s.Network, s.Mode = cfg.Network, cfg.Mode
	case errors.Is(err, os.ErrNotExist):
		s.State, s.Empty = "no workspace here: run init", true
	case errors.Is(err, config.ErrIncomplete):
		s.State, s.Empty = setupUnfinished, true
	default:
		s.State = "settings: " + err.Error()
	}
	if pl, err := newStatePlaces().resolve(storeFlagOf(globals), dir); err != nil {
		s.State = "store: " + err.Error()
	} else if pl != nil {
		s.Empty = false
		if _, here := pl.OnThisComputer(); !here {
			// nothing is asked of the location for a header
			s.State = "sealed, at " + pl.String() + ": fetched while a command runs"
		}
	}
	if s.State == "" || s.Empty {
		if _, err := os.Lstat(filepath.Join(dir, cli.WorkspaceFile)); err == nil {
			s.Empty = false
			s.State = "sealed, closed between commands"
		}
	}
	return s
}
