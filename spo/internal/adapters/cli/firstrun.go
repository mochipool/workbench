package cli

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

// What a new operator meets first: spo with nothing after it, a mistyped command,
// and what to do once a workspace exists.

const welcomeNew = `spo: stake pool operations from one binary. Your keys stay on this computer, sealed.

There is no workspace in this directory. Make one:

  spo init --network preview --mode light     a test network, over Koios
  spo init --network mainnet --mode light     the real one
  spo init --network mainnet                  offline: for a machine with no network

To restore or bring one here: spo store restore, spo store attach s3://...,
or spo workspace import DIR after init (the files of the upstream scripts).

Every command: spo --help        A terminal interface: spo tui
`

const welcomeBack = `spo: there is a workspace in this directory.

  spo tui                     a terminal interface to every command
  spo inbox                   what your peers sent you
  spo session                 meet your peers now
  spo capabilities            what works in the mode of this workspace, and why not
  spo --help                  every command
`

// Execute runs the tree on what the operator typed. Alone, spo says where to
// start. A word that is no command of its group is an error, never the help of the
// group with a success status, because a script would take that for done.
//
// spec: SPO-Xcustody-IF-010
func Execute(ctx context.Context, root *cobra.Command, args []string, out io.Writer) error {
	if len(args) == 0 {
		if exists(WorkspaceFile) || exists(configFile) {
			fmt.Fprint(out, welcomeBack)
		} else {
			fmt.Fprint(out, welcomeNew)
		}
		return nil
	}
	if err := unknownInGroup(root, args); err != nil {
		return err
	}
	root.SetArgs(args)
	c, err := root.ExecuteContextC(ctx)
	if err != nil && c != nil && argCountRE.MatchString(err.Error()) {
		return fmt.Errorf("%w\nusage: %s\nmore: %s --help", err, c.UseLine(), c.CommandPath())
	}
	return err
}

// argCountRE is what cobra says of a wrong number of arguments.
var argCountRE = regexp.MustCompile(`^(accepts (at most |between )?\d|requires at least \d)`)

func unknownInGroup(root *cobra.Command, args []string) error {
	c, rest, err := root.Find(args)
	if err != nil || c == root || c.Runnable() || !c.HasSubCommands() {
		return nil // cobra says it, or there is nothing to say
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" || strings.HasPrefix(a, "--help=") {
			return nil
		}
	}
	if c.ParseFlags(rest) != nil || len(c.Flags().Args()) == 0 {
		return nil // a flag error is cobra's; no word at all shows the help
	}
	word := c.Flags().Args()[0]
	msg := fmt.Sprintf("unknown command %q for %q", word, c.CommandPath())
	if c.SuggestionsMinimumDistance <= 0 {
		c.SuggestionsMinimumDistance = 2
	}
	if s := c.SuggestionsFor(word); len(s) > 0 {
		msg += ". Did you mean: " + strings.Join(s, ", ") + "?"
	}
	return fmt.Errorf("%s\nmore: %s --help", msg, c.CommandPath())
}

// What is said where an operator can still do something about it: after init and
// after a backup.
const (
	nothingWithoutBackup = "With one computer and no backup, NOTHING can be recovered when this computer is lost or breaks:\nnot the keys, not the recovery key's use, not your identity. Make the copy today and keep it elsewhere."
	backupWhere          = "Keep this copy somewhere else than this computer (another disk, another place). With one computer\nand no backup, nothing can be recovered when it is lost or breaks."
)

// printFirstSteps follows a successful init.
//
// spec: SPO-Xcustody-IF-010
func (a *app) printFirstSteps(mode string) {
	at := "spo"
	if a.workspace != "." {
		at += " -C " + a.workspace
	}
	w := a.d.Out
	fmt.Fprintf(w, "\nNext:\n  %s wallet new NAME --stake       a wallet with a stake key\n  %s pool keys generate POOL       the cold keys of a new pool\n  %s store backup FILE             a sealed copy, to keep somewhere else\n", at, at, at)
	defer fmt.Fprintln(w, nothingWithoutBackup)
	if mode == ModeOffline {
		fmt.Fprintf(w, "This workspace is offline: it never uses the network, so it cannot open a session\nwith a peer (it exchanges files). To change that: %s mode set light\n", at)
		return
	}
	fmt.Fprintf(w, "  %s party init --label NAME       an identity, to work with other operators\n", at)
}

// shortUsage replaces the list of global flags, which is longer than the help of
// most commands, by the way to see it.
func shortUsage(tmpl string) string {
	const from, to = "Global Flags:\n{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}", "Global flags (the workspace directory -C, how to unlock): spo --help"
	return strings.Replace(tmpl, from, to, 1)
}
