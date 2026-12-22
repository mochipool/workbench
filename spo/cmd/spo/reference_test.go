//go:build linux || darwin

package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var updateReference = flag.Bool("update-reference", false, "write the command index of docs/reference/spo-cli.md from the command tree")

const (
	referencePath  = "../../../docs/reference/spo-cli.md"
	referenceBegin = "<!-- BEGIN generated command index: do not edit -->\n"
	referenceEnd   = "<!-- END generated command index -->\n"
)

// releaseTree is the command tree as the release binary shows it.
func releaseTree(t *testing.T, out io.Writer) *cobra.Command {
	t.Helper()
	d := newDeps(out, io.Discard, nil)
	if d.OpenUpstream != nil {
		t.Skip("the reference is that of the release build, not of the plainlayout one")
	}
	root := buildRoot(d)
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	return root
}

// commandIndex is every command that is not hidden, with its flags.
func commandIndex(root *cobra.Command) string {
	var b bytes.Buffer
	flags := func(fs *pflag.FlagSet) {
		fs.VisitAll(func(f *pflag.Flag) {
			if f.Hidden || f.Name == "help" {
				return
			}
			b.WriteString("- `")
			if f.Shorthand != "" {
				b.WriteString("-" + f.Shorthand + ", ")
			}
			b.WriteString("--" + f.Name)
			if typ := f.Value.Type(); typ != "bool" {
				b.WriteString(" " + typ)
			}
			b.WriteString("`: " + oneLine(f.Usage))
			switch f.DefValue {
			case "", "false", "0", "-1", "[]", "0s":
			default:
				b.WriteString(" (default `" + f.DefValue + "`)")
			}
			b.WriteString("\n")
		})
	}
	b.WriteString("\n### Flags of every command\n\n")
	flags(root.PersistentFlags())
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		if c != root {
			use := c.UseLine()
			use = strings.TrimSuffix(use, " [flags]")
			b.WriteString("\n#### " + "`" + use + "`\n\n" + oneLine(c.Short) + "\n")
			own := c.LocalFlags()
			has := false
			own.VisitAll(func(f *pflag.Flag) { has = has || !f.Hidden && f.Name != "help" })
			if has {
				b.WriteString("\n")
				flags(own)
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
	return b.String()
}

// oneLine keeps a help text from breaking the page: one line, and no tag or table.
func oneLine(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "|", "\\|").Replace(strings.Join(strings.Fields(s), " "))
}

// The reference cannot drift: its command index is what the command tree says,
// so a command or a flag that exists and is not in it fails here. To write it
// again: go test ./cmd/spo -run TestCLIReference -update-reference
func TestCLIReference(t *testing.T) {
	want := commandIndex(releaseTree(t, io.Discard))
	raw, err := os.ReadFile(referencePath)
	if os.IsNotExist(err) {
		t.Skip("docs/ is not beside the module here (the Nix build copies spo/ only)")
	}
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	head, rest, ok1 := strings.Cut(page, referenceBegin)
	have, tail, ok2 := strings.Cut(rest, referenceEnd)
	if !ok1 || !ok2 {
		t.Fatalf("%s has no generated command index", referencePath)
	}
	if have == want {
		return
	}
	if *updateReference {
		if err := os.WriteFile(referencePath, []byte(head+referenceBegin+want+referenceEnd+tail), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	old := map[string]bool{}
	for _, l := range strings.Split(have, "\n") {
		old[l] = true
	}
	for _, l := range strings.Split(want, "\n") {
		if !old[l] {
			t.Errorf("not in the reference: %s", l)
		}
	}
	t.Errorf("the command index of %s is out of date: go test ./cmd/spo -run TestCLIReference -update-reference", referencePath)
}

// The shell completion of the four shells is there, and offers no value for a
// flag that names the descriptor of a secret: the secret is never on a command
// line, and neither is anything that a completion could list in its place.
func TestCompletionOffersNoSecrets(t *testing.T) {
	run := func(args ...string) string {
		var out bytes.Buffer
		root := releaseTree(t, &out)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	for _, sh := range []string{"bash", "zsh", "fish"} {
		if out := run("completion", sh); !strings.Contains(out, "__complete") {
			t.Errorf("completion %s does not ask the binary", sh)
		}
	}
	n := 0
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if !strings.HasSuffix(f.Name, "-fd") || f.Hidden {
				return
			}
			n++
			fn, ok := c.GetFlagCompletionFunc(f.Name)
			if !ok {
				return
			}
			if got, _ := fn(c, nil, ""); len(got) != 0 {
				t.Errorf("%s --%s offers %q", c.CommandPath(), f.Name, got)
			}
		})
		for _, s := range c.Commands() {
			walk(s, append(path, s.Name()))
		}
	}
	walk(releaseTree(t, io.Discard), nil)
	if n == 0 {
		t.Error("no descriptor flag was found: the check proves nothing")
	}
}
