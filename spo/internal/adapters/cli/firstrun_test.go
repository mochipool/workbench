package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// The first words an operator types: a word that is no command, too few arguments,
// --help. Each answer names what to type next. (With no workspace: TestJourney01StartAlone.)
//
// spec: SPO-Xcustody-IF-010
func TestFirstWords(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		root := NewRoot(Deps{Out: &out, Err: &out})
		err := Execute(context.Background(), root, append([]string{"-C", dir}, args...), &out)
		return out.String(), err
	}
	for want, args := range map[string][]string{
		`unknown command "lst" for "spo wallet"`: {"wallet", "lst"},
		"Did you mean: export-key?":              {"stake", "export-ke"},
		"usage: spo stake import-key <name>":     {"stake", "import-key", "bob"},
		"more: spo stake import-key --help":      {"stake", "import-key", "bob"},
	} {
		out, err := run(args...)
		if err == nil || !strings.Contains(out+err.Error(), want) {
			t.Errorf("%v: want %q, have %v\n%s", args, want, err, out)
		}
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Errorf("something was written: %v", es)
	}
	if out, err := run("stake", "import-key", "--help"); err != nil || strings.Contains(out, "--recovery-key-fd") || !strings.Contains(out, "Global flags") {
		t.Errorf("help: %v\n%s", err, out)
	}
}
