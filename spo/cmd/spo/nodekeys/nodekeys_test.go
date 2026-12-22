//go:build linux || darwin

package nodekeys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/test/netguard"
)

func TestMain(m *testing.M) { os.Exit(netguard.Run(m)) }

// spec: SPO-Xcustody-IF-006, SPO-Xcustody-PRE-014
func TestHelperUsageAndTheReleaseFileSystemRule(t *testing.T) {
	for _, args := range [][]string{nil, {"export"}, {"deliver"}, {"deliver", "--from", "x"}, {"deliver", "--to", "x"}, {"deliver", "--from", "a", "--to"}, {"deliver", "--bogus", "x"}} {
		if code := run(args, ""); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	// With the release rule a test directory, which is on disk or tmpfs, is no place for
	// an identity or a key: nothing is read or written.
	root := t.TempDir()
	for _, d := range []string{"from", "to", "creds"} {
		os.Mkdir(filepath.Join(root, d), 0o700)
	}
	os.WriteFile(filepath.Join(root, "creds", "spo-node-age-identity"), []byte("AGE-SECRET-KEY-1QQQ\n"), 0o400)
	code := run([]string{"deliver", "--from", filepath.Join(root, "from"), "--to", filepath.Join(root, "to")}, filepath.Join(root, "creds"))
	if code != 1 {
		t.Errorf("exit %d", code)
	}
	if ents, _ := os.ReadDir(filepath.Join(root, "to")); len(ents) != 0 {
		t.Errorf("wrote %v", ents)
	}
}

// Only the first argument selects the helper; everything else is left to the
// command tree, and the environment with it. Selected, the helper drops the
// environment.
//
// spec: SPO-Xcustody-INV-621, SPO-Xcustody-SEC-622
func TestOnlyTheFirstArgumentSelectsTheHelper(t *testing.T) {
	t.Setenv("SPO_STORE", "s3://bucket/prefix")
	for _, args := range [][]string{nil, {}, {""}, {"-C", "x", "node-keys", "deliver"}, {"node", "keys"}, {"help", "node-keys"}, {"Node-Keys"}, {"node-keys "}, {"--", "node-keys"}} {
		if code, mine := Main(args); mine || code != 0 {
			t.Errorf("%q: code %d, taken %v", args, code, mine)
		}
	}
	if os.Getenv("SPO_STORE") == "" {
		t.Fatal("the environment was dropped although the helper was not named")
	}
	env := os.Environ()
	defer func() {
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			os.Setenv(k, v)
		}
	}()
	for _, args := range [][]string{{"node-keys"}, {"node-keys", "export"}, {"node-keys", "-C", "x", "deliver"}, {"node-keys", "--version"}} {
		if code, mine := Main(args); !mine || code != 2 {
			t.Errorf("%q: code %d, taken %v", args, code, mine)
		}
	}
	if left := os.Environ(); len(left) != 0 {
		t.Errorf("the helper kept %d variables of the environment", len(left))
	}
}
