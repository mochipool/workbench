package cheapkdf_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/test/cheapkdf"
)

// The program itself, built as it is released but for the feature tags (what those
// link is checked by internal/archtest), refuses a workspace made at the cost of the
// tests, which this test binary opens with the same passphrase; it opens one made in
// the same way at the real floor, so the parameters are the reason.
//
// spec: SPO-Xunlock-INV-980
func TestTheBuiltProgramRefusesACheapWorkspace(t *testing.T) {
	if testing.Short() {
		t.Skip("long: links the whole program")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is absent")
	}
	bin := filepath.Join(t.TempDir(), "spo")
	if out, err := exec.Command(goBin, "build", "-o", bin, "../../cmd/spo").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	workspace := func(t *testing.T) string {
		dir := t.TempDir()
		rk, err := sqlitestore.Init(filepath.Join(dir, "workspace.spo"), pass(t))
		if err != nil {
			t.Fatal(err)
		}
		rk.Destroy()
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("network = \"preview\"\nmode = \"offline\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	verify := func(dir string) (string, error) {
		cmd := exec.Command(bin, "-C", dir, "--passphrase-fd", "0", "store", "verify")
		cmd.Stdin = strings.NewReader("correct horse battery staple\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	cheap := workspace(t)
	s, err := sqlitestore.Open(filepath.Join(cheap, "workspace.spo"), pass(t))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	out, err := verify(cheap)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(out, "failed verification: wrong passphrase") {
		t.Errorf("a cheap workspace: %v\n%s", err, out)
	}
	t.Run("real floor", func(t *testing.T) {
		cheapkdf.Production(t)
		if out, err := verify(workspace(t)); err != nil || !strings.Contains(out, "verified") {
			t.Errorf("a workspace at the real floor: %v\n%s", err, out)
		}
	})
}
