//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/hex"
	"io/fs"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/location"
)

// TestMoveIsKilled is the process that the tests below kill: it runs `store move` and
// dies by SIGKILL at the step named, so nothing of it is cleaned up.
func TestMoveIsKilled(t *testing.T) {
	at, dir, to := os.Getenv("SPO_TEST_KILL_AT"), os.Getenv("SPO_TEST_KILL_DIR"), os.Getenv("SPO_TEST_KILL_TO")
	if at == "" {
		t.Skip("a child process of TestAKilledMoveLeavesOnePlace")
	}
	moveStep = func(name string) {
		if name == at {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	out, err := exec(t, nil, "-C", dir, "--passphrase-fd", "3", "store", "move", to, "--yes")
	t.Fatalf("the move went past %q: %v\n%s", at, err, out)
}

func killMove(t *testing.T, at, dir, to string) {
	t.Helper()
	r, w, err := os.Pipe() // a file would leave the passphrase where the test looks for it
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w.WriteString(testPass + "\n")
	w.Close()
	cmd := osexec.Command(os.Args[0], "-test.run=^TestMoveIsKilled$", "-test.v")
	cmd.Env = append(os.Environ(), "SPO_TEST_KILL_AT="+at, "SPO_TEST_KILL_DIR="+dir, "SPO_TEST_KILL_TO="+to)
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.CombinedOutput()
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("the child was not killed at %q: %v\n%s", at, err, out)
	}
}

// clearText fails when a file below the directories holds one of the texts.
func clearText(t *testing.T, texts map[string]string, dirs ...string) {
	t.Helper()
	n := 0
	for _, d := range dirs {
		err := filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(p)
			n++
			for what, x := range texts {
				if bytes.Contains(b, []byte(x)) {
					t.Errorf("%s holds %s in clear", p, what)
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n == 0 {
		t.Fatal("no file was looked at")
	}
}

func leftIn(t *testing.T, dir string) (out []string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), cli.WorkspaceFile) {
			out = append(out, e.Name())
		}
	}
	return out
}

// A move that is killed between any two of its steps leaves the workspace in one
// place that the ordinary commands open or name, nothing in clear anywhere, and the
// same command finishes it.
//
// spec: SPO-Xstate-INV-651, SPO-Xstate-INV-652, SPO-Xstate-SEC-651, SPO-Xstate-INV-650
func TestAKilledMoveLeavesOnePlace(t *testing.T) {
	_, rec := template(t)
	for _, c := range []struct {
		at string
		// opens: the directory's own commands open the workspace
		opens bool
	}{{"noted", true}, {"arrived", true}, {"retired", false}, {"configured", true}} {
		t.Run(c.at, func(t *testing.T) {
			isolateTmp(t)
			desk, to := copyWorkspace(t), t.TempDir()
			seed, addr := importWallet(t, desk)
			secrets := map[string]string{"the passphrase": testPass, "the recovery key": rec, "a signing key": string(seed),
				"a signing key in hex": hex.EncodeToString(seed), "an address": addr, "a name": walletName}
			killMove(t, c.at, desk, to)
			clearText(t, secrets, desk, to, os.TempDir())

			out, err := withPass(t, desk, testPass, "store", "verify")
			switch {
			case c.opens && err != nil:
				t.Fatalf("the workspace does not open: %v\n%s", err, out)
			case !c.opens && (err == nil || !strings.Contains(err.Error(), "Nothing is lost: finish it with: spo store move") || !strings.Contains(err.Error(), to)):
				t.Fatalf("the way out is not named: %v\n%s", err, out)
			}
			if !c.opens { // it is at the new place, complete
				if out, err := withPass(t, desk, testPass, "--store", to, "store", "verify"); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				if _, err := withPass(t, desk, testPass, "store", "move", t.TempDir(), "--yes"); err == nil || !strings.Contains(err.Error(), "finish it with") {
					t.Errorf("a move to a third place: %v", err)
				}
			}
			if out, err := exec(t, nil, "-C", desk, "store", "location"); err != nil || !strings.Contains(out, "Interrupted: ") {
				t.Errorf("store location says nothing: %v\n%s", err, out)
			}

			out, err = withPass(t, desk, testPass, "store", "move", to, "--yes")
			if err != nil {
				t.Fatalf("the same command does not finish the move: %v\n%s", err, out)
			}
			mustHave(t, out, "Moved the workspace to", "the old one in", "was removed")
			if l := leftIn(t, desk); len(l) != 0 {
				t.Errorf("the old directory still holds %v", l)
			}
			out, err = withPass(t, desk, testPass, "list")
			if err != nil || !strings.Contains(out, walletName) {
				t.Errorf("the wallet did not come along: %v\n%s", err, out)
			}
			if l := strings.Join(leftIn(t, to), " "); strings.Contains(l, "-wal") || strings.Contains(l, "-shm") {
				t.Errorf("the new directory holds %v", l)
			}
			clearText(t, secrets, desk, to)
			if m, _ := filepath.Glob(filepath.Join(os.TempDir(), location.WorkPrefix+"*")); len(m) != 0 {
				t.Errorf("the working copy of the killed move is still there: %v", m)
			}
		})
	}
}

// A copy that a killed move left and that the workspace has since gone past is never
// used and never replaced: the operator is told what it is.
//
// spec: SPO-Xstate-INV-652
func TestAnAbandonedCopyDoesNotReplaceTheWorkspace(t *testing.T) {
	isolateTmp(t)
	desk, to := copyWorkspace(t), t.TempDir()
	killMove(t, "arrived", desk, to)
	if out, err := withPass(t, desk, testPass, "pool", "vrf", "generate", "later"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := withPass(t, desk, testPass, "store", "move", to, "--yes")
	if err == nil || !strings.Contains(err.Error(), "an older state") || !strings.Contains(err.Error(), "contains everything it holds") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, x := range []string{"", ".head"} {
		if err := os.Remove(filepath.Join(to, cli.WorkspaceFile+x)); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := withPass(t, desk, testPass, "store", "move", to, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := withPass(t, desk, testPass, "pool", "vrf", "generate", "later"); err == nil {
		t.Errorf("the change made after the kill is lost:\n%s", out)
	}
}

// --keep-old sets the old copy aside, and only then; a later move does not delete it.
//
// spec: SPO-Xstate-INV-651
func TestMoveKeepsTheOldCopyOnlyWhenAsked(t *testing.T) {
	isolateTmp(t)
	desk, to := copyWorkspace(t), t.TempDir()
	out, err := withPass(t, desk, testPass, "store", "move", to, "--yes", "--keep-old")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "The old copy is kept, as asked", ".moved-", "does not reach it")
	kept, _ := filepath.Glob(filepath.Join(desk, cli.WorkspaceFile+".moved-*[0-9]"))
	if len(kept) != 1 {
		t.Fatalf("kept: %v", kept)
	}
	if out, err := withPass(t, desk, testPass, "pool", "vrf", "generate", "later"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err = withPass(t, desk, testPass, "store", "move", desk, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if l := leftIn(t, to); len(l) != 0 {
		t.Errorf("the directory it left again holds %v", l)
	}
	if out, err = withPass(t, desk, testPass, "store", "move", to, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Sealed copies that earlier moves left there are not touched: "+filepath.Base(kept[0]))
	if !exists(kept[0]) || exists(filepath.Join(desk, cli.WorkspaceFile)) {
		t.Error("the copy that was asked for is gone, or the old file is not")
	}
}

// The same with a bucket on either side: the move ends (here by a panic, so the
// location's lease is given back) after the old place was retired, and is finished.
//
// spec: SPO-Xstate-INV-652
func TestAnInterruptedMoveToAndFromABucketIsFinished(t *testing.T) {
	remoteEnv(t)
	rig := newFidoRig(t, "one", "")
	desk, _ := toHardware(t, rig)
	interrupted := func(to string) {
		t.Helper()
		moveStep = func(name string) {
			if name == "retired" {
				panic("interrupted")
			}
		}
		defer func() {
			moveStep = nil
			if recover() == nil {
				t.Fatal("the move was not interrupted")
			}
		}()
		onComputer(t, rig, desk, "store", "move", to, "--yes")
	}
	interrupted(homeURL)
	if _, err := onComputer(t, rig, desk, "store", "verify"); err == nil || !strings.Contains(err.Error(), "spo store move") {
		t.Fatalf("%v", err)
	}
	out := mustOn(t, rig, desk, "store", "move", homeURL, "--yes")
	mustHave(t, out, "Moved the workspace to", "spo store attach", "was removed")
	if l := leftIn(t, desk); len(l) != 0 {
		t.Errorf("the directory still holds %v", l)
	}
	mustOn(t, rig, desk, "store", "verify")

	interrupted(desk)
	if _, err := onComputer(t, rig, desk, "store", "verify"); err == nil || !strings.Contains(err.Error(), "finish it with") {
		t.Fatalf("%v", err)
	}
	out = mustOn(t, rig, desk, "store", "move", desk, "--yes")
	mustHave(t, out, "Moved the workspace to", "keeps its last sealed copy")
	mustOn(t, rig, desk, "store", "verify")
	if exists(filepath.Join(desk, cli.WorkspaceFile+".move")) {
		t.Error("the note of the move is still there")
	}
}
