package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstest/integration"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/fido2cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tui"
)

// homeTUI is the TUI as `spo tui` builds it, headless, over a workspace.
func homeTUI(t *testing.T, dir string, edit func(*cli.Deps), globals ...string) *tui.Driver {
	t.Helper()
	build, desk := sharing(func(out, errw io.Writer, term cli.Terminal) (cli.Deps, error) {
		deps := newDeps(out, errw, term)
		if edit != nil {
			edit(&deps)
		}
		return deps, nil
	})
	d, err := tui.NewDriver(tui.Options{Desk: desk, Factory: tuiFactory(build), Globals: append([]string{"-C=" + dir}, globals...),
		Status: func() tui.Status { return workspaceStatus(dir, nil) }, Names: tuiNames(build, dir, nil)})
	if err != nil {
		t.Fatal(err)
	}
	d.Resize(160, 40)
	t.Cleanup(d.Close)
	return d
}

func see(t *testing.T, d *tui.Driver, want ...string) {
	t.Helper()
	if err := d.Until(2*time.Minute, func(s string) bool {
		for _, w := range want {
			if !strings.Contains(s, w) {
				return false
			}
		}
		return true
	}); err != nil {
		t.Fatalf("no %q: %v", want, err)
	}
}

// finish waits for the foreground command and leaves it.
func finish(t *testing.T, d *tui.Driver) tui.State {
	t.Helper()
	st, err := d.Await(2 * time.Minute)
	if err != nil || !st.Done {
		t.Fatalf("%+v %v", st, err)
	}
	d.Back()
	return st
}

// The tunnel lock of the workspace is held by another program: the TUI opens the lists
// on the real sealed store, and commands run beside them over the one handle: mail with
// no question, a new key with the passphrase, and what replaces the file not at all.
//
// spec: SPO-Xmail-IF-031, SPO-Xmail-INV-010, SPO-Xmail-INV-011, SPO-Xmail-SEC-011
func TestTUIListsAndCommandsOverOneSealedStore(t *testing.T) {
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	t.Cleanup(func() { derpRegion = nil })
	w := newPartyWorld(t, true)
	dir := w.r.dir
	os.WriteFile(filepath.Join(dir, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600)
	release, err := lockTunnel(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	d := homeTUI(t, dir, nil)
	if err := d.Open("session"); err != nil {
		t.Fatal(err)
	}
	if err := d.Set("--shelley-genesis", w.r.genesis); err != nil {
		t.Fatal(err)
	}
	d.Press("ctrl+r")
	see(t, d, "SESSION WAITS FOR AN ANSWER")
	d.Answer(testPass)
	see(t, d, "session runs in another program, lists only", "0/1 peers online", "open for writing")

	d.Press("4")
	see(t, d, "bob")
	d.Press("m")
	see(t, d, "Conversation with bob")
	d.Type("over one handle")
	d.Press("enter")
	see(t, d, "| over one handle", "[waiting]") // no passphrase was asked
	d.Press("esc")
	d.Press("3")
	see(t, d, "waiting: no link card of bob yet", "1 waiting to go")

	if err := d.Open("pool", "vrf", "generate"); err != nil {
		t.Fatal(err)
	}
	d.Type("beside")
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	if st, err := d.Await(2 * time.Minute); err != nil || !st.Secret {
		t.Fatalf("a new key beside a session asked no passphrase: %+v %v", st, err)
	}
	d.Answer(testPass)
	if st := finish(t, d); st.Err != nil {
		t.Fatal(st.Err, st.ErrOut)
	}
	if err := d.Open("store", "passphrase", "change"); err != nil {
		t.Fatal(err)
	}
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	if st := finish(t, d); st.Err == nil || !strings.Contains(st.Err.Error(), "stop the session first") {
		t.Fatalf("a rekey under a session: %+v", st)
	}
	d.Press("o")
	see(t, d, "session off")
	d.Close()
	if out, err := withPass(t, dir, testPass, "store", "verify"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The lists of a workspace in a bucket are opened with the authenticator and without the
// right to write: nobody is kept out, and a command that writes is refused.
//
// spec: SPO-Xmail-IF-031, SPO-Xmail-INV-011
func TestTUIListsOfAWorkspaceInABucket(t *testing.T) {
	buildFakeFido(t) // before remoteEnv moves the temporary directory: other tests use it too
	remoteEnv(t)
	rig := newFidoRig(t, "one", "")
	dir, _ := toHardware(t, rig)
	mustOn(t, rig, dir, "party", "init", "--label", "desk")
	mustOn(t, rig, dir, "store", "move", homeURL, "--device", "desk", "--yes")
	d := homeTUI(t, dir, func(deps *cli.Deps) {
		deps.Factors = &fido2cli.Source{Tools: fidoTools{rig.dir}, Runner: fidoRunner{rig.cfg}}
	}, "--fido2-device="+dev0)
	d.Press("o")
	see(t, d, "SESSION WAITS FOR AN ANSWER")
	d.Answer(fidoPIN)
	see(t, d, "lists open", "read-only, sealed at")
	if err := d.Open("inbox"); err != nil { // reads, and asks for nothing more
		t.Fatal(err)
	}
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	if st := finish(t, d); st.Err != nil {
		t.Fatal(st.Err)
	}
	if err := d.Open("pool", "vrf", "generate"); err != nil {
		t.Fatal(err)
	}
	d.Type("x")
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	if st := finish(t, d); st.Err == nil || !strings.Contains(st.Err.Error(), "only to look at") {
		t.Fatalf("a write over read-only lists: %+v", st)
	}
	if out, err := newKeys(t, rig, dir, "elsewhere"); err != nil { // another program writes meanwhile
		t.Fatalf("%v\n%s", err, out)
	}
}

// A session that has a bucket's workspace open lends it to a command beside it, which
// writes after the authenticator was presented again; what it wrote is in the bucket
// when it ended, for another program that writes while the session goes on.
//
// spec: SPO-Xmail-INV-010, SPO-Xmail-SEC-011, SPO-Xstate-INV-010
func TestTUICommandWritesToABucketBesideASession(t *testing.T) {
	buildFakeFido(t) // before remoteEnv moves the temporary directory: other tests use it too
	remoteEnv(t)
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	t.Cleanup(func() { derpRegion = nil })
	rig := newFidoRig(t, "one", "")
	dir, _ := toHardware(t, rig)
	mustOn(t, rig, dir, "party", "init", "--label", "desk", "--tailcat")
	mustOn(t, rig, dir, "store", "move", homeURL, "--device", "desk", "--yes")
	toml := filepath.Join(dir, "config.toml")
	b, err := os.ReadFile(toml)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toml, []byte(strings.Replace(string(b), `mode = "offline"`, `mode = "online"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	d := homeTUI(t, dir, func(deps *cli.Deps) {
		deps.Factors = &fido2cli.Source{Tools: fidoTools{rig.dir}, Runner: fidoRunner{rig.cfg}}
	}, "--fido2-device="+dev0)
	if err := d.Open("session"); err != nil {
		t.Fatal(err)
	}
	if err := d.Set("--shelley-genesis", writeGenesis(t)); err != nil {
		t.Fatal(err)
	}
	d.Press("ctrl+r")
	see(t, d, "SESSION WAITS FOR AN ANSWER")
	d.Answer(fidoPIN)
	see(t, d, "session ON", "open for writing, sealed at")
	if err := d.Open("pool", "vrf", "generate"); err != nil {
		t.Fatal(err)
	}
	d.Type("beside")
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	if st, err := d.Await(2 * time.Minute); err != nil || !st.Secret {
		t.Fatalf("the authenticator was not asked for again: %+v %v", st, err)
	}
	d.Answer(fidoPIN)
	if st := finish(t, d); st.Err != nil {
		t.Fatal(st.Err, st.ErrOut)
	}
	see(t, d, "session ON")
	if out, err := newKeys(t, rig, dir, "beside"); err == nil { // it is there: a second time is refused
		t.Errorf("the key was not stored while the session is open:\n%s", out)
	}
	if out, err := newKeys(t, rig, dir, "elsewhere"); err != nil {
		t.Errorf("another program beside the session: %v\n%s", err, out)
	}
	d.Press("s")
	d.Press("y")
	see(t, d, "session off")
	d.Close()
	if out, err := newKeys(t, rig, dir, "beside"); err == nil {
		t.Errorf("the key was not stored:\n%s", out)
	}
}
