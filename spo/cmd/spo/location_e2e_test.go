package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/fido2cli"
	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

// remoteEnv is the S3 stand-in as a home for workspaces, with short lease times.
func remoteEnv(t *testing.T) *s3stand.Server {
	t.Helper()
	isolateTmp(t)
	srv, _ := sinkEnv(t)
	homeBucket = &s3stand.Bucket{Name: "home", RequireConditionalPut: true}
	srv.AddBucket(homeBucket)
	leaseTimes = objlease.Times{Duration: 3 * time.Second, Margin: time.Second, Drain: 1100 * time.Millisecond, Poll: 50 * time.Millisecond, RequestTimeout: time.Second}
	turnTimes.Poll = 500 * time.Millisecond
	t.Cleanup(func() { leaseTimes, turnTimes = objlease.Times{}, workstate.DefaultTurnTimes() })
	t.Cleanup(func() {
		if u := srv.UnconditionalPuts(); len(u) != 0 {
			t.Errorf("unconditional puts: %+v", u)
		}
		m, _ := filepath.Glob(filepath.Join(os.TempDir(), workPrefix+"*"))
		if len(m) != 0 {
			t.Errorf("a working copy was left behind: %v", m)
		}
	})
	return srv
}

// onComputer runs a command with the daily authenticator on one computer's
// directory.
func onComputer(t *testing.T, rig *fidoRig, dir string, args ...string) (string, error) {
	t.Helper()
	pin, pinFD := fdIn(t, fidoPIN+"\n")
	defer pin.Close()
	return runFido(t, rig, nil, append([]string{"-C", dir, "--fido2-device", dev0, "--fido2-pin-fd", pinFD}, args...)...)
}

func mustOn(t *testing.T, rig *fidoRig, dir string, args ...string) string {
	t.Helper()
	out, err := onComputer(t, rig, dir, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func newKeys(t *testing.T, rig *fidoRig, dir, pool string) (string, error) {
	t.Helper()
	return onComputer(t, rig, dir, "pool", "vrf", "generate", pool)
}

var attachRE = regexp.MustCompile(`--head (\d+:[0-9a-f]{64})`)

// homeBucket is the bucket of remoteEnv; a test changes how it behaves between two
// commands.
var homeBucket *s3stand.Bucket

const homeURL = "s3://home/stake/pool"

// The whole life of a workspace in a bucket, on the real store: moved there,
// opened and changed from two computers that share nothing but the bucket and
// the authenticator, rolled back by the bucket and refused, held by one writer
// at a time, rotated, and moved back. At no time does the bucket hold anything
// but a sealed file, the pointer and the lease.
//
// spec: SPO-Xstate-IF-002, SPO-Xstate-IF-003, SPO-Xstate-IF-004, SPO-Xstate-IF-005, SPO-Xstate-INV-001, SPO-Xstate-INV-003, SPO-Xstate-INV-005, SPO-Xstate-INV-007, SPO-Xstate-INV-008, SPO-Xstate-SEC-001, SPO-Xstate-SEC-002, SPO-Xstate-OUT-001
func TestAWorkspaceLivesInABucket(t *testing.T) {
	srv := remoteEnv(t)
	rig := newFidoRig(t, "one", "")
	desk, rec := toHardware(t, rig)
	if out, err := newKeys(t, rig, desk, "first"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	// move it away
	out := mustOn(t, rig, desk, "store", "move", homeURL, "--device", "desk", "--yes")
	m := attachRE.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "Moved the workspace to") {
		t.Fatalf("%s", out)
	}
	if exists(filepath.Join(desk, cli.WorkspaceFile)) {
		t.Fatal("the workspace file is still in the directory")
	}
	if g, _ := filepath.Glob(filepath.Join(desk, cli.WorkspaceFile+".moved-*")); len(g) == 0 {
		t.Fatal("the old file was not kept aside")
	}
	if toml, _ := os.ReadFile(filepath.Join(desk, "spo.toml")); !strings.Contains(string(toml), "[store]\nlocation = \""+homeURL+"\"\ndevice = \"desk\"") {
		t.Fatalf("spo.toml:\n%s", toml)
	}

	// another computer
	laptop := filepath.Join(t.TempDir(), "ws")
	if out, err := onComputer(t, rig, laptop, "store", "attach", homeURL); err == nil || !strings.Contains(err.Error(), "--network is required") {
		t.Fatalf("attach without a network: %v\n%s", err, out)
	}
	if out, err := onComputer(t, rig, laptop, "store", "attach", homeURL, "--network", "preview", "--head", "999:"+strings.Repeat("ab", 32)); err == nil || !strings.Contains(err.Error(), "older state") {
		t.Fatalf("attach with a head the state does not contain: %v\n%s", err, out)
	}
	if exists(filepath.Join(laptop, "spo.toml")) {
		t.Fatal("a refused attach wrote spo.toml")
	}
	out = mustOn(t, rig, laptop, "store", "attach", homeURL, "--network", "preview", "--head", m[1], "--device", "laptop")
	if !strings.Contains(out, "Attached") {
		t.Fatalf("%s", out)
	}
	if out, err := newKeys(t, rig, laptop, "second"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// the change is there for the first computer, with the workspace verified
	if out, err := newKeys(t, rig, desk, "second"); err == nil {
		t.Fatalf("the change of the laptop is not seen on the desk:\n%s", out)
	}
	if out := mustOn(t, rig, desk, "store", "verify"); !strings.Contains(out, "verified") {
		t.Fatalf("%s", out)
	}
	if out := mustOn(t, rig, desk, "store", "location"); !strings.Contains(out, homeURL) || !strings.Contains(out, "free") || !strings.Contains(out, "sequence ") {
		t.Fatalf("%s", out)
	}
	for _, d := range []string{desk, laptop} { // nothing but settings and the record of the head
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if n := e.Name(); n != "spo.toml" && !strings.HasPrefix(n, "store-") && !strings.HasPrefix(n, cli.WorkspaceFile+".moved-") && !strings.HasPrefix(n, cli.WorkspaceFile+".head.lock") {
				t.Errorf("%s holds %s", d, n)
			}
		}
	}

	// held elsewhere: reading works and says so, writing is refused by name
	places := newStatePlaces()
	pl, err := places.resolve("", desk)
	if err != nil {
		t.Fatal(err)
	}
	held, err := pl.Open(context.Background(), cli.StateRequest{Write: true})
	if err != nil {
		t.Fatal(err)
	}
	if out := mustOn(t, rig, laptop, "store", "slots"); !strings.Contains(out, `being changed from "desk"`) || !strings.Contains(out, "read-only") {
		t.Fatalf("%s", out)
	}
	for _, c := range []string{"workspace slot list", "workspace policy show", "workspace checkpoint-key show", "party list", "party events", "store backup " + filepath.Join(t.TempDir(), "b.spo")} {
		out, err := onComputer(t, rig, laptop, strings.Fields(c)...)
		if err != nil && !strings.Contains(err.Error(), "has no checkpoint key") {
			t.Errorf("%s: %v\n%s", c, err, out)
		}
	}
	func() { // the wait is cut short by the command's context, as ^C would
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		var b bytes.Buffer
		root := cli.NewRoot(newDeps(&b, &b, &fakeTerm{}))
		root.SetArgs([]string{"-C", laptop, "pool", "vrf", "generate", "third"})
		if err := root.ExecuteContext(ctx); err == nil || !strings.Contains(b.String(), `in use from "desk"`) {
			t.Fatalf("a second writer: %v\n%s", err, b.String())
		}
	}()
	if err := held.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// the bucket answers with the state before the last change
	srv.Snapshot()
	if out, err := newKeys(t, rig, desk, "third"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleGet, Op: s3stand.OpGet, Key: "stake/pool/state"})
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleGet, Op: s3stand.OpGet, Key: "stake/pool/blobs/"})
	for _, args := range [][]string{{"store", "slots"}, {"store", "verify"}, {"store", "backup", filepath.Join(t.TempDir(), "old.spo")}} {
		if out, err := onComputer(t, rig, desk, args...); err == nil || !strings.Contains(err.Error(), "older") {
			t.Fatalf("%v of a rolled back workspace: %v\n%s", args, err, out)
		}
	}
	srv.ClearFaults()

	// a rekey publishes too, and what is published opens with the new factors only
	pin, pinFD := fdIn(t, fidoPIN+"\n")
	defer pin.Close()
	rpin, rpinFD := fdIn(t, fidoPIN2+"\n")
	defer rpin.Close()
	cur, curFD := fdIn(t, rec+"\n")
	defer cur.Close()
	rf, rfd := fdOut(t)
	out, err = runFido(t, rig, nil, "-C", desk, "--fido2-device", dev0, "--fido2-pin-fd", pinFD, "--recovery-pin-fd", rpinFD, "--recovery-key-in-fd", curFD, "--recovery-key-fd", rfd,
		"workspace", "rotate", "--policy", "hardware", "--recovery-device", dev1)
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if contents(rf) == "" {
		t.Fatal("no recovery key")
	}
	mustOn(t, rig, laptop, "store", "verify")

	// a key with a cold role: made in the bucket's workspace, opened with a fresh
	// touch by a command that only reads
	mustOn(t, rig, desk, "pool", "keys", "generate", "coldpool")
	if out := mustOn(t, rig, laptop, "store", "verify", "--with-cold-factor"); !strings.Contains(out, "1 cold-role record(s) were opened") {
		t.Fatalf("%s", out)
	}

	// everything the bucket was ever sent
	st, ok := srv.Current("home", "stake/pool/state")
	if !ok {
		t.Fatal("no pointer")
	}
	s, err := wsstate.Decode(st)
	if err != nil {
		t.Fatal(err)
	}
	live, ok := srv.Current("home", "stake/pool/"+s.Blob.Name)
	if !ok || !bytes.HasPrefix(live, []byte("SQLite format 3\x00")) {
		t.Fatal("the pointer names no sealed file")
	}
	for _, name := range []string{"first", "second", "third", "VrfSigningKey", "testpool"} {
		if bytes.Contains(live, []byte(name)) {
			t.Errorf("the sealed copy shows %q", name)
		}
	}
	for _, r := range srv.Records() {
		k := strings.TrimPrefix(r.Key, "stake/pool/")
		if r.Bucket == "home" && r.Op == s3stand.OpPut && !strings.HasPrefix(k, "selftest/") && k != "state" && k != "lease" && k != "checkpoint" && !wsstate.ValidBlobName(k) {
			t.Errorf("a put of %s", r.Key)
		}
	}

	// and back to a directory
	out = mustOn(t, rig, desk, "store", "move", desk, "--yes")
	if !exists(filepath.Join(desk, cli.WorkspaceFile)) || !strings.Contains(out, "Moved") {
		t.Fatalf("%s", out)
	}
	if toml, _ := os.ReadFile(filepath.Join(desk, "spo.toml")); strings.Contains(string(toml), "[store]") {
		t.Fatalf("spo.toml:\n%s", toml)
	}
	mustOn(t, rig, desk, "store", "verify")
	if out, err := newKeys(t, rig, desk, "fourth"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := newKeys(t, rig, laptop, "fourth"); err == nil || !strings.Contains(err.Error(), "moved away") {
		t.Fatalf("the place it left: %v\n%s", err, out)
	}
}

// A standard workspace is refused before a passphrase is asked and before any
// request; a location that is no location, and a file others can write, likewise.
//
// spec: SPO-Xstate-PRE-001, SPO-Xstate-PRE-003, SPO-Xstate-PRE-004, SPO-Xstate-SEC-003, SPO-Xstate-IF-002
func TestLocationsThatAreRefused(t *testing.T) {
	srv := remoteEnv(t)
	dir := copyWorkspace(t)
	term := &fakeTerm{}
	if out, err := exec(t, term, "-C", dir, "store", "move", homeURL, "--yes"); err == nil || !strings.Contains(err.Error(), "standard policy") || len(term.asked) != 0 {
		t.Fatalf("%v (asked %q)\n%s", err, term.asked, out)
	}
	for _, bad := range []string{"http://x/y", "s3://", "s3://b//x", "s3://b/../x", "gs://b"} {
		if _, err := exec(t, nil, "-C", dir, "--store", bad, "store", "slots"); err == nil {
			t.Errorf("--store %s was accepted", bad)
		}
	}
	// init, restore, convert and migrate work on a file of the directory only
	back := "spo store move " + dir + ", then spo "
	for _, c := range []struct {
		next string
		args []string
	}{
		{"spo store attach " + homeURL, []string{"init", "--network", "preview"}},
		{back + "store restore <backup>, then spo store move " + homeURL, []string{"store", "restore", "x"}},
		{back + "workspace migrate, then spo store move " + homeURL, []string{"workspace", "migrate"}},
		{back + "store convert, then spo store move " + homeURL, []string{"store", "convert", "--to-layout", "x"}},
	} {
		if _, err := exec(t, nil, append([]string{"-C", dir, "--store", homeURL}, c.args...)...); err == nil || !strings.Contains(err.Error(), "spo store move") || !strings.Contains(strings.ReplaceAll(err.Error(), `"`, ""), c.next) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	// a location without settings on this computer
	if _, err := exec(t, nil, "-C", t.TempDir(), "--store", homeURL, "store", "slots"); err == nil || !strings.Contains(err.Error(), "spo store attach") {
		t.Errorf("no spo.toml: %v", err)
	}
	toml := filepath.Join(dir, "spo.toml")
	b, _ := os.ReadFile(toml)
	if err := os.WriteFile(toml, append(b, []byte("\n[store]\nlocation = \""+homeURL+"\"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(toml, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := exec(t, nil, "-C", dir, "store", "slots"); err == nil || !strings.Contains(err.Error(), "[store] location is not used") {
		t.Errorf("a spo.toml others can write: %v", err)
	}
	for _, r := range srv.Records() {
		t.Errorf("a request was made: %+v", r)
	}
	// with the file its own again, a workspace file in the directory is not opened
	// in place of the one elsewhere
	if err := os.Chmod(toml, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := withPass(t, dir, testPass, "store", "slots"); err == nil || !strings.Contains(err.Error(), "no workspace at this location") {
		t.Errorf("an empty location: %v", err)
	}
}

// A bucket that stopped keeping two writers apart is found out: by the computer that
// attaches, and by the next command that would write there. Nothing is written.
//
// spec: SPO-Xstate-PRE-006
func TestABucketThatTakesEveryWriteIsRefused(t *testing.T) {
	srv := remoteEnv(t)
	rig := newFidoRig(t, "one", "")
	desk, _ := toHardware(t, rig)
	mustOn(t, rig, desk, "store", "move", homeURL, "--device", "desk", "--yes")
	was, _ := srv.Current("home", "stake/pool/state")
	homeBucket.IgnoreConditional = true
	laptop := filepath.Join(t.TempDir(), "ws")
	if out, err := onComputer(t, rig, laptop, "store", "attach", homeURL, "--network", "preview"); err == nil || !strings.Contains(err.Error(), "cannot hold a workspace") {
		t.Errorf("attach: %v\n%s", err, out)
	}
	if exists(filepath.Join(laptop, "spo.toml")) {
		t.Error("a refused attach wrote spo.toml")
	}
	if out, err := newKeys(t, rig, desk, "first"); err == nil || !strings.Contains(err.Error(), "does not honour conditional writes") {
		t.Errorf("a write: %v\n%s", err, out)
	}
	homeBucket.IgnoreConditional = false
	if out, err := newKeys(t, rig, desk, "first"); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if now, _ := srv.Current("home", "stake/pool/state"); bytes.Equal(was, now) {
		t.Error("the pointer did not change")
	}
}

// A bucket that ignores If-None-Match and honours If-Match passes what a claim tries.
// A session asks for all of it before it takes its place.
//
// spec: SPO-Xstate-PRE-700
func TestASessionIsRefusedWhereCreatesOverwrite(t *testing.T) {
	buildFakeFido(t)
	srv := remoteEnv(t)
	derp := privateDERP(t)
	rig := newFidoRig(t, "one", "")
	desk, _ := toHardware(t, rig)
	mustOn(t, rig, desk, "party", "init", "--label", "desk", "--tailcat")
	mustOn(t, rig, desk, "store", "move", homeURL, "--device", "desk", "--yes")
	goOnline(t, desk, derp)
	srv.Do(func() { homeBucket.IgnoreIfNoneMatch = true })
	at := startOnBucket(t, rig, desk, "session", "--shelley-genesis", writeGenesis(t))
	select {
	case err := <-at.done:
		at.done <- err // the cleanup waits for it too
		if err == nil || !strings.Contains(err.Error(), "cannot hold a workspace") || !strings.Contains(err.Error(), "If-None-Match") {
			t.Errorf("a session: %v\n%s", err, at.out.String())
		}
	case <-time.After(30 * time.Second):
		t.Errorf("the session was not refused:\n%s", at.out.String())
	}
	if _, there := srv.Current("home", "stake/pool/session"); there {
		t.Error("a refused session took its place")
	}
}

// goOnline makes spo.toml of dir one of a computer with a network, its relay at derp.
func goOnline(t *testing.T, dir, derp string) {
	t.Helper()
	toml := filepath.Join(dir, "spo.toml")
	b, err := os.ReadFile(toml)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `mode = "offline"`, `mode = "online"`, 1) + "\n[tailcat]\nderp_map_url = \"" + derp + "\"\n")
	if err := os.WriteFile(toml, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A session does not outlive the keys it was opened with: when another command
// rotates the workspace beside it, it ends and says so.
//
// spec: SPO-Xstate-INV-010
func TestARotationEndsTheSessionBesideIt(t *testing.T) {
	buildFakeFido(t)
	remoteEnv(t)
	derp := privateDERP(t)
	rig := newFidoRig(t, "one", "")
	desk, rec := toHardware(t, rig)
	mustOn(t, rig, desk, "party", "init", "--label", "desk", "--tailcat")
	mustOn(t, rig, desk, "store", "move", homeURL, "--device", "desk", "--yes")
	goOnline(t, desk, derp)
	at := startOnBucket(t, rig, desk, "session", "--shelley-genesis", writeGenesis(t))
	at.waitFor(t, "Outbox: 0 waiting")
	pin, pinFD := fdIn(t, fidoPIN+"\n")
	defer pin.Close()
	rpin, rpinFD := fdIn(t, fidoPIN2+"\n")
	defer rpin.Close()
	cur, curFD := fdIn(t, rec+"\n")
	defer cur.Close()
	_, rfd := fdOut(t)
	if out, err := runFido(t, rig, nil, "-C", desk, "--fido2-device", dev0, "--fido2-pin-fd", pinFD, "--recovery-pin-fd", rpinFD, "--recovery-key-in-fd", curFD, "--recovery-key-fd", rfd,
		"workspace", "rotate", "--policy", "hardware", "--recovery-device", dev1); err != nil {
		t.Fatalf("rotate beside a session: %v\n%s", err, out)
	}
	select {
	case err := <-at.done:
		at.done <- nil
		if err == nil || !strings.Contains(err.Error(), "start the session again") {
			t.Fatalf("the session ended with %v\n%s", err, at.out)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the session goes on with keys that were replaced:\n%s", at.out)
	}
	mustOn(t, rig, desk, "store", "verify")
}

// startOnBucket runs a command with the daily authenticator until the test stops it.
func startOnBucket(t *testing.T, rig *fidoRig, dir string, args ...string) *bg {
	t.Helper()
	pin, fd := fdIn(t, fidoPIN+"\n")
	o := &lockedBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	deps := newDeps(o, o, &fakeTerm{out: &bytes.Buffer{}})
	deps.Factors = &fido2cli.Source{Tools: fidoTools{rig.dir}, Runner: fidoRunner{rig.cfg}}
	root := cli.NewRoot(deps)
	root.SetArgs(append([]string{"-C", dir, "--fido2-device", dev0, "--fido2-pin-fd", fd}, args...))
	s := &bg{out: o, cancel: cancel, done: make(chan error, 1)}
	go func() { err := root.ExecuteContext(ctx); pin.Close(); s.done <- err }()
	t.Cleanup(func() { cancel(); <-s.done })
	return s
}

// A workspace in another directory: settings in -C, the sealed file and its head
// where the location says; --store comes before SPO_STORE, and that before
// spo.toml. Without a location nothing changes.
//
// spec: SPO-Xstate-IF-002, SPO-Xstate-IF-003
func TestALocalLocation(t *testing.T) {
	isolateTmp(t)
	dir, other := copyWorkspace(t), t.TempDir()
	if out, err := exec(t, nil, "-C", dir, "store", "location"); err != nil || !strings.Contains(out, filepath.Join(dir, cli.WorkspaceFile)) {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := withPass(t, dir, testPass, "store", "move", other, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if exists(filepath.Join(dir, cli.WorkspaceFile)) || !exists(filepath.Join(other, cli.WorkspaceFile)) || !exists(filepath.Join(other, cli.WorkspaceFile+".head")) {
		t.Fatal("the file and its head did not move")
	}
	if out, err := withPass(t, dir, testPass, "pool", "vrf", "generate", "p1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Setenv(envStore, t.TempDir())
	if _, err := withPass(t, dir, testPass, "store", "slots"); err == nil {
		t.Fatal("SPO_STORE does not come before spo.toml")
	}
	if out, err := withPass(t, dir, testPass, "--store", other, "store", "slots"); err != nil {
		t.Fatalf("--store does not come before SPO_STORE: %v\n%s", err, out)
	}
	t.Setenv(envStore, "")
	if out, err := withPass(t, dir, testPass, "store", "move", dir, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := withPass(t, dir, testPass, "store", "verify"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Every command is classified for a workspace that is elsewhere; one that is
// not would be refused.
//
// spec: SPO-Xstate-PRE-003
func TestEveryCommandIsClassifiedForAWorkspaceElsewhere(t *testing.T) {
	tree := buildRoot(newDeps(io.Discard, io.Discard, nil))
	tree.InitDefaultHelpCmd()
	tree.InitDefaultCompletionCmd()
	for _, p := range allPaths(tree) {
		c, _, err := tree.Find(strings.Fields(p))
		if err != nil {
			t.Fatal(err)
		}
		if !cli.StateListed(c) {
			t.Errorf("%s is not in the state classification table", p)
		}
	}
	unknown := &cobra.Command{Use: "new-command"}
	tree.AddCommand(unknown)
	if cli.StateAccess(unknown) != cli.StateRefused {
		t.Error("an unlisted command is not refused")
	}
}

// What a killed process left is removed by the next one; a live one is not.
//
// spec: SPO-Xstate-IF-004
func TestADeadWorkingCopyIsSwept(t *testing.T) {
	isolateTmp(t)
	live, err := newWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	defer live.remove()
	dead, err := newWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	dead.lock.Close() // the kernel does this for a process that dies
	next, err := newWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	defer next.remove()
	if exists(dead.dir) || !exists(live.dir) {
		t.Fatalf("dead there: %v, live there: %v", exists(dead.dir), exists(live.dir))
	}
	if fi, _ := os.Stat(live.dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
}
