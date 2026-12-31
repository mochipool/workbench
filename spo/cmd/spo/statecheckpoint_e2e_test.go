package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
)

// A signed checkpoint beside a workspace in a bucket, on the real store and with
// the real signature: made by one computer, relied on by a new one that is given
// only the key's pin, and by every command when the bucket puts the workspace back.
// Two computers that were shown different histories find out by comparing heads.
//
// spec: SPO-Xstate-IF-006, SPO-Xstate-SEC-004, SPO-Xstate-SEC-005, SPO-Xstate-SEC-006, SPO-Xstate-SEC-007, SPO-Xstate-INV-013
func TestASignedCheckpointBesideAWorkspaceInABucket(t *testing.T) {
	srv := remoteEnv(t)
	rig := newDeviceRunner(t)
	desk, _ := toHardwareDR(t, rig)
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		return drCmd{t, rig, dir}.run(map[string]string{"--fido2-pin-fd": fidoPIN}, append([]string{"--fido2-device", dev0}, args...)...)
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := run(dir, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	sign := func(dir string) (string, error) {
		t.Helper()
		return drCmd{t, rig, dir}.run(map[string]string{"--fido2-pin-fd": fidoPIN, "--checkpoint-pin-fd": fidoPIN2}, "--fido2-device", dev0, "store", "checkpoint", "--checkpoint-device", dev1)
	}
	if out, err := sign(desk); err == nil || !strings.Contains(err.Error(), "store backup --sink") {
		t.Fatalf("a workspace on this computer: %v\n%s", err, out)
	}
	must(desk, "store", "move", homeURL, "--device", "desk", "--yes")
	if out, err := sign(desk); err == nil || !strings.Contains(err.Error(), "checkpoint-key enroll") {
		t.Fatalf("no key: %v\n%s", err, out)
	}
	if out, err := (drCmd{t, rig, desk}).run(map[string]string{"--fido2-pin-fd": fidoPIN, "--checkpoint-pin-fd": fidoPIN2}, "--fido2-device", dev0, "workspace", "checkpoint-key", "enroll", "--checkpoint-device", dev1); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := sign(desk)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lp := longPinRE.FindStringSubmatch(out)
	if lp == nil {
		t.Fatalf("%s", out)
	}
	pin := lp[1]
	if out, err := sign(desk); err != nil || !strings.Contains(out, "of this state already") {
		t.Fatalf("again: %v\n%s", err, out)
	}
	obj, ok := srv.Current("home", "stake/pool/checkpoint")
	if !ok {
		t.Fatal("no checkpoint")
	}
	line := sshLineRE.FindStringSubmatch(must(desk, "workspace", "checkpoint-key", "show"))
	t.Run("stock ssh-keygen accepts it", func(t *testing.T) { oracleVerify(t, line[1], obj) }) // skipped alone where there is none
	if out := must(desk, "store", "location"); !strings.Contains(out, "Signed checkpoint: sequence ") {
		t.Fatalf("%s", out)
	}

	// a new computer with the pin alone
	attach := func(args ...string) (string, string, error) {
		dir := filepath.Join(t.TempDir(), "ws")
		out, err := run(dir, append([]string{"store", "attach", homeURL, "--network", "preview"}, args...)...)
		if err != nil && exists(filepath.Join(dir, "config.toml")) {
			t.Fatal("a refused attach wrote config.toml")
		}
		return dir, out, err
	}
	laptop, out, err := attach("--pin", pin)
	if err != nil || !strings.Contains(out, "signed ") || strings.Contains(out, "no record of this workspace") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, _, err := attach("--pin", pin+":999"); err == nil || !strings.Contains(err.Error(), "or later") {
		t.Fatalf("a later one was asked for: %v", err)
	}
	if _, _, err := attach("--pin", strings.Replace(pin, ":ck:", ":ck:00", 1)[:len(pin)]); err == nil || !strings.Contains(err.Error(), "signed by the key") {
		t.Fatalf("another key: %v", err)
	}

	// changes on the laptop, signed there; then the bucket puts the pointer back
	before, _ := srv.Current("home", "stake/pool/state")
	st, err := wsstate.Decode(before)
	if err != nil {
		t.Fatal(err)
	}
	oldCopy, _ := srv.Current("home", "stake/pool/"+st.Blob.Name)
	oldCk := obj
	stale := attachRE.FindStringSubmatch("--head " + headArg(t, must(laptop, "store", "verify")))
	must(laptop, "pool", "vrf", "generate", "second")
	if out, err := sign(laptop); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	newest := headArg(t, must(laptop, "store", "verify"))
	if out := must(laptop, "store", "verify", "--head", stale[1]); !strings.Contains(out, "contains the head you gave") {
		t.Fatalf("%s", out)
	}
	good, _ := srv.Current("home", "stake/pool/state")
	srv.AdminPutVersion("home", "stake/pool/"+st.Blob.Name, oldCopy)
	srv.AdminPutVersion("home", "stake/pool/state", before)
	// the desk's own record is older than the change, so only the checkpoint shows it
	for _, args := range [][]string{{"store", "slots"}, {"store", "verify"}, {"party", "list"}, {"store", "checkpoint"}} {
		if out, err := run(desk, args...); err == nil || !strings.Contains(err.Error(), "older state than the signed checkpoint") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	// a writer is refused too, by the newer copies it finds there or by the checkpoint
	for _, args := range [][]string{{"pool", "vrf", "generate", "third"}, {"store", "move", t.TempDir(), "--yes"}} {
		if out, err := run(desk, args...); err == nil || !strings.Contains(err.Error(), "older state than the") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	if _, _, err := attach(); err == nil || !strings.Contains(err.Error(), "older state than the signed checkpoint") {
		t.Errorf("a first attach: %v", err)
	}

	// the bucket puts the checkpoint back as well: the computer that saw the newer
	// state, a pin with a minimum, and a compared head still show it
	srv.AdminPutVersion("home", "stake/pool/state", before)
	srv.AdminPutVersion("home", "stake/pool/checkpoint", oldCk)
	if _, err := run(laptop, "store", "slots"); err == nil || !strings.Contains(err.Error(), "older") {
		t.Errorf("the record: %v", err)
	}
	if out, err := run(desk, "store", "verify", "--head", newest); err == nil || !strings.Contains(err.Error(), "does NOT contain") {
		t.Errorf("compared heads: %v\n%s", err, out)
	}
	if _, _, err := attach("--head", newest); err == nil || !strings.Contains(err.Error(), "older state") {
		t.Errorf("--head: %v", err)
	}
	if _, _, err := attach("--pin", pin+":"+strings.Split(newest, ":")[0]); err == nil || !strings.Contains(err.Error(), "or later") {
		t.Errorf("a minimum: %v", err)
	}

	// the newest state again: everybody goes on
	srv.AdminPutVersion("home", "stake/pool/state", good)
	must(desk, "store", "verify", "--head", newest)
}

// headArg is the head store verify prints, as --head takes it.
func headArg(t *testing.T, out string) string {
	t.Helper()
	_, s, ok := strings.Cut(out, "Chain head: sequence ")
	seq, mac, ok2 := strings.Cut(strings.SplitN(s, "\n", 2)[0], ", mac ")
	if !ok || !ok2 {
		t.Fatalf("no head in\n%s", out)
	}
	return seq + ":" + mac
}
