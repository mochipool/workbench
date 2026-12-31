package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"tailscale.com/tstest/integration"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/fido2cli"
)

var fidoSlotRE = regexp.MustCompile(`(?m)^fido2-hmac\s+([0-9a-f]{16,})`)

func fidoSlots(t *testing.T, dir string) []string {
	t.Helper()
	list, err := runFido(t, nil, nil, "-C", dir, "workspace", "slot", "list")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range fidoSlotRE.FindAllStringSubmatch(list, -1) {
		ids = append(ids, m[1])
	}
	return ids
}

// A hardware workspace gets a second daily authenticator, and that one carries on
// when the first is lost: it opens the workspace, answers the lock screen, starts
// the unattended service, and removes the slot of the lost one. An authenticator
// that has a slot, and the recovery one, are refused before a passkey is made.
//
// spec: SPO-Xunlock-IF-013, SPO-Xunlock-PRE-053, SPO-Xunlock-OUT-024
func TestASecondAuthenticatorCarriesOnWhenTheFirstIsLost(t *testing.T) {
	rig := newDeviceRunner(t)
	dir, rec := toHardwareDR(t, rig)
	c := drCmd{t, rig, dir}
	genesis := writeGenesis(t)
	daily := func(dev, pin string, args ...string) (string, error) {
		return c.run(map[string]string{"--fido2-pin-fd": pin}, append([]string{"--fido2-device", dev}, args...)...)
	}
	for _, g := range [][]string{{"pool", "keys", "generate", poolName}, {"pool", "vrf", "generate", poolName}, {"pool", "kes", "generate", poolName}} {
		if out, err := daily(dev0, fidoPIN, g...); err != nil {
			t.Fatalf("%v: %v\n%s", g, err, out)
		}
	}
	add := func(dev, pin string) (string, error) {
		return c.run(map[string]string{"--fido2-pin-fd": fidoPIN, "--new-fido2-pin-fd": pin}, "--fido2-device", dev0, "workspace", "slot", "add-fido2", "--new-fido2-device", dev)
	}
	for dev, want := range map[string][2]string{dev0: {fidoPIN, "Plug the other authenticator in"}, dev1: {fidoPIN2, "recovery composite"}} {
		if out, err := add(dev, want[0]); err == nil || !strings.Contains(err.Error(), want[1]) {
			t.Errorf("%s: %v\n%s", dev, err, out)
		}
	}
	// without a name it is the session's own authenticator, which has a slot
	if out, err := daily(dev0, fidoPIN, "workspace", "slot", "add-fido2"); err == nil || !strings.Contains(err.Error(), "--new-fido2-device") {
		t.Errorf("%v\n%s", err, out)
	}
	first := fidoSlots(t, dir)
	if len(first) != 1 {
		t.Fatalf("slots %v", first)
	}
	out, err := add(dev2, fidoPIN3)
	if err != nil || !strings.Contains(out, "added fido2-hmac slot") || !strings.Contains(out, "there is no copy to restore when it is lost") {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := len(fidoSlots(t, dir)); n != 2 {
		t.Fatalf("%d slots", n)
	}

	rig.lost[dev0] = true
	if out, err := daily(dev2, fidoPIN3, "store", "slots"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := daily(dev2, fidoPIN3, "unlock-check"); err != nil {
		t.Fatalf("the lock screen: %v\n%s", err, out)
	}
	if out, err := daily(dev2, fidoPIN2, "unlock-check"); err == nil {
		t.Fatalf("the lock screen took another PIN\n%s", out)
	}
	if out, err := daily(dev2, fidoPIN3, "pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", genesis); err == nil {
		t.Fatalf("the cold key opened without the authenticator it was made with\n%s", out)
	} else if !strings.Contains(err.Error(), "opens only with the authenticator") {
		t.Errorf("the refusal says no next step: %v", err)
	}
	rf, rfd := fdOut(t)
	out, err = c.run(map[string]string{"--fido2-pin-fd": fidoPIN3, "--recovery-pin-fd": fidoPIN2, "--recovery-key-in-fd": rec},
		"--recovery-key-fd", rfd, "--fido2-device", dev2, "workspace", "slot", "remove", first[0], "--recovery-device", dev1)
	if err != nil || !strings.Contains(out, "removed fido2-hmac slot") || !recoveryKeyRE.MatchString(strings.TrimSpace(contents(rf))) {
		t.Fatalf("%v\n%s", err, out)
	}
	last := fidoSlots(t, dir)
	if len(last) != 1 {
		t.Fatalf("slots %v", last)
	}
	// the last one stays
	if out, err := c.run(map[string]string{"--fido2-pin-fd": fidoPIN3, "--recovery-pin-fd": fidoPIN2, "--recovery-key-in-fd": rec},
		"--fido2-device", dev2, "workspace", "slot", "remove", last[0], "--recovery-device", dev1); err == nil {
		t.Fatalf("the last daily slot was removed\n%s", out)
	} else if !strings.Contains(err.Error(), "add-fido2") {
		t.Errorf("the refusal says no next step: %v", err)
	}
	if out, err := daily(dev2, fidoPIN3, "pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", genesis); err != nil {
		t.Fatalf("the cold key after the removal: %v\n%s", err, out)
	}
	rig.lost[dev0] = false
	if out, err := daily(dev0, fidoPIN, "store", "slots"); err == nil {
		t.Fatalf("the removed authenticator opens the workspace\n%s", out)
	}
}

// The unattended service starts with a passkey in place of the passphrase, on a
// workspace on this computer and on one in a bucket, and asks for it once.
//
// spec: SPO-Xunlock-IF-013, SPO-Xmail-IF-022
func TestServeStartsWithAPasskey(t *testing.T) {
	remoteEnv(t)
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	if derpRegion == nil {
		t.Fatal("no DERP region")
	}
	t.Cleanup(func() { derpRegion = nil })
	rig := newDeviceRunner(t)
	dir, _ := toHardwareDR(t, rig)
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := drCmd{t, rig, dir}
	must := func(args ...string) string {
		t.Helper()
		out, err := c.run(map[string]string{"--fido2-pin-fd": fidoPIN}, append([]string{"--fido2-device", dev0}, args...)...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	must("party", "init", "--label", "desk")
	for _, where := range []string{"here", "in a bucket"} {
		if where != "here" {
			must("store", "move", homeURL, "--device", "desk", "--yes")
		}
		b := serveWith(t, rig, dir, dev0, fidoPIN)
		b.waitFor(t, "Serving as")
		// another command beside it presents the authenticator itself
		must("inbox")
		b.stop(t)
		if out := b.out.String(); strings.Count(out, "touch the authenticator") != 1 {
			t.Errorf("%s: the service asked for more than one touch:\n%s", where, out)
		}
	}
}

// A refused unlock says what to do next, and the page for a lost computer follows
// the policy of the workspace.
//
// spec: SPO-Xunlock-OUT-025, SPO-Xcustody-IF-015
func TestARefusedUnlockSaysTheNextStep(t *testing.T) {
	rig := newDeviceRunner(t)
	dir, _ := toHardwareDR(t, rig)
	c := drCmd{t, rig, dir}
	refused := func(dev, pin string, want ...string) {
		t.Helper()
		out, err := c.run(map[string]string{"--fido2-pin-fd": pin}, "--fido2-device", dev, "store", "slots")
		if err == nil {
			t.Fatalf("opened\n%s", out)
		}
		mustHave(t, err.Error(), want...)
	}
	refused(dev0, fidoPIN2, "refused the PIN", "only a few wrong PINs")
	refused(dev3, fidoPIN4, "holds no credential of any slot", "Plug in the one that has a slot", "--unlock recovery-composite")
	rig.lost[dev0] = true
	refused(dev0, fidoPIN, "name it with --fido2-device", "--unlock recovery-composite")
	rig.lost[dev0] = false

	out, err := c.run(map[string]string{"--fido2-pin-fd": fidoPIN}, "--fido2-device", dev0, "lost")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "It opens only with a security key", "spo workspace slot remove ID --recovery-device RECOVERY", "--unlock recovery-composite")
	if strings.Contains(out, "passphrase") {
		t.Errorf("the page speaks of a passphrase that this workspace does not have:\n%s", out)
	}

	pf, pfd := fdIn(t, "not the passphrase\n")
	defer pf.Close()
	if out, err := exec(t, nil, "-C", copyWorkspace(t), "--passphrase-fd", pfd, "store", "slots"); err == nil || !strings.Contains(err.Error(), "wrong passphrase") || !strings.Contains(err.Error(), "spo store recover") {
		t.Errorf("%v\n%s", err, out)
	}
}

// serveWith starts `spo serve` with the stand-in authenticators.
func serveWith(t *testing.T, rig *deviceRunner, dir, dev, pin string) *bg {
	t.Helper()
	f, fd := fdIn(t, pin+"\n")
	out := &lockedBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	deps := newDeps(out, out, &fakeTerm{out: &bytes.Buffer{}})
	deps.Factors = &fido2cli.Source{Tools: fidoTools{buildFakeFido(t)}, Runner: rig}
	root := cli.NewRoot(deps)
	root.SetArgs([]string{"-C", dir, "--unlock", "fido2", "--fido2-device", dev, "--fido2-pin-fd", fd, "serve", "--shelley-genesis", writeGenesis(t)})
	b := &bg{out: out, cancel: cancel, done: make(chan error, 1)}
	go func() { err := root.ExecuteContext(ctx); f.Close(); b.done <- err }()
	t.Cleanup(func() { cancel(); <-b.done })
	return b
}
