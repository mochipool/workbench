package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// On a real sealed workspace: a KES key whose signing half never enters it gets a
// certificate, the workspace stays sound, the overview and node export know that the
// key is not here, and the workspace can go back to keys of its own.
//
// spec: SPO-Xcustody-IF-020, SPO-Xcustody-PRE-037, SPO-Xcustody-PRE-038, SPO-Xcustody-OUT-014
func TestAKesAgentsKeyIsCertifiedFromASealedWorkspace(t *testing.T) {
	dir := hotPool(t) // key 000 is the workspace's own
	genesis, files := writeGenesis(t), t.TempDir()
	at := func(n string) string { return filepath.Join(files, n) }
	step := func(args ...string) string {
		t.Helper()
		out, err := withPass(t, dir, testPass, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	pair, err := native.KeyGen{}.GenerateKES(context.Background()) // the agent's
	if err != nil {
		t.Fatal(err)
	}
	defer pair.SKey.Destroy()
	if err := os.WriteFile(at("kes.vkey"), pair.VKey, 0o600); err != nil {
		t.Fatal(err)
	}
	issue := []string{"pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", genesis, "--kes-vkey-file", at("kes.vkey"), "--out"}
	step(append(issue, at("node.opcert"))...)

	b, err := os.ReadFile(at("node.opcert"))
	if err != nil {
		t.Fatal(err)
	}
	oc, err := pool.ParseOpCert(b)
	want, werr := pool.ParseKesVKey(pair.VKey)
	if err != nil || werr != nil || string(oc.KesVKey[:]) != string(want) || oc.Counter != 1 {
		t.Fatalf("%+v %v %v", oc, err, werr)
	}
	if stored := getNamed(t, dir, ports.NamedRef{Name: poolName, Kind: ports.OpCert, Num: 1}); string(stored) != string(b) {
		t.Error("the file is not the stored certificate")
	}
	step("store", "verify")

	if p := parseStatus(t, step("status", "--format", "json")).Pools[0]; *p.Key != 1 || p.Severity != "ok" || strings.Join(p.Next, " ") != "pool opcert issue "+poolName+" --kes-vkey-file FILE --out FILE" {
		t.Errorf("%+v", p)
	}
	_, rf := recipientFile(t)
	if out, err := withPass(t, dir, testPass, "node", "export", poolName, "--recipient", rf, "--out", at("delivery")); err == nil || !strings.Contains(err.Error(), "holds no KES signing key") {
		t.Errorf("node export: %v\n%s", err, out)
	}
	if out, err := withPass(t, dir, testPass, append(issue, at("again.opcert"))...); err == nil || !strings.Contains(err.Error(), "already has this KES key, as number 001") {
		t.Errorf("the same key again: %v\n%s", err, out)
	}
	if out := step("pool", "kes", "generate", poolName); !strings.Contains(out, "Generated KES key 002") {
		t.Errorf("%s", out)
	}
	step("pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", genesis)
	if p := parseStatus(t, step("status", "--format", "json")).Pools[0]; *p.Key != 2 || strings.Join(p.Next, " ") != "pool kes generate "+poolName {
		t.Errorf("back to a key of the workspace: %+v", p)
	}
	step("node", "export", poolName, "--recipient", rf, "--out", at("delivery"))
}
