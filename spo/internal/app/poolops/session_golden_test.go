package poolops

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// goldenFile compares what a workflow stored with a file of testdata, written by the
// code before the signing session became an aggregate of its own (issue 68).
func goldenFile(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	want, err := os.ReadFile(p)
	if os.IsNotExist(err) && os.Getenv("SPO_WRITE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs:\n%s", name, got)
	}
}

// The descriptor through a whole registration with an owner elsewhere: before it,
// while signatures are collected, with the last one, and after it was sent.
//
// spec: SPO-05c-OUT-002, SPO-05c-OUT-006, SPO-05d-OUT-003, SPO-Xparty-INV-840
func TestGoldenRegistrationFlow(t *testing.T) {
	r := ready(t)
	r.setOwnerWitness("external")
	goldenFile(t, "session-1-before.pool.json", r.read("mypool.pool.json"))
	res, err := r.run(r.register(false, func(uc *RegisterPool) { uc.AllowPending = true }))
	if err != nil {
		t.Fatal(err)
	}
	goldenFile(t, "session-2-open.pool.json", r.read("mypool.pool.json"))
	name := fmt.Sprintf("mypool_bob_%d", res.CollectionID)
	goldenFile(t, "session-2-open.witness", r.read(name+".witness"))
	tf := r.signWitness(r.transferFile(name), "bob", "StakeVerificationKeyShelley_ed25519")
	if _, err := r.importer().Run(ctx, ImportRequest{Pool: "mypool", File: tf.Render()}); err != nil {
		t.Fatal(err)
	}
	goldenFile(t, "session-3-complete.pool.json", r.read("mypool.pool.json"))
	if res, err := r.run(r.register(false)); err != nil || !res.Submitted {
		t.Fatalf("%+v %v", res, err)
	}
	goldenFile(t, "session-4-sent.pool.json", r.read("mypool.pool.json"))
}
