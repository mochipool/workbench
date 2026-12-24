package layoutexport_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/backupsink"
	"github.com/mochipool/workbench/spo/internal/app/layoutexport"
	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
	"github.com/mochipool/workbench/spo/internal/ports/layoutport"
)

type taker struct {
	w       *world
	key     []byte
	err     error
	file    string
	pass    *ports.Secret
	factors *custodyport.FactorOpen
}

func (k *taker) TakeWorkspace(_ context.Context, file string, pass *ports.Secret, f *custodyport.FactorOpen) (layoutport.TakenWorkspace, error) {
	k.file, k.pass, k.factors = file, pass, f
	if k.err != nil {
		return layoutport.TakenWorkspace{}, k.err
	}
	snap, refs := k.w.copySnapshot()
	return layoutport.TakenWorkspace{Snapshot: snap, Refs: refs, Sealer: k.w.newSealer(k.w.epoch), Notices: []string{"n"}, CheckpointKey: k.key}, nil
}

// What Take gives is what Run exports; a passphrase stays the caller's, and the keys
// of the sealer live only as long as there is material to close.
//
// spec: SPO-Xlayout-IF-001
func TestTakeMakesTheMaterialOfAnExport(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "standard", 2)
	w.withKey()
	key := w.keyRec.Encode()
	pass, _ := ports.TakeSecret([]byte("a passphrase"))
	defer pass.Destroy()
	signed := 0
	sign := func(r *checkpoint.KeyRecord) (*backupsink.Signing, error) {
		signed++
		if string(r.CredentialID) != string(w.keyRec.CredentialID) {
			t.Error("another key was to sign")
		}
		return w.signing, nil
	}

	k := &taker{w: w, key: key}
	in := w.input()
	in.Unlock = func(ctx context.Context) (layoutexport.Material, error) {
		return layoutexport.Take{Workspace: k, Sign: sign}.Run(ctx, "/ws/file", pass, nil)
	}
	res, err := layoutexport.Run(ctx, in)
	if err != nil || !res.SignedNow || signed != 1 || k.file != "/ws/file" || k.pass != pass || k.factors != nil || len(res.Notices) == 0 {
		t.Fatalf("%v %+v %+v", err, res, k)
	}
	if pass.Len() == 0 || w.sealers[0].closed == 0 {
		t.Error("the passphrase was destroyed, or the sealer was not closed")
	}

	// not signed: the key is still known, so that signatures found are checked
	f := &custodyport.FactorOpen{Device: "/dev/x"}
	m, err := layoutexport.Take{Workspace: k}.Run(ctx, "/ws/file", nil, f)
	if err != nil || m.Signing != nil || m.KeyRecord == nil || k.factors != f {
		t.Fatalf("%v %+v", err, m)
	}
	m.Close()
	// no key enrolled: nobody is asked to sign
	k.key = nil
	m, err = layoutexport.Take{Workspace: k, Sign: sign}.Run(ctx, "/ws/file", pass, nil)
	if err != nil || m.KeyRecord != nil || signed != 1 {
		t.Fatalf("%v %+v %d", err, m, signed)
	}
	m.Close()
}

func TestTakeLeavesNothingOpenOnAnError(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, "standard", 1)
	w.withKey()
	key := w.keyRec.Encode()
	refused := errors.New("refused")
	for name, c := range map[string]struct {
		t    layoutexport.Take
		want string
	}{
		"nothing to take with": {layoutexport.Take{}, "this build cannot write a sealed layout"},
		"does not open":        {layoutexport.Take{Workspace: &taker{w: w, err: refused}}, "refused"},
		"a damaged key":        {layoutexport.Take{Workspace: &taker{w: w, key: []byte("x")}}, "the checkpoint key record of this workspace is damaged: "},
		"nobody can sign": {layoutexport.Take{Workspace: &taker{w: w, key: key},
			Sign: func(*checkpoint.KeyRecord) (*backupsink.Signing, error) { return nil, refused }}, "refused"},
	} {
		n := len(w.sealers)
		m, err := c.t.Run(ctx, "/ws/file", nil, nil)
		if err == nil || !strings.HasPrefix(err.Error(), c.want) || m.Close != nil || m.Sealer != nil {
			t.Errorf("%s: %v %+v", name, err, m)
		}
		for _, s := range w.sealers[n:] {
			if s.closed != 1 {
				t.Errorf("%s: the sealer was closed %d times", name, s.closed)
			}
		}
	}
}
