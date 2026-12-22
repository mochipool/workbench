package poolops

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

type askRecorder struct{ asks []reviewport.SigningAsk }

func (a *askRecorder) ApproveSigning(_ context.Context, ask reviewport.SigningAsk) (bool, error) {
	a.asks = append(a.asks, ask)
	return true, nil
}

// The computer that builds the registration has only the public cold key: the slot
// stays open, the cold computer signs the file, and what is sent is byte for byte
// what one computer with every key would send.
//
// spec: SPO-Xparty-PRE-202, SPO-Xparty-IF-201
func TestColdKeyOnAnotherComputerSignsByFile(t *testing.T) {
	ref := ready(t)
	if out, err := ref.run(ref.register(false)); err != nil || !out.Submitted {
		t.Fatalf("%+v %v", out, err)
	}
	cold, hot := ready(t), ready(t)
	k, err := PublicKeys{Store: cold.store}.Export(ctx, "mypool")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(k.Envelope), "Signing") {
		t.Fatal("a signing key was exported")
	}
	for _, f := range []string{"mypool.node.skey", "mypool.node.vkey"} {
		hot.remove(f)
	}
	if got, err := (PublicKeys{Store: hot.store}).Import(ctx, "mypool", k.Envelope); err != nil || got.ID != k.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := (PublicKeys{Store: hot.store}).Import(ctx, "mypool", k.Envelope); !errors.Is(err, ErrColdKeyExists) {
		t.Errorf("replaced: %v", err)
	}

	if _, err := hot.run(hot.register(false)); !errors.Is(err, ErrNoColdSigner) {
		t.Fatalf("without --allow-pending: %v", err)
	}
	res, err := hot.run(hot.register(false, func(uc *RegisterPool) { uc.AllowPending = true }))
	if err != nil || !slices.Equal(res.Missing, []string{"mypool.node"}) {
		t.Fatalf("%+v %v", res, err)
	}
	ex := ExportWitness{Store: hot.store, TxIDs: hot.led, Clock: hot.clock}
	slot, file, err := ex.Run(ctx, "mypool", "mypool.node")
	if err != nil || slot.Role != custody.RolePoolCold {
		t.Fatalf("%+v %v", slot, err)
	}
	if stored := hot.transferFile(res.TransferFiles[0]); !bytes.Equal(stored.Render(), file) {
		t.Error("the exported file is not the stored one")
	}
	if _, _, err := ex.Run(ctx, "mypool", "bob"); !errors.Is(err, signing.ErrSlotFilled) {
		t.Errorf("a signed slot: %v", err)
	}
	if _, _, err := ex.Run(ctx, "mypool", "nobody"); !errors.Is(err, signing.ErrUnknownSlot) {
		t.Errorf("no such slot: %v", err)
	}

	sign, _ := cold.witnessSigner(true)
	appr := &askRecorder{}
	sign.Approver = appr
	// the cold key is never used by a name that could be another key's
	if _, err := sign.Run(ctx, SignRequest{File: file, Key: "mypool"}); !errors.Is(err, ErrWrongSigningKey) || len(appr.asks) != 0 {
		t.Errorf("the cold key was taken without being named: %v", err)
	}
	signed, err := sign.Run(ctx, SignRequest{File: file, Key: "mypool.node"})
	if err != nil || signed.NameMismatch {
		t.Fatalf("%+v %v", signed, err)
	}
	if len(appr.asks) != 1 || appr.asks[0].Role != custody.RolePoolCold || appr.asks[0].Key != [28]byte(k.ID) {
		t.Errorf("asked %+v", appr.asks)
	}
	imp, err := hot.importer().Run(ctx, ImportRequest{Pool: "mypool", File: signed.File})
	if err != nil || len(imp.Missing) != 0 {
		t.Fatalf("%+v %v", imp, err)
	}
	out, err := hot.run(hot.register(false)) // the collection is there: no flag, and still no cold key
	if err != nil || !out.Submitted {
		t.Fatalf("%+v %v", out, err)
	}
	if !bytes.Equal(hot.sub.sent[0], ref.sub.sent[0]) {
		t.Error("the assembled transaction differs from the one made on one computer")
	}
}

// spec: SPO-Xparty-IF-201
func TestImportColdKeyRefusals(t *testing.T) {
	r := ready(t)
	before := r.snapshot()
	for name, c := range map[string]struct {
		file string
		want error
	}{
		"a signing key": {`{"type":"StakePoolSigningKey_ed25519","description":"","cborHex":"5820` + strings.Repeat("ab", 32) + `"}`, ErrSigningKeyFile},
		"a stake key":   {`{"type":"StakeVerificationKeyShelley_ed25519","description":"","cborHex":"5820` + strings.Repeat("ab", 32) + `"}`, ErrNotPublicColdKey},
		"a short key":   {`{"type":"StakePoolVerificationKey_ed25519","description":"","cborHex":"5810` + strings.Repeat("ab", 16) + `"}`, ErrNotPublicColdKey},
		"not JSON":      {"pool1xyz", ErrNotPublicColdKey},
	} {
		if _, err := (PublicKeys{Store: r.store}).Import(ctx, "other", []byte(c.file)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r.nothingChanged(before, "a refused import")
}

// The metadata in a witness file is shown to the signer, and a file whose metadata is
// not what the body names, or cannot be read, is refused before anything is asked: a
// request that comes over the network is treated the same way.
//
// spec: SPO-05d-SEC-002, SPO-Xparty-SEC-201
func TestTheMetadataOfAWitnessFileIsShown(t *testing.T) {
	r := ready(t)
	r.setOwnerWitness("external")
	res, err := r.register(false, func(uc *RegisterPool) { uc.AllowPending = true }).Run(ctx, RegisterRequest{Pool: "mypool", Payer: "pay", Message: []string{"for the new pool"}})
	if err != nil {
		t.Fatal(err)
	}
	tf := r.transferFile(res.TransferFiles[0])
	appr := &askRecorder{}
	sign, _ := r.witnessSigner(true)
	sign.Approver = appr
	other := tf
	other.TxBody = []byte(strings.Replace(string(tf.TxBody), hex.EncodeToString([]byte("for the new pool")), hex.EncodeToString([]byte("for the old pool")), 1))
	if bytes.Equal(other.TxBody, tf.TxBody) {
		t.Fatal("the message is not in the file")
	}
	if _, err := sign.Run(ctx, SignRequest{File: other.Render(), Key: "bob"}); !errors.Is(err, ErrBodyNotDisplayable) || len(appr.asks) != 0 {
		t.Errorf("metadata that the body does not name: %v, asked %d times", err, len(appr.asks))
	}
	appr.asks = nil
	if _, err := sign.Run(ctx, SignRequest{File: tf.Render(), Key: "bob"}); err != nil {
		t.Fatal(err)
	}
	if a := appr.asks[0].Aux; a == nil || len(a.Labels) != 1 || a.Labels[0].Label != 674 {
		t.Errorf("the signer was shown the metadata %+v", a)
	}
}
