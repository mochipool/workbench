package backupsink

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/objectport"
)

// The signature, the pin and the hash are judged before anything of the backup file
// is parsed.
//
// spec: SPO-Xbackup-OUT-016
func TestVerifyPairParsesNothingBeforeTheKeyVouchesForTheFile(t *testing.T) {
	c := newCkRig(t, objectport.SinkS3, "hardware")
	facts := Facts{WorkspaceID: mustHex(wsHex), Head: Head{Seq: 7, MAC: mustHex(macHex)}, SlotTable: HashBytes([]byte("slots")), SHA256: HashBytes([]byte("file")), Size: 4}
	signed, err := c.sign.SignFacts(context.Background(), facts)
	if err != nil {
		t.Fatal(err)
	}
	pin := c.longPin()
	otherKey, otherWS := pin, pin
	otherKey.KeyHash, otherWS.WorkspaceID = HashBytes([]byte("another key")), HashBytes([]byte("another"))[:len(pin.WorkspaceID)]
	otherHead := facts
	otherHead.Head.Seq = 8
	for _, tc := range []struct {
		name  string
		obj   []byte
		pin   checkpoint.LongPin
		file  string
		facts Facts
		want  string // "" for success
		steps string
	}{
		{"a good pair", signed.EncodeObject(), pin.WithMin(7), "file", facts, "", "checkpoint hash facts"},
		{"no checkpoint", []byte("junk"), pin, "file", facts, "C is not a checkpoint", "checkpoint"},
		{"another key", signed.EncodeObject(), otherKey, "file", facts, "does not verify against the pinned key", "checkpoint"},
		{"another workspace", signed.EncodeObject(), otherWS, "file", facts, "another workspace than the pin", "checkpoint"},
		{"too old", signed.EncodeObject(), pin.WithMin(8), "file", facts, "below the pin's minimum 8", "checkpoint"},
		{"another file", signed.EncodeObject(), pin, "junk", facts, "B does not match its checkpoint: the file's SHA-256", "checkpoint hash"},
		{"another head", signed.EncodeObject(), pin, "file", otherHead, "B does not match its checkpoint", "checkpoint hash facts"},
	} {
		var steps []string
		st, _, err := VerifyPair{Backup: "B", Checkpoint: "C", Files: PairFiles{
			Checkpoint: func() ([]byte, error) { steps = append(steps, "checkpoint"); return tc.obj, nil },
			Hash: func() ([]byte, uint64, error) {
				steps = append(steps, "hash")
				return HashBytes([]byte(tc.file)), uint64(len(tc.file)), nil
			},
			Facts: func() (Facts, error) { steps = append(steps, "facts"); return tc.facts, nil },
		}}.Run(tc.pin)
		if got := strings.Join(steps, " "); got != tc.steps {
			t.Errorf("%s: read %s", tc.name, got)
		}
		if tc.want == "" && (err != nil || st.Seq != 7) || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || st.Seq != 0) {
			t.Errorf("%s: %+v %v", tc.name, st, err)
		}
	}
}

// spec: SPO-Xstate-IF-006
func TestSignStateAsksForNoTouchWhenTheStateIsSigned(t *testing.T) {
	c := newCkRig(t, objectport.SinkS3, "hardware")
	ctx, head := context.Background(), Head{Seq: 7, MAC: mustHex(macHex)}
	facts := Facts{WorkspaceID: mustHex(wsHex), Head: head, SlotTable: HashBytes([]byte("slots")), SHA256: HashBytes([]byte("file")), Size: 4}
	otherMAC := slices.Clone(head.MAC)
	otherMAC[0] ^= 1
	var stored []byte
	run := func(last *SignedState, sg Signing) (bool, error) {
		stored = nil
		return SignState{Signing: sg, Last: last, Facts: func() (Facts, error) { return facts, nil },
			Store: func(_ context.Context, b []byte) error { stored = b; return nil }}.Run(ctx, head)
	}
	if already, err := run(&SignedState{head, c.record.Hash()}, Signing{Record: c.record}); !already || err != nil || stored != nil {
		t.Errorf("a signed state: %v %v", already, err)
	}
	for name, last := range map[string]*SignedState{
		"none": nil, "an older one": {Head{6, head.MAC}, c.record.Hash()}, "another key": {head, HashBytes(nil)}, "another history": {Head{7, otherMAC}, c.record.Hash()},
	} {
		if already, err := run(last, c.sign); already || err != nil {
			t.Fatalf("%s: %v %v", name, already, err)
		}
		if signed, err := checkpoint.ParseObject(stored); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if st, _, err := signed.Verify(c.record.Hash()); err != nil || st.Seq != 7 {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}
	bad := c.sign
	bad.PIN = func(context.Context) (*ports.Secret, error) { return nil, errors.New("no PIN") }
	if _, err := run(nil, bad); err == nil || stored != nil || !strings.Contains(err.Error(), "nothing was stored") {
		t.Errorf("%v", err)
	}
}
