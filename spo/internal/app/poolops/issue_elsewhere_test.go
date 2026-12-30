package poolops

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

func agentKey(b byte) []byte {
	return pool.KesVKeyEnvelope([]byte(strings.Repeat(string(rune(b)), 32)))
}

func (e issueEnv) file(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A key made by a KES agent is certified under the same rules as one of the
// workspace, takes the next number, and leaves its verification key only. The key
// that waited is passed over and the workspace can go on with keys of its own.
//
// spec: SPO-Xcustody-IF-020
func TestIssueForAKesKeyHeldElsewhere(t *testing.T) {
	e := newIssueEnv(t, 5, chain.Value[uint64](4))
	res, err := e.uc.Run(context.Background(), "mypool", IssueOptions{KesVKeyFile: agentKey('A')})
	if err != nil {
		t.Fatal(err)
	}
	if !res.KesElsewhere || res.KesNumber != 1 || res.Counter != 5 || !res.Verified || res.PassedOver == nil || *res.PassedOver != 0 {
		t.Fatalf("%+v", res)
	}
	if len(e.signer.calls) != 1 || string(e.signer.calls[0].KesVKey) != strings.Repeat("A", 32) || e.signer.calls[0].KesPeriod != 987 {
		t.Fatalf("the signer was asked %+v", e.signer.calls)
	}
	if oc := mustOC(t, []byte(e.file(t, "mypool.node-001.opcert"))); string(oc.KesVKey[:]) != strings.Repeat("A", 32) || oc.Counter != 5 {
		t.Errorf("%+v", oc)
	}
	if e.file(t, "mypool.kes.counter") != "001\n" || e.file(t, "mypool.kes.counter-next") != "002\n" || e.counterFile(t).Next != 6 {
		t.Error("the counters are not those of a certified key 001")
	}
	if !strings.Contains(e.file(t, "mypool.kes-expire.json"), `"latestKESfileindex": "001"`) {
		t.Error("the expiry record does not name key 001")
	}
	if e.file(t, "mypool.kes-001.vkey") != string(agentKey('A')) {
		t.Error("the verification key is not stored")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "mypool.kes-001.skey")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a signing key record: %v", err)
	}

	// the next rotation, once the chain has seen counter 5
	e.uc.Counters = fakeCounters{reading: chain.Value[uint64](5)}
	res, err = e.uc.Run(context.Background(), "mypool", IssueOptions{KesVKeyFile: agentKey('B')})
	if err != nil || res.KesNumber != 2 || res.Counter != 6 || res.PassedOver != nil {
		t.Fatalf("%+v %v", res, err)
	}
	var number int
	if err := e.uc.Store.View(context.Background(), func(r ports.NamedReader) error {
		var err error
		_, number, err = plan(r, "mypool")
		return err
	}); err != nil || number != 3 {
		t.Errorf("the workspace cannot make key 003: %d %v", number, err)
	}
}

// Every refusal leaves the workspace as it was and asks no signer.
//
// spec: SPO-Xcustody-PRE-036, SPO-Xcustody-PRE-037
func TestIssueElsewhereRefusals(t *testing.T) {
	own, _ := hex.DecodeString(kesVKeyHex[4:])
	signing := keyfile.MarshalEnvelope(keyfile.Envelope{Type: "KesSigningKey_ed25519_kes_2^6", CborHex: "590260" + strings.Repeat("cd", 608)})
	var mm *CounterMismatchError
	for name, c := range map[string]struct {
		file    []byte
		counter uint64
		edit    func(e issueEnv)
		want    func(error) bool
	}{
		"a signing key":          {file: signing, counter: 5, want: func(err error) bool { return errors.Is(err, pool.ErrKesSigningKeyGiven) }},
		"an empty file":          {file: []byte{}, counter: 5, want: func(err error) bool { return errors.Is(err, pool.ErrNotKesVKey) }},
		"the key that waits":     {file: pool.KesVKeyEnvelope(own), counter: 5, want: func(err error) bool { return errors.Is(err, ErrKesVKeyKnown) }},
		"a counter that is used": {file: agentKey('A'), counter: 4, want: func(err error) bool { return errors.As(err, &mm) && mm.Required == 5 }},
		"a taken number": {file: agentKey('A'), counter: 5, edit: func(e issueEnv) { put(t, e.dir, "mypool.kes-001.vkey", string(agentKey('C'))) },
			want: func(err error) bool { return errors.Is(err, ErrKesKeyExists) }},
	} {
		e := newIssueEnv(t, c.counter, chain.Value[uint64](4))
		if c.edit != nil {
			c.edit(e)
		}
		before := e.snapshot(t)
		if _, err := e.uc.Run(context.Background(), "mypool", IssueOptions{KesVKeyFile: c.file}); !c.want(err) {
			t.Errorf("%s: %v", name, err)
		}
		if len(e.signer.calls) != 0 || e.snapshot(t) != before {
			t.Errorf("%s: the refusal signed or wrote something", name)
		}
	}
}
