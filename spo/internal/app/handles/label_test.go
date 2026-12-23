package handles_test

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/handles"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

type labelUtxos struct {
	src   chain.Source
	names []string // hex asset names under the policy
	err   error
}

func (l labelUtxos) Source() chain.Source { return l.src }
func (l labelUtxos) Utxos(context.Context, chain.Address) ([]chain.Utxo, error) {
	var u chain.Utxo
	for _, n := range l.names {
		b, _ := hex.DecodeString(n)
		u.Assets = append(u.Assets, chain.AssetAmount{Asset: chain.AssetID{Policy: [28]byte{1}, Name: b}, Quantity: 1})
	}
	u.Assets = append(u.Assets, chain.AssetAmount{Asset: chain.AssetID{Policy: [28]byte{2}, Name: []byte("fake")}, Quantity: 1})
	return []chain.Utxo{u}, l.err
}

// spec: SPO-Xparty-OUT-102, SPO-Xparty-INV-105
func TestHandlesAtAnAddress(t *testing.T) {
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	alice, bob := hx("alice"), hx("bob")
	down := labelUtxos{src: "two", err: errors.New("no route")}
	for name, c := range map[string]struct {
		l       handles.Labeller
		want    []string
		none    bool
		why     string
		sources int
	}{
		"classic and CIP-68, sorted": {handles.Labeller{Utxos: labelUtxos{src: "one", names: []string{bob, "000de140" + alice, alice}}}, []string{"$alice", "$bob"}, false, "", 1},
		"reference token, virtual, upper case and control characters are no handle": {
			handles.Labeller{Utxos: labelUtxos{src: "one", names: []string{"000643b0" + alice, "00000000" + alice, hx("Alice"), hx("a\x1b[2J"), ""}}}, nil, true, "", 1},
		"none":                       {handles.Labeller{Utxos: labelUtxos{src: "one"}}, nil, true, "", 1},
		"the provider fails":         {handles.Labeller{Utxos: down}, nil, false, "two did not answer", 0},
		"no provider":                {handles.Labeller{}, nil, false, "no chain provider", 0},
		"two agree":                  {handles.Labeller{Utxos: labelUtxos{src: "one", names: []string{alice}}, Cross: labelUtxos{src: "two", names: []string{alice}}}, []string{"$alice"}, false, "", 2},
		"two disagree":               {handles.Labeller{Utxos: labelUtxos{src: "one", names: []string{alice}}, Cross: labelUtxos{src: "two"}}, nil, false, "one says $alice, two says none", 0},
		"the second does not answer": {handles.Labeller{Utxos: labelUtxos{src: "one", names: []string{alice}}, Cross: down}, []string{"$alice"}, false, "", 1},
	} {
		c.l.Policy = [28]byte{1}
		got := c.l.At(context.Background(), "addr")
		v, _ := got.Reading.Get()
		if !slices.Equal(v, c.want) || got.Reading.IsNone() != c.none || !strings.Contains(got.Reading.Why(), c.why) || got.Reading.IsUnknown() != (c.why != "") || len(got.Sources) != c.sources {
			t.Errorf("%s: %v none=%v why=%q sources=%v", name, v, got.Reading.IsNone(), got.Reading.Why(), got.Sources)
		}
	}
}
