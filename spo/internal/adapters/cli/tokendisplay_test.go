package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/tokenmeta"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

type downRegistry struct{}

func (downRegistry) Registry() string { return "reg.example" }
func (downRegistry) TokenMetadata(context.Context, string) (tokenmeta.Entry, error) {
	return tokenmeta.Entry{}, errors.New("no route\nto \u202ehost")
}

// spec: SPO-Xtokens-SEC-501, SPO-Xtokens-INV-502, SPO-Xtokens-OUT-503, SPO-Xtokens-OUT-504
// The decoded body and the token block keep the raw units when the registry is
// off or down, say why on one line, and bound the rows.
func TestTokenBlocksKeepRawUnitsAndSayWhy(t *testing.T) {
	v := txview.TxView{Mint: []txview.ViewAsset{{Policy: [28]byte{1}, Name: []byte("a"), Quantity: -5}}}
	out := txview.ViewOutput{Address: "addr_test1x", Lovelace: 1}
	for i := range 40 {
		out.Assets = append(out.Assets, txview.ViewAsset{Policy: [28]byte{2}, Name: []byte{byte(i)}, Quantity: 7})
	}
	v.Outputs = []txview.ViewOutput{out}
	for why, env := range map[string]*Env{"switched off here": {}, "could not be asked": {Registry: downRegistry{}}} {
		env.Absent(CapTokenRegistry, "switched off here")
		ctx := withTokenSource(context.Background(), env)
		var b strings.Builder
		printTxView(&b, v, viewClaims(ctx, v))
		printReviewTokens(ctx, &b, multisig.Review{View: v})
		s := b.String()
		for _, want := range []string{why, "amounts are raw units", "burn     -5 01", "out 1    7 02", "9 more token rows"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q in:\n%s", why, want, s)
			}
		}
		if strings.Contains(s, "says the registry:") || strings.ContainsRune(s, '\u202e') || strings.Contains(s, "no route\nto") {
			t.Errorf("%s:\n%s", why, s)
		}
	}
	var b strings.Builder
	printReviewTokens(context.Background(), &b, multisig.Review{})
	if b.Len() != 0 {
		t.Errorf("a transaction without tokens: %q", b.String())
	}
}
