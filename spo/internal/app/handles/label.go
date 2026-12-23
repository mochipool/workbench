package handles

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/handle"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// Labeller finds the ADA Handles that sit at an address: the other direction of
// Resolver, for display beside a peer whose wallet is proven. What it says is a
// chain lookup and never a proof (ADR 0016 decision 5).
type Labeller struct {
	// Policy is the network profile's handle policy id, the only one trusted.
	Policy [28]byte
	Utxos  chainport.UtxoReader
	// Cross is a second, independent provider, or nil. When both answer and the
	// answers differ, the reading is unknown and names both (ADR 0006).
	Cross chainport.UtxoReader
}

// Found is what is known of the handles at an address. Sources names who
// answered.
type Found struct {
	Reading chain.Reading[[]string]
	Sources []chain.Source
}

// At reads the handles at an address: a value (`$name`, sorted), a positive
// "none", or unknown with the reason. A provider that failed is unknown and is
// never "none".
//
// spec: SPO-Xparty-OUT-102, SPO-Xparty-INV-105
func (l Labeller) At(ctx context.Context, addr chain.Address) Found {
	if l.Utxos == nil {
		return Found{Reading: chain.Unknown[[]string]("no chain provider reads the assets at an address")}
	}
	first, err := l.names(ctx, l.Utxos, addr)
	src := l.Utxos.Source()
	if err != nil {
		return Found{Reading: chain.Unknown[[]string](fmt.Sprintf("%s did not answer: %v", src, err))}
	}
	out := Found{Reading: reading(first), Sources: []chain.Source{src}}
	if l.Cross == nil {
		return out
	}
	second, err := l.names(ctx, l.Cross, addr)
	if err != nil {
		return out // one source, and it is named
	}
	if !slices.Equal(first, second) {
		return Found{Reading: chain.Unknown[[]string](fmt.Sprintf("two sources disagree: %s says %s, %s says %s", src, said(first), l.Cross.Source(), said(second)))}
	}
	out.Sources = append(out.Sources, l.Cross.Source())
	return out
}

func reading(names []string) chain.Reading[[]string] {
	if len(names) == 0 {
		return chain.None[[]string]()
	}
	return chain.Value(names)
}

func said(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func (l Labeller) names(ctx context.Context, r chainport.UtxoReader, addr chain.Address) ([]string, error) {
	us, err := r.Utxos(ctx, addr)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range us {
		for _, a := range u.Assets {
			if a.Asset.Policy != l.Policy || a.Quantity == 0 {
				continue
			}
			if n, ok := handleOfAsset(a.Asset.Name); ok && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// handleOfAsset is the `$name` of an asset of the handle policy: a classic name,
// or a CIP-68 user token (label 222). Any other label (the reference token, a
// virtual sub-handle, whose holder is named by its datum) is not a handle held
// here, and a name that is not a handle's is not shown.
func handleOfAsset(name []byte) (string, bool) {
	prefix, _ := hex.DecodeString(handle.LabelCIP68)
	text := "$" + strings.TrimPrefix(string(name), string(prefix))
	h, err := handle.Parse(text)
	if err != nil || "$"+h.Name != text {
		return "", false
	}
	return text, true
}
