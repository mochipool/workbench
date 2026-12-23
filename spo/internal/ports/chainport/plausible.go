package chainport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// Plausible is r with the bounds of chain.CheckParameters applied to every
// answer: protocol parameters outside them are an error, never a value
// (SPO-Xchain-PRE-990). The composition wraps every reader of parameters it
// wires (Koios, the light-mode document, a file given with --parameters,
// Ogmios, a node, the offline transfer file) with it, so no use case computes a
// fee or a minimum output from an absurd answer. A nil r stays nil.
func Plausible(r ProtocolParametersReader) ProtocolParametersReader {
	switch r.(type) {
	case nil, plausible:
		return r
	}
	return plausible{r}
}

type plausible struct{ ProtocolParametersReader }

func (p plausible) ProtocolParameters(ctx context.Context) (chain.ProtocolParameters, error) {
	v, err := p.ProtocolParametersReader.ProtocolParameters(ctx)
	if err != nil {
		return chain.ProtocolParameters{}, err
	}
	if err := chain.CheckParameters(v, p.Source()); err != nil {
		return chain.ProtocolParameters{}, err
	}
	return v, nil
}
