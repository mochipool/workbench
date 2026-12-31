//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/koios"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// The hosted light-mode parameters document: the one thing light mode reads
// from a host that is not the operator's provider, so its failure says what is
// missing and the ways out (journey finding J8-1).

// maxParametersFile bounds a document given by the operator.
const maxParametersFile = 1 << 20

type hostedParameters struct {
	chainport.ProtocolParametersReader
	url string
}

func (h hostedParameters) ProtocolParameters(ctx context.Context) (chain.ProtocolParameters, error) {
	p, err := h.ProtocolParametersReader.ProtocolParameters(ctx)
	if err == nil || ctx.Err() != nil {
		return p, err
	}
	return p, cli.Explain(err, fmt.Sprintf(`the protocol parameters document at %s cannot be used: %v
Light mode takes the parameters from this one document, as upstream's scripts do, not from Koios: a transfer file carries it to the offline machine, whose cardano-cli reads it. Nothing was written or sent.
Ways out:
  - try again later;
  - for spo offline new, add and add-drep: fetch the file where the host answers (curl -o parameters.json %s) and give it with --parameters parameters.json, within six hours of its own lastUpdate;
  - to build and send from this computer: use your own node (spo provider set node ADDRESS, mode online), or Ogmios without Koios (a workspace whose config.toml has no [koios] section). Neither gives the offline machine a transfer file without the document`, h.url, err, h.url))
}

// parametersFile is Deps.ParametersFile.
func parametersFile(preset cli.NetworkPreset, path string) (chainport.ProtocolParametersReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--parameters: %w", err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("--parameters: %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxParametersFile+1))
	if err != nil {
		return nil, fmt.Errorf("--parameters: %w", err)
	}
	r, err := koios.NewLightParametersFile(path, data, koios.LightConfig{Magic: preset.Magic, MaxBody: maxParametersFile})
	if err != nil {
		return nil, fmt.Errorf("--parameters: %w", err)
	}
	return r, nil
}
