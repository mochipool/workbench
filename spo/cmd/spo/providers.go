//go:build linux || darwin

package main

import (
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/config"
	"github.com/mochipool/workbench/spo/internal/adapters/httpfetch"
	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/adapters/ogmios"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// The web provider kinds are wired here, one per section of spo.toml.

// wireLightProviders wires light mode from the configured providers
// (ADR 0006). Koios, when configured, is wired as before; Ogmios is then
// either the only provider (it answers what it can and the rest is absent with
// the reason) or the second source of the reads of the harmful class, or, when
// the operator's order puts it first, the provider that answers while Koios is
// the second source. Two readers of one provider never form a pair.
func wireLightProviders(env *cli.Env, o cli.WireOptions) error {
	cfg := toConfig(o.Config)
	haveKoios := o.Config.Koios != nil
	if haveKoios {
		if err := wireLight(env, o); err != nil {
			return err
		}
	}
	if o.Config.Ogmios == nil {
		env.Absent(cli.CapPoolCross, noCrossCheck("the provider"))
		return nil
	}
	og, err := newOgmios(o, cfg)
	if err != nil {
		return err
	}
	env.Endpoints[string(og.Source())] = cfg.OgmiosURL()
	env.Hosts = append(env.Hosts, cli.HostUse{URL: cfg.OgmiosURL(), For: "chain reads and submission", Setting: "[ogmios] url", Chosen: true})
	if !haveKoios {
		wireOgmiosOnly(env, o, og)
		return nil
	}
	// Both are configured: the operator's order says which answers first. The
	// readers wireLight set are Koios's; each pair is (answering, second).
	if cfg.Providers()[0] == config.KindOgmios {
		env.CrossCheck, env.PoolCross, env.DRepCross, env.OpCertCross = env.Rewards, env.Pools, env.DReps, env.OpCertCounters
		env.UtxoCross = env.Utxos
		env.Rewards, env.Pools, env.DReps, env.OpCertCounters = og, og, og, og
		env.Tip, env.Sync, env.Epochs = og, og, og
		env.Utxos, env.OwnUtxos, env.Submitter = og, og, og
		env.Committee, env.GovActions, env.TxEvaluator = og, og, og
		if parametersURL(o) == "" { // else the hosted document answers, as upstream's light mode does
			env.Params = og
		}
	} else {
		env.CrossCheck, env.PoolCross, env.DRepCross, env.OpCertCross = og, og, og, og
		env.UtxoCross = og
	}
	if env.Constitution == nil { // Koios has none, and the network no hosted document
		env.Constitution = og
	}
	return env.CheckIndependentSources()
}

func newOgmios(o cli.WireOptions, cfg config.Config) (*ogmios.Client, error) {
	var tok *secret.Buffer
	if o.Tokens != nil {
		tok = o.Tokens[config.KindOgmios]
	}
	magic, err := networkMagicOf(o)
	if err != nil {
		return nil, err
	}
	return ogmios.New(ogmios.Config{URL: cfg.OgmiosURL(), Network: cfg.Network, NetworkMagic: magic, Token: tok})
}

const addKoios = "; add Koios with: spo provider set koios"

// wireOgmiosOnly wires the readers Ogmios answers and records why each other
// chain capability is absent. Nothing is wired that the adapter cannot answer,
// so a command that needs it is refused when it starts, naming the reason.
func wireOgmiosOnly(env *cli.Env, o cli.WireOptions, og *ogmios.Client) {
	env.Tip, env.Sync, env.Params = og, og, og
	env.Utxos, env.OwnUtxos, env.Submitter = og, og, og
	env.Rewards, env.Pools, env.DReps, env.OpCertCounters = og, og, og, og
	env.AnchorFetcher = httpfetch.Fetcher{Limit: anchorLimit}
	env.Metadata = metadataFetcher
	const second = "only one provider is configured, so reads that need corroboration are refused unless the command is given --single-source" + addKoios
	env.Absent(cli.CapCrossCheck, second)
	env.Absent(cli.CapPoolCross, second)
	env.Absent(cli.CapOpCertCross, second)
	const noMetadata = "transaction metadata, which Ogmios cannot be asked for" + addKoios
	env.Absent(cli.CapCalidusRead, "the Calidus registrations are "+noMetadata)
	env.Absent(cli.CapPollQuestion, "SPO polls are "+noMetadata)
	env.Absent(cli.CapPoolInfo, "Ogmios does not say whether a pool is retiring, which the pool import needs"+addKoios)
	env.Absent(cli.CapPoolUpdates, "Ogmios does not say when a pool's registration was last updated"+addKoios)
	env.Absent(cli.CapEras, "Ogmios has no query for the era's name"+addKoios)
	wireRegistry(env, o)
	wireHandles(env, o, og, native.Ledger{})
	governanceReaders(env, og, "the Ogmios adapter does not read this (last enacted action, stake distributions, voting summary)"+addKoios)
	env.Absent(cli.CapQueue, "light mode submits through the provider; there is no queue")
	env.Absent(cli.CapAttach, "light mode submits through the provider; there is no transfer file to attach to")
}
