//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/cip100"
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/genesisfile"
	"github.com/mochipool/workbench/spo/internal/adapters/gpg"
	"github.com/mochipool/workbench/spo/internal/adapters/httpfetch"
	"github.com/mochipool/workbench/spo/internal/adapters/koios"
	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/adapters/offline"
	"github.com/mochipool/workbench/spo/internal/adapters/qrcode"
	"github.com/mochipool/workbench/spo/internal/adapters/systemclock"
	"github.com/mochipool/workbench/spo/internal/adapters/transferfile"
	"github.com/mochipool/workbench/spo/internal/adapters/upstreamdir"
	"github.com/mochipool/workbench/spo/internal/app/handles"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/platform/execx"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
	"github.com/mochipool/workbench/spo/internal/ports/transferport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// chainCaps are the capabilities that depend on the mode.
var chainCaps = []cli.Cap{cli.CapTip, cli.CapSync, cli.CapOpCertCount, cli.CapParams, cli.CapUtxos, cli.CapRewards, cli.CapPools, cli.CapDReps, cli.CapCrossCheck, cli.CapPoolCross, cli.CapOpCertCross, cli.CapSubmit, cli.CapQueue, cli.CapTxStatus, cli.CapCalidusRead, cli.CapAdaHandle, cli.CapPollQuestion, cli.CapTokenRegistry, cli.CapPoolInfo, cli.CapPoolUpdates}

func init() { chainCaps = append(chainCaps, cli.GovernanceChainCaps...) }

// noCalidusReader is why `pool calidus status` is unavailable outside light
// mode, where the Koios adapter reads the registrations.
const noCalidusReader = "the Calidus keys registered on chain (CIP-88) are read through Koios in light mode (SPO-15-MODE-002); this mode has no such provider"

// anchorLimit is the most bytes of an anchor document that is downloaded.
const anchorLimit = 1 << 20

// governanceReaders sets each governance chain reader that src implements
// (type assertions, so an adapter that gains a port is picked up without more
// wiring) and records why for those it does not.
func governanceReaders(env *cli.Env, src any, why string) {
	if r, ok := src.(governanceport.CommitteeStateReader); ok {
		env.Committee = r
	}
	if r, ok := src.(governanceport.GovActionReader); ok {
		env.GovActions = r
	}
	if r, ok := src.(governanceport.ConstitutionReader); ok {
		env.Constitution = r
	}
	if r, ok := src.(governanceport.LastEnactedReader); ok {
		env.LastEnacted = r
	}
	if r, ok := src.(governanceport.StakeDistributionReader); ok {
		env.StakeDists = r
	}
	if r, ok := src.(governanceport.EpochReader); ok {
		env.Epochs = r
	}
	if r, ok := src.(governanceport.VotingSummaryReader); ok {
		env.Summaries = r
	}
	if r, ok := src.(txport.TxEvaluator); ok {
		env.TxEvaluator = r
	}
	for _, c := range cli.GovernanceChainCaps {
		if c == cli.CapDRepCross {
			continue // has its own reason, set in wire
		}
		if c == cli.CapTxEvaluator {
			env.Absent(c, noEvaluator)
			continue
		}
		env.Absent(c, why)
	}
}

// noEvaluator is why a transaction that carries a Plutus script (a treasury
// withdrawal or a parameter change under a constitution with a guardrails
// script) cannot be built: this build runs no Plutus script itself, upstream's
// offline calculator is cardano-cli, and only Koios (its
// Ogmios-compatible endpoint) and Ogmios are wired to evaluate one. Upstream takes the execution units from no input of
// the operator (SPO-25b-EXT-002, SPO-25b-EXT-003), so there is none to give.
const noEvaluator = "no provider evaluates Plutus scripts here: the execution units of the guardrails script come from Koios or an Ogmios endpoint (light mode, or online mode with one named in the order); offline mode cannot evaluate, and this build runs no Plutus itself"

// noDRepCross is why there is no second DRep-state source: no adapter pair
// gives two independent answers about a DRep today, so a read of the "harmful
// if false" class (the deposit a DRep refund rests on) rests on the one
// source, and the operator acknowledges that with --single-source (ADR 0006).
const noDRepCross = "there is no second independent DRep-state source besides the provider, so a DRep retirement is refused unless the command is given --single-source; name a second provider with: spo provider set demeter --url URL"

// wallClock is the time every command works with; a test of an expiry moves it.
var wallClock ports.Clock = systemclock.Clock{}

// metadataFetcher reads published pool metadata from the host the descriptor names;
// a test answers in its place. https only, to public addresses only
// (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996).
var metadataFetcher chainport.MetadataFetcher = httpfetch.Fetcher{Limit: pool.MaxMetadataBytes}

// anchorFetcher reads anchor documents at the URLs the chain names: https only,
// to public addresses only (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996). A test that
// serves a document on the loopback answers in its place.
var anchorFetcher chainport.MetadataFetcher = httpfetch.Fetcher{Limit: anchorLimit}

// gatewayFetcher reads through the IPFS gateway the operator named in config.toml:
// that host is typed by the operator, so plain http to the loopback (a local
// IPFS node) and an address of the operator's own network are allowed there and
// nowhere else.
var gatewayFetcher chainport.MetadataFetcher = httpfetch.Fetcher{Limit: anchorLimit, OperatorHost: true}

// wire builds the Env of a command: the local capabilities every mode has,
// then the chain capabilities the mode and provider can supply. What a mode
// cannot supply stays nil with the reason, so a command that needs it is
// refused when it starts. store may be nil: the signers then cannot release
// keys, which is enough to describe the environment. Nothing here touches
// the network.
func wire(store ports.Store, o cli.WireOptions) (*cli.Env, error) {
	return wireTo(os.Stderr, store, o)
}

// wireTo is wire with the writer the hardware wallet's progress lines go to.
func wireTo(errw io.Writer, store ports.Store, o cli.WireOptions) (*cli.Env, error) {
	env := &cli.Env{Mode: o.Mode, Endpoints: map[string]string{}, SameHostOK: o.Config.SameHostOK, HandlePolicy: handlePolicy(o)}
	hw := wireHardware(env, store, o, errw)

	var vault ports.Vault
	if store != nil {
		v, ok := store.(ports.Vault)
		if !ok {
			env.Absent(cli.CapSigners, "the store cannot release signing keys to a signer")
		}
		vault = v
	}
	if store == nil || vault != nil {
		// The vault signer with the message, CIP-36 and CIP-88 capabilities
		// (ADR 0008): it also issues operational certificates and witnesses
		// transactions, so it replaces the plain vault signer.
		vs := native.VaultSignatures{VaultSigner: native.VaultSigner{Vault: vault}}
		vr := native.VaultRegistry{VaultSignatures: vs}
		for _, s := range []keyport.Signer{vr} {
			if err := txport.CheckSigner(s); err != nil {
				return nil, err
			}
			if err := signatureport.CheckSignatureSigner(s); err != nil {
				return nil, err
			}
			if err := assetport.CheckRegistrySigner(s); err != nil {
				return nil, err
			}
			env.SignerKinds = append(env.SignerKinds, s)
		}
		env.SignatureSigner = vs
		env.RegistrySigner = vr
		// The voting key's QR code: the vault builds the PIN-encrypted payload,
		// the qrcode adapter draws it (spec: SPO-09a-EXT-005).
		var namedVault ports.NamedVault // the voting key is found by its owner's name
		if store != nil {
			namedVault = labels.Named(store)
		}
		env.VotingQR = native.VotingKeyQR{Vault: namedVault}
		env.QRCodes = qrcode.Renderer{}
		// One directory of the signers connected now: the vault (with the message,
		// registration and attestation capabilities) and the attached device. Which
		// answers for a key is decided by the key's identity (ADR 0010 decision 3).
		env.Signers = native.Signers{Vault: vault, Hardware: hw}
	} else {
		env.Absent(cli.CapSignatures, "the store cannot release signing keys to a signer")
		env.Absent(cli.CapVotingQR, "the store cannot release signing keys to a signer")
		env.Absent(cli.CapRegistrySigning, "the store cannot release signing keys to a signer")
	}

	env.KesKeys, env.VrfKeys, env.BLSKeys = native.KeyGen{}, native.KeyGen{}, native.KeyGen{}
	soft := native.SoftwareKeys{}
	env.ColdKeys, env.PaymentKeys, env.StakeKeys = soft, soft, soft
	env.Mnemonics, env.WalletDeriver = soft, soft
	env.CalidusKeys, env.VotingKeys = soft, soft
	if o.Mode != cli.ModeOnline { // online mode says why itself (wireNodeFirst)
		env.Absent(cli.CapCalidusRead, noCalidusReader)
	}
	clock := wallClock
	env.Clock, env.Timers = clock, systemclock.Clock{}
	led := native.Ledger{}
	env.AddressInspector, env.MinOutputCalculator, env.FeeEstimator = led, led, led
	env.TxBodyBuilder, env.TxAssembler = led, led
	env.Addresses = led
	env.Certs, env.CertDecoder = led, led
	env.PoolCerts, env.PoolCertDecoder, env.MetadataHasher, env.TxIDs = led, led, led, led
	// The transfer file exists in every mode as a bundle: `offline new`
	// creates it. One File value, so its lock is shared by every capability.
	tf := &transferfile.File{Path: o.TransferFile}
	env.Bundle = tf
	env.Sinks = func(dir string) (transferport.FileSink, error) { return transferfile.DirSink{Dir: dir}, nil }
	env.TxViewer = native.TxViewer{}
	wireParty(env, store, o, errw)
	env.MetadataFiles, env.MsgEncrypter, env.PolicyIDs = upstreamdir.MetadataFiles{}, native.CIP83{}, led
	env.VKeyDeriver = native.VKeyDeriver{}
	env.VKeyEnvelopes, env.VrfVKeys = native.VKeyDeriver{}, native.VRFDeriver{}
	env.Logos = logoFiles{dir: o.Workspace}
	wireKeyCrypto(env, o)
	env.DRepKeys, env.ComColdKeys, env.ComHotKeys, env.GovDeriver = soft, soft, soft, soft
	env.VoteFiles, env.ActionFiles = led, led
	env.NetworkID = chainport.NetworkTestnet
	if o.Config.Network == "mainnet" {
		env.NetworkID = chainport.NetworkMainnet
	}
	genesis := genesisfile.Shelley{Path: o.Genesis.Shelley, Network: o.Config.Network, Byron: o.Genesis.Byron, ByronEpochs: o.Genesis.ByronEpochs}
	_, builtin := genesisfile.Embedded(o.Config.Network)
	if builtin && store == nil { // once a command: it is wired without the store first
		for _, m := range genesis.Mismatches() {
			fmt.Fprintf(errw, "warning: the genesis file %s is not the one of %s: %s. It is used as given, which is right for a private network only; for %s itself leave the file out, its values are built in\n",
				textsafe.Text(m.Path), m.Network, strings.Join(m.Differs, "; "), m.Network)
		}
	}
	// In online mode the node says its own genesis when no file is given
	// (wireNodeFirst), so there the built-in values are what is left without a node.
	if o.Genesis.Shelley != "" || builtin && o.Mode != cli.ModeOnline {
		env.Genesis = genesis
	}

	none := func(why string) {
		for _, c := range chainCaps {
			env.Absent(c, why)
		}
	}
	switch o.Mode {
	case "":
		// No mode: every chain capability keeps the generic reason.
	case cli.ModeOffline:
		wireOffline(env, o, tf, clock, genesis)
	case cli.ModeLight, cli.ModeOnline:
		if err := wireChain(env, o, errw); err != nil {
			return nil, err
		}
	default:
		none(fmt.Sprintf("mode %q is not one of online, light, offline", o.Mode))
	}
	if env.Genesis == nil && builtin {
		env.Genesis = genesis
	}
	wireCatalyst(env, o, errw)
	wireTickers(env, o)
	env.Hosts = append(env.Hosts, unlockHosts(o)...)
	env.Absent(cli.CapDRepCross, noDRepCross)
	env.AnchorVerifier = cip100.Verifier{} // local, in every mode
	env.Absent(cli.CapAnchorFetch, "this mode downloads no anchor documents: give the anchor hash with the URL; it is recorded as given, and the document is not verified")
	env.Absent(cli.CapMetaFetch, "this mode does not download the published pool metadata: the hash of poolMetaUrl is compared when the registration runs where it can")
	env.Absent(cli.CapAttach, "this mode queues no transaction, so there is no transfer file to attach the metadata files to")
	// Every source of protocol parameters is held to the same bounds, here once
	// (SPO-Xchain-PRE-990); a parameters file of a command is guarded where it
	// replaces this reader.
	env.GuardParameters()
	return env, nil
}

// wireKeyCrypto gives the Env upstream's gpg envelope for signing keys, when
// the toolchain has gpg. The sealed store needs none of it: gpg is for the keys
// that upstream's scripts encrypted (import, key convert) and for export.
func wireKeyCrypto(env *cli.Env, o cli.WireOptions) {
	const only = "gpg is needed only to read or write upstream's encrypted signing keys; nothing else here uses it"
	if len(o.Tools) == 0 || o.Toolchain == nil {
		env.Absent(cli.CapKeyCrypto, noManifestFor(ports.GPG)+". "+only)
		return
	}
	for _, t := range o.Tools {
		if t == ports.GPG {
			g := gpg.GPG{Tools: o.Toolchain, Runner: execx.OS{}}
			env.KeyEncryptor, env.KeyDecryptor = g, g
			return
		}
	}
	env.Absent(cli.CapKeyCrypto, "the release set of this binary has no gpg. "+only)
}

func wireOffline(env *cli.Env, o cli.WireOptions, f *transferfile.File, clock ports.Clock, genesis genesisfile.Shelley) {
	// A resolver that only refuses, so a handle destination fails with the
	// reason (SPO-Caddr-PRE-002) and not with "not supported".
	env.Handles = handles.Resolver{Policy: handlePolicy(o), Mainnet: o.Config.Network == "mainnet", Offline: true}
	env.Absent(cli.CapAdaHandle, handles.ErrOffline.Error()+": give the address, or run in light mode")
	env.Absent(cli.CapPollQuestion, "SPO polls are read from the chain: run in light mode")
	switch {
	case env.Genesis == nil:
		env.Absent(cli.CapTip, "offline mode computes the slot from the clock and the Shelley genesis, which is not available (see genesis)")
	default:
		byron, err := genesis.ByronEra(context.Background())
		if err != nil {
			env.Absent(cli.CapTip, err.Error())
			break
		}
		env.Tip = offline.Tip{Clock: clock, Genesis: genesis, Byron: byron}
	}
	env.OpCertCounters = offline.Counters{}
	env.AllowUnverified = true

	env.Absent(cli.CapMetaFetch, "offline mode makes no network request: the published metadata is not compared with poolMetaHash here (the hash check runs when the registration is executed online)")
	env.Absent(cli.CapSync, "offline mode has no chain to check the sync of")
	env.Absent(cli.CapTokenRegistry, "offline mode makes no network request, so the token registry is not asked; run the command in light mode")
	const noPoolRead = "offline mode cannot read a pool from the chain: give an info file made on an online machine with pool export-info"
	env.Absent(cli.CapPoolInfo, noPoolRead)
	env.Absent(cli.CapPoolUpdates, noPoolRead)
	env.Absent(cli.CapSubmit, "offline mode has no transaction submitter; queue to a transfer file instead")
	env.Absent(cli.CapTxStatus, noTxStatusOffline)
	if st, err := os.Stat(o.TransferFile); err == nil && st.Mode().IsRegular() {
		env.Utxos, env.Params, env.Queue, env.Eras = f, f, f, f
		// The snapshot answers reward accounts, and whatever else the
		// transfer-file adapter implements today (type assertions, so a new
		// interface is picked up without more wiring).
		env.Rewards = f
		env.Pools, _ = any(f).(chainport.PoolStateReader)
		env.DReps, _ = any(f).(chainport.DRepStateReader)
		env.Attach = f
		env.Absent(cli.CapPools, "the offline transfer file holds no pool registration state; checks of a pool are skipped only when the command is given --allow-unverified")
		env.Absent(cli.CapDReps, "the offline transfer file has no DRep state")
		env.Absent(cli.CapCrossCheck, noCrossCheck(string(f.Source())))
		governanceReaders(env, f, offlineGovernance)
		return
	}
	why := fmt.Sprintf("offline mode reads this from an offline transfer file and %s does not exist; create it on the online machine (spo offline new), copy it here, or pass --transfer-file PATH", o.TransferFile)
	env.Absent(cli.CapUtxos, why)
	env.Absent(cli.CapParams, why)
	env.Absent(cli.CapQueue, why)
	env.Absent(cli.CapRewards, why)
	env.Absent(cli.CapPools, why)
	env.Absent(cli.CapDReps, why)
	env.Absent(cli.CapCrossCheck, why)
	env.Absent(cli.CapAttach, why)
	env.Absent(cli.CapEras, why)
	governanceReaders(env, nil, offlineGovernance)
}

// offlineGovernance is why the offline mode has no governance chain reader.
const offlineGovernance = "offline mode has no governance state: the transfer file holds none, and votes, tallies and committee checks need the chain; run the command in light mode"

// noGovernanceReader is why a provider has no governance chain reader.
const noGovernanceReader = "no configured chain provider reads this governance state yet (committee, actions, constitution, last enacted action, stake distribution, epoch)"

// noCrossCheck is the reason there is no second reward-account source: no
// adapter pair gives two independent answers today, so a read of the "harmful
// if false" class rests on the one source, and the operator acknowledges that
// with --single-source (ADR 0006).
func noCrossCheck(primary string) string {
	return "there is no second independent reward-account source besides " + primary + ", so reads that need corroboration are refused unless the command is given --single-source; name a second provider with: spo provider set demeter --url URL"
}

// parametersSetting is the setting that names the host of the parameters document.
const parametersSetting = "[koios] parameters_url"

// parametersURL is the light-mode parameters document in effect; empty when the
// chain provider answers for the parameters itself.
func parametersURL(o cli.WireOptions) string {
	if o.Config.Koios != nil {
		switch u := o.Config.Koios.ParametersURL; u {
		case "":
		case cli.FromProvider:
			return ""
		default:
			return u
		}
	}
	return o.Preset.LightParametersURL
}

func wireLight(env *cli.Env, o cli.WireOptions) error {
	url := o.Config.Koios.URL
	if url == "" {
		url = o.Preset.KoiosURL
	}
	if url == "" {
		return errors.New("light mode needs a Koios endpoint: the network has no public one; set url in the [koios] section of config.toml")
	}
	k, err := koios.New(koios.Config{BaseURL: url, Network: o.Config.Network, Token: o.Token})
	if err != nil {
		return err
	}
	env.Tip, env.Sync, env.OpCertCounters = k, k, k
	env.Utxos, env.Rewards, env.Submitter = k, k, k
	// The provider this workspace is configured with is the signer's own
	// chain view in light mode (ADR 0005, obligation 3). Offline mode has none:
	// its transfer file may have been written by another party.
	env.OwnUtxos, _ = any(k).(chainport.UtxoResolver)
	// The Koios adapter reads pool and DRep state; the assertions keep the
	// wiring honest if that ever changes.
	env.Pools, _ = any(k).(chainport.PoolStateReader)
	env.DReps, _ = any(k).(chainport.DRepStateReader)
	// The era is the one of the Koios tip (the air-gap commands need it).
	env.Eras, _ = any(k).(chainport.EraReader)
	env.AnchorFetcher = anchorFetcher
	// The published pool metadata is the one thing fetched from a server the
	// operator does not choose: https only, 512 bytes at most.
	env.Metadata = metadataFetcher
	env.Absent(cli.CapCrossCheck, noCrossCheck(string(k.Source())))
	env.Endpoints[string(k.Source())] = url
	env.Hosts = append(env.Hosts, cli.HostUse{URL: url, For: "chain reads and submission", Setting: "[koios] url", Chosen: true})
	// Upstream light mode takes the protocol parameters, the constitution and
	// the last enacted action ids from the hosted light-mode parameters file,
	// not from Koios (SPO-Clight-EXT-001, SPO-25a-MODE-002), unless the operator
	// says otherwise (SPO-Xhosts-IF-001).
	if purl := parametersURL(o); purl != "" {
		lp, err := koios.NewLightParameters(koios.LightConfig{URL: purl, Magic: o.Preset.Magic})
		if err != nil {
			return err
		}
		env.Hosts = append(env.Hosts, cli.HostUse{URL: purl, For: "protocol parameters, constitution, last enacted actions", Setting: parametersSetting, Chosen: o.Config.Koios.ParametersURL != ""})
		env.Params = hostedParameters{ProtocolParametersReader: lp, url: purl}
		env.Constitution, _ = any(lp).(governanceport.ConstitutionReader)
		env.LastEnacted, _ = any(lp).(governanceport.LastEnactedReader)
		env.Endpoints[string(lp.Source())] = purl
	} else {
		env.Params = k
		const noDoc = "light mode reads this from the hosted light-mode parameters document (as upstream does), and none is configured ([koios] parameters_url in config.toml is \"provider\", or the network has no such document)"
		env.Absent(cli.CapConstitution, noDoc)
		env.Absent(cli.CapLastEnacted, noDoc)
	}
	env.Polls, _ = any(k).(chainport.PollQuestionReader)
	env.PoolInfos, _ = any(k).(chainport.PoolInfoReader)
	env.CalidusReader, _ = any(k).(chainport.CalidusKeyReader)
	env.PoolUpdates, _ = any(k).(chainport.PoolUpdateReader)
	wireRegistry(env, o)
	wireHandles(env, o, k, native.Ledger{})
	env.Absent(cli.CapStakeDist, "light mode computes no tally from stake distributions (upstream does not: it reads the proposal voting summary, capability voting-summary), and Koios is not asked for them here")
	governanceReaders(env, k, noGovernanceReader)
	env.Absent(cli.CapQueue, "light mode submits through the provider; there is no queue")
	env.Absent(cli.CapAttach, "light mode submits through the provider; there is no transfer file to attach to")
	return nil
}
