//go:build linux || darwin

package main

import (
	"context"
	"io"
	"time"

	"tailscale.com/tailcfg"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/envelope"
	"github.com/mochipool/workbench/spo/internal/adapters/filebag"
	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/adapters/mailstore"
	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/adapters/partystore"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/adapters/transferfile"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
)

// derpRegion is a self-hosted DERP region for the tailcat server. It is nil in
// the program, where tailcat finds its server from the DERP map URL ([tailcat]
// derp_map_url, else tailcat's default); a test sets it to an in-process one.
var derpRegion *tailcfg.DERPRegion

// outboxPoll is how often a session reads the outbox for what another command queued;
// zero, in the program, is the session's default. Tests shorten it.
var outboxPoll time.Duration

// bagAdapter is a filebag.Bag as the command tree's FileBag.
type bagAdapter struct{ *filebag.Bag }

func (b bagAdapter) Rejected() []cli.BagRejection {
	var out []cli.BagRejection
	for _, r := range b.Bag.Rejected() {
		out = append(out, cli.BagRejection{Name: r.Name, Reason: r.Reason})
	}
	return out
}

func openBag(open func(string) (*filebag.Bag, error)) func(string) (cli.FileBag, error) {
	return func(dir string) (cli.FileBag, error) {
		b, err := open(dir)
		if err != nil {
			return nil, err
		}
		return bagAdapter{b}, nil
	}
}

// partyAddresses is the address inspector of the party stack: the ledger's,
// always (ADR 0005, obligation 1). It is not read from the environment.
func partyAddresses() chainport.AddressInspector { return native.Ledger{} }

// proofSigners signs a wallet proof with the vault or, for a key that has a
// hardware signing file, with the attached device (nil when none is configured).
func proofSigners(vault ports.Vault, device keyport.HardwareKeyExporter) native.ProofSigners {
	s := native.ProofSigners{Vault: native.VaultSignatures{VaultSigner: native.VaultSigner{Vault: vault}}}
	if lazy, ok := device.(*hwcli.Lazy); ok && lazy != nil {
		s.Device = hwcli.ProofDevice{Lazy: lazy}
	}
	return s
}

// proofSigning is the use case that signs this device's wallet proofs.
func proofSigning(signer proofport.ProofSigner) func(ports.Clock, func(context.Context, identity.Ref) (custody.RoleHistory, bool, error)) proofsign.Service {
	return func(clock ports.Clock, history func(context.Context, identity.Ref) (custody.RoleHistory, bool, error)) proofsign.Service {
		return proofsign.Service{Signer: signer, Clock: clock, History: history}
	}
}

// wireParty gives the Env the multi-party stack over the workspace's store
// (nil in the probe that only inspects what a command needs).
func wireParty(env *cli.Env, store ports.Store, o cli.WireOptions, errw io.Writer) {
	workspace, relays := o.Workspace, newRelayMap(o.Mode, errw)
	if o.Mode == cli.ModeLight || o.Mode == cli.ModeOnline {
		env.Hosts = append(env.Hosts, relayHost(o))
	}
	var named ports.NamedStore
	var vault ports.NamedVault
	if store != nil {
		ns := labels.Named(store)
		named = ns
		if _, ok := store.(ports.Vault); ok {
			vault = ns
		}
	}
	reg := partystore.Registry{Now: func() time.Time { return wallClock.Now() }}
	var keys ports.Vault
	if store != nil {
		keys, _ = store.(ports.Vault)
	}
	signers := proofSigners(keys, env.Hardware)
	env.Party = &cli.PartyKit{
		Kit:            envelope.Kit{Store: named, Vault: vault},
		Registry:       reg,
		SetProof:       reg.SetProof,
		Signing:        proofSigning(signers),
		KeyOnDevice:    signers.IsHardware,
		Replay:         partystore.Replay{},
		Outboxes:       mailstore.Outboxes{},
		Addresses:      partyAddresses(),
		CheckAncestors: filebag.CheckAncestors,
		OpenInbox:      openBag(filebag.Open),
		OpenOutput:     openBag(filebag.OpenOutput),
		Tailcat: cli.TailcatOps{
			NewNodeKey: tailcat.NewKey,
			NodePublic: tailcat.PublicKey,
			NewServer: func(c cli.TailcatServerConfig) (cli.TailcatServer, error) {
				if err := relays.open(c.DERPMapURL); err != nil {
					return nil, err
				}
				release, err := exclusiveTunnel(workspace, c.NodeKey)
				if err != nil {
					return nil, err
				}
				s, err := tailcat.NewServer(tailcat.ServerConfig{NodeKey: c.NodeKey, PSK: c.PSK, Allowed: c.Allowed, Admit: c.Admit, Fault: c.Fault,
					Port: c.Port, Region: derpRegion, DERPMapURL: c.DERPMapURL})
				if err != nil {
					release()
					return nil, err
				}
				return &exclusiveServer{s, release}, nil
			},
			NewClient: func(c cli.TailcatClientConfig) (cli.TailcatClient, error) {
				if err := relays.open(c.DERPMapURL); err != nil {
					return nil, err
				}
				release, err := exclusiveTunnel(workspace, c.NodeKey)
				if err != nil {
					return nil, err
				}
				key := c.ExpectServerKey
				cl, err := tailcat.NewClient(tailcat.ClientConfig{Address: c.Address, NodeKey: c.NodeKey, Coordinator: c.Coordinator, Hello: c.Hello,
					ExpectServerKey: &key, Port: c.Port, DERPMapURL: c.DERPMapURL})
				if err != nil {
					release()
					return nil, err
				}
				return &exclusiveClient{cl, release}, nil
			},
		},
		Link: wireLink(reg, vault, workspace, relays),
	}
	// An offline snapshot is read from the path the operator names with
	// --own-snapshot, after the command tree has judged the path.
	env.SnapshotResolver = func(path string) chainport.UtxoResolver { return &transferfile.File{Path: path} }
}
