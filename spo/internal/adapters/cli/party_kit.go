package cli

import (
	"context"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/mailport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// PartyKit is the multi-party stack as the composition root builds it
// (spec/extensions/Xparty.md, ADR 0005): the envelope kit, the registry, the
// replay log, the file transport and the tailcat transport. This package
// imports none of the adapters; cmd/spo supplies them.
type PartyKit struct {
	Kit      partyport.IdentityKit
	Registry partyport.PartyRegistry
	// SetProof replaces or clears the wallet proof recorded for a party
	// (partystore.Registry.SetProof).
	SetProof func(w ports.NamedWriter, name string, r *party.WalletProof) (party.Party, error)
	Replay   partyport.ReplayLog
	// Outboxes is the repository of the outbox.
	Outboxes mailport.Outboxes
	// Signing is the use case that signs this device's wallet proofs, built over
	// this workspace's vault and the attached device with the clock and the role-history source given
	// (ADR 0014 decision 3). Nil refuses to sign with a stored key.
	Signing func(clock ports.Clock, history func(context.Context, identity.Ref) (custody.RoleHistory, bool, error)) proofsign.Service
	// KeyOnDevice reports that a wallet key is on a hardware device: what a proof
	// signed with it says of itself. Nil states nothing.
	KeyOnDevice func(ctx context.Context, key proofkey.WalletKey) (bool, error)
	// Addresses is the ledger's address inspector, always: a signer's
	// classification of inputs and outputs by credential depends on it. It is
	// NOT taken from Env.AddressInspector, so a build that leaves the
	// environment's inspector out cannot turn the signer's off. Nil makes
	// every signer command refuse with a configuration error (ADR 0005,
	// obligation 1).
	Addresses chainport.AddressInspector

	// OpenInbox opens the file transport on an INBOX directory: the adapter
	// refuses a directory that is a link, not owned by the operator or
	// writable by anyone else (obligation 5). OpenOutput opens a directory
	// that is only written to (an export target).
	OpenInbox  func(dir string) (FileBag, error)
	OpenOutput func(dir string) (FileBag, error)

	// CheckAncestors refuses a path with a directory above it that others can
	// replace (filebag.CheckAncestors): the same rule as for an inbox, applied
	// to an --own-snapshot file. Nil refuses every snapshot.
	CheckAncestors func(path string) error

	Tailcat TailcatOps
	Link    LinkOps
}

// BagRejection is a file the file transport refused to deliver.
type BagRejection struct{ Name, Reason string }

// FileBag is the file transport on one directory.
type FileBag interface {
	envelopeport.EnvelopeAcker
	// Transport is the bag as the sending side of multisig; its kind is a file.
	Transport() envelopeport.Transport
	Write(name string, envelope []byte) error
	// SetNamer gives the files of Send the spec's names.
	SetNamer(func(envelope []byte) string)
	SetPoll(time.Duration)
	Rejected() []BagRejection
	Close() error
}

// TailcatOps builds the tailcat transport.
type TailcatOps struct {
	NewNodeKey func() (*secret.Buffer, error)
	NodePublic func(*secret.Buffer) (party.NodeKey, error)
	NewServer  func(TailcatServerConfig) (TailcatServer, error)
	NewClient  func(TailcatClientConfig) (TailcatClient, error)
}

// TailcatServerConfig is what a coordinator's server needs. The server takes
// ownership of the key buffers.
type TailcatServerConfig struct {
	NodeKey, PSK *secret.Buffer
	Allowed      []party.NodeKey
	Admit        func(envelope []byte, peer party.NodeKey) (party.Fingerprint, error)
	Fault        func(error) // what the operator should know of a peer that cannot connect
	Port         uint16
	DERPMapURL   string
}

// TailcatServer is the coordinator side (tailcat.Server).
type TailcatServer interface {
	envelopeport.EnvelopeSender
	envelopeport.EnvelopeReceiver
	Transport() envelopeport.Transport
	Start(ctx context.Context) error
	Address() (*secret.Buffer, error)
	Keys() (nodeKey, psk *secret.Buffer)
	Allow(party.NodeKey)
	Revoke(party.NodeKey)
	Peers() []party.Fingerprint
	Close() error
}

// TailcatClientConfig is what a signer's client needs. The client takes
// ownership of the buffers.
type TailcatClientConfig struct {
	Address         *secret.Buffer
	NodeKey         *secret.Buffer
	Coordinator     party.Fingerprint
	Hello           func(ctx context.Context) ([]byte, error)
	ExpectServerKey party.NodeKey
	Port            uint16
	DERPMapURL      string
}

// TailcatClient is the signer side (tailcat.Client).
type TailcatClient interface {
	envelopeport.EnvelopeReceiver
	Transport() envelopeport.Transport
	Connect(ctx context.Context) error
	Disconnect()
	Close() error
}

// liveServers are the tailcat servers running in this process, so that
// revoking a party (here, or from a screen of the same process) closes its
// live connections and stops serving its node key at once. A server started in
// another process notices the change when it next reads the registry.
var live struct {
	mu    sync.Mutex
	s     map[TailcatServer]struct{}
	links map[*peerport.Link]struct{} // by address: a Link may not be comparable
}

// registerLink notes a running peer link, for refreshLinks.
func registerLink(l peerport.Link) (unregister func()) {
	live.mu.Lock()
	if live.links == nil {
		live.links = map[*peerport.Link]struct{}{}
	}
	live.links[&l] = struct{}{}
	live.mu.Unlock()
	return func() { live.mu.Lock(); delete(live.links, &l); live.mu.Unlock() }
}

// refreshLinks makes the peer links of this process read the registry now, after
// a change of it was committed: when it returns, the connections of a revoked
// party are closed. A link of another process reads it within seconds by itself.
func refreshLinks(ctx context.Context) {
	live.mu.Lock()
	var ls []peerport.Link
	for l := range live.links {
		ls = append(ls, *l)
	}
	live.mu.Unlock()
	for _, l := range ls {
		_ = l.Refresh(ctx) // it reports its own faults, and tries again by itself
	}
}

func registerLive(s TailcatServer) (unregister func()) {
	live.mu.Lock()
	if live.s == nil {
		live.s = map[TailcatServer]struct{}{}
	}
	live.s[s] = struct{}{}
	live.mu.Unlock()
	return func() { live.mu.Lock(); delete(live.s, s); live.mu.Unlock() }
}

// revokeLive stops serving a party's node key on every server of this process
// (tailcat.Server.Revoke).
func revokeLive(p party.Party) {
	if p.Identity.Node == nil {
		return
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	for s := range live.s {
		s.Revoke(*p.Identity.Node)
	}
}

// allowLive adds an enrolled node key to every server of this process.
func allowLive(p party.Party) {
	if p.Identity.Node == nil || !p.Active() || !(p.HasRole(party.RoleSigner) || p.HasRole(party.RoleMachine)) {
		return
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	for s := range live.s {
		s.Allow(*p.Identity.Node)
	}
}
