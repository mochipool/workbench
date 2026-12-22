package ports

import (
	"context"
	"errors"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// TransportKind says how an envelope arrived or leaves. The cold-key rule
// (SPO-Xparty-PRE-004, PRE-006) depends on it. The zero value is unknown, and
// unknown is treated as a network in every cold-key check: a kind that was not
// stated is never taken for the file transport.
type TransportKind uint8

const (
	// ViaUnknown: the kind was not stated. It is a network for the cold-key
	// rule, and is refused where a kind must be stated.
	ViaUnknown TransportKind = iota
	// ViaFile: the envelope was read from or written to a file.
	ViaFile
	// ViaNetwork: the envelope came over a network transport (tailcat).
	ViaNetwork
)

func (k TransportKind) String() string {
	switch k {
	case ViaFile:
		return "file"
	case ViaNetwork:
		return "network"
	}
	return "unknown"
}

// IsFile reports that the kind is the file transport. Everything else, the
// unknown kind included, is a network for the cold-key rule.
func (k TransportKind) IsFile() bool { return k == ViaFile }

// Known reports that the kind was stated.
func (k TransportKind) Known() bool { return k == ViaFile || k == ViaNetwork }

// Transport is a sender together with what kind of transport it is. Only the
// transport adapters make one (filebag.Bag.Transport, tailcat.Server.Transport,
// tailcat.Client.Transport), through the two constructors below: there is no
// constructor that takes a kind, so a call site cannot pick one at run time,
// and a test (ports/transport_callers_test.go) fails when code outside the
// adapters and tests calls them. The zero Transport has no sender and an
// unknown kind.
type Transport struct {
	send EnvelopeSender
	kind TransportKind
}

// FileTransport is a sender that writes files (SPO-Xparty-INV-024).
func FileTransport(s EnvelopeSender) Transport { return Transport{send: s, kind: ViaFile} }

// NetworkTransport is a sender over a network (SPO-Xparty-INV-024).
func NetworkTransport(s EnvelopeSender) Transport { return Transport{send: s, kind: ViaNetwork} }

// Only narrows a transport: an envelope the predicate does not allow gets
// ErrNoRoute and is not sent, so an outbox leaves it queued. The kind and the
// underlying sender are unchanged; a narrowed transport can send less, never
// elsewhere and never as another kind (SPO-Xparty-INV-024).
func (t Transport) Only(allow func(ctx context.Context, to party.Fingerprint, env []byte) (bool, error)) Transport {
	if t.send == nil {
		return t
	}
	return Transport{send: onlySender{to: t.send, allow: allow}, kind: t.kind}
}

type onlySender struct {
	to    EnvelopeSender
	allow func(ctx context.Context, to party.Fingerprint, env []byte) (bool, error)
}

func (o onlySender) Send(ctx context.Context, to party.Fingerprint, env []byte) error {
	ok, err := o.allow(ctx, to, env)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoRoute
	}
	return o.to.Send(ctx, to, env)
}

// Received is one envelope as a transport delivered it, with how it arrived.
// The kind is not a field a caller can set: only FileReceived and
// NetworkReceived, which the adapters call, make one, and Signer.Handle and
// Coordinator.Handle take a Received, so wiring cannot relabel what came over
// a network as a file (SPO-Xparty-INV-024). The bytes are unchecked.
type Received struct {
	Envelope []byte
	via      TransportKind
}

// FileReceived is an envelope read from a file.
func FileReceived(envelope []byte) Received { return Received{Envelope: envelope, via: ViaFile} }

// NetworkReceived is an envelope that came over a network.
func NetworkReceived(envelope []byte) Received { return Received{Envelope: envelope, via: ViaNetwork} }

// Via is how the envelope arrived; ViaUnknown for the zero Received, which is
// a network for the cold-key rule.
func (r Received) Via() TransportKind { return r.via }

// Sender is the envelope sender; nil for the zero Transport.
func (t Transport) Sender() EnvelopeSender { return t.send }

// Kind is the transport's kind.
func (t Transport) Kind() TransportKind { return t.kind }

// Transport errors.
var (
	// ErrEnvelopeSize: the envelope is empty or larger than
	// party.MaxEnvelopeBytes (SPO-Xparty-INV-008).
	ErrEnvelopeSize = errors.New("envelope is empty or larger than the limit")
	// ErrNoRoute: the sender knows no way to reach that party now.
	ErrNoRoute = errors.New("no route to that party")
	// ErrClosed: the transport was closed.
	ErrClosed = errors.New("transport closed")
	// ErrRefusedByTransport: the transport's far end took the envelope's bytes
	// and said it will not hold this envelope, whatever the time: the relay
	// answered refused, too large or bad hash (ADR 0013 decision 5). Unlike
	// ErrNoRoute, trying again with the same bytes will not help soon, so a
	// caller must not treat it as "queue and retry later". Outbox.Flush records
	// it as an event, marks the item refused for that kind of transport (it is
	// offered again after an hour, or when the operator asks, and to a transport
	// of the other kind at once), goes on with the other items and does not
	// return it (SPO-Xparty-INV-040).
	ErrRefusedByTransport = errors.New("the transport refused the envelope")
	// ErrIdentityRefused: the transport refuses THIS device's identity, whatever
	// the envelope. Every other item would get the same answer, so
	// Outbox.Flush tries no further item in that run and returns it, and the
	// caller tells the operator the remedy (SPO-Xpeerlink-OUT-099). No
	// transport of the module answers it today.
	ErrIdentityRefused = errors.New("the transport refuses this device's identity")
)

// EnvelopeSender sends one sealed envelope to a party. It sees ciphertext
// only and holds no application state (SPO-Xparty-SEC-003). A nil error means
// the transport took the envelope, not that the party accepted it, and not that
// the party has it. A reply that is lost on the way is recovered only while the coordinator keeps running its pump and the
// request has not expired: the pump puts the unanswered request again and the
// signer answers it again from its stored response (SPO-Xparty-INV-017). No
// transport reports delivery.
type EnvelopeSender interface {
	Send(ctx context.Context, to party.Fingerprint, envelope []byte) error
}

// EnvelopeReceiver delivers sealed envelopes. Receive blocks until one is
// available or ctx ends, and returns ctx's error then. Delivery order is not
// specified. Delivery is at least once for a receiver that keeps what it
// delivered until it is acknowledged (EnvelopeAcker): an envelope that was
// delivered and not acked may be delivered again, after a restart by the file
// bag (which does not repeat it within one Bag's lifetime). A receiver that is
// not an acker (the tailcat server and client) delivers each frame it read once;
// the same bytes arrive again only when the peer sends them again. The caller
// does not rely on exactly-once: the replay log and the signer's stored response
// make a repeat harmless (SPO-Xparty-INV-007, INV-017). The bytes are
// unchecked: the caller opens them with adapters/envelope, whatever the
// transport said (SPO-Xparty-SEC-002).
type EnvelopeReceiver interface {
	Receive(ctx context.Context) (Received, error)
}

// EnvelopeAcker is an EnvelopeReceiver that keeps what it delivered until the
// caller has handled it: the file bag marks a file read only after Ack, so a
// crash between delivery and handling delivers it again (the replay log makes
// that harmless). Delivery is therefore at least once, never exactly once. Ack marks
// the envelope returned by the last Receive. A failed Ack leaves the envelope
// waiting.
type EnvelopeAcker interface {
	EnvelopeReceiver
	Ack() error
}

// EnvelopeContextAcker is an EnvelopeAcker whose acknowledgement can be bounded
// by the caller's context: Ack() has none, and a peer that does not answer would
// cost the transport's own timeout. Pump uses AckContext when the receiver has it
// (SPO-Xpeerlink-OUT-047).
type EnvelopeContextAcker interface {
	EnvelopeAcker
	AckContext(ctx context.Context) error
}

// PartyReader reads the party registry inside a Store View or Update.
// Lookups return ErrNotFound for an unknown party.
type PartyReader interface {
	ByFingerprint(r NamedReader, fp party.Fingerprint) (party.Party, error)
	ByName(r NamedReader, name string) (party.Party, error)
	List(r NamedReader) ([]party.Party, error)
}

// PartyWriter changes the registry inside a Store Update. The rules are the
// root's, party.Registry: a use case loads it, changes it and saves it, in one
// transaction.
type PartyWriter interface {
	// Load returns the whole registry; an empty one when nobody was enrolled.
	Load(r NamedReader) (*party.Registry, error)
	// Save writes it.
	Save(w NamedWriter, g *party.Registry) error
}

// PartyRegistry is the registry backed by ports.Store records.
type PartyRegistry interface {
	PartyReader
	PartyWriter
}

// PeerMover moves the peer link of a party to the node key that a rotation puts in
// place of its old one (SPO-Xpeerlink-INV-208). The link's records are its own; the
// acceptance of a rotation only says when.
type PeerMover interface {
	// Keep stores the address of an announcement until the operator decides. from is
	// the identity that is replaced; a later address replaces the earlier.
	Keep(w NamedWriter, from party.Fingerprint, address string) error
	// Drop forgets it.
	Drop(w NamedWriter, from party.Fingerprint) error
	// Prepare opens and checks, before the transaction, what the acceptance stores.
	Prepare(ctx context.Context, from party.Fingerprint, node party.NodeKey) (PeerMove, error)
}

// PeerMove is one prepared move.
type PeerMove interface {
	Node() party.NodeKey
	// Apply drops how the party was reached and, when a usable address came with the
	// announcement, records the new way. next is its new record in g; the result has
	// a dial key exactly when the party can be reached.
	Apply(w NamedWriter, g *party.Registry, own *party.NodeKey, next party.Party, created time.Time) (party.Party, error)
	// Refused is why an address that came is not used.
	Refused() error
	Close()
}

// ErrReplay: the message id was already accepted (SPO-Xparty-INV-007).
var ErrReplay = errors.New("message id already accepted")

// ErrReplayFull: the sender already has as many live replay entries as it may
// (party.MaxReplayPerSender), or the log is full; the message is refused
// rather than accepted unrecorded. Only that sender is refused.
var ErrReplayFull = errors.New("replay log is full for that sender")

// ReplayLog is the replay log of SPO-Xparty-INV-007. Record takes the Writer
// of the store transaction that applies the message's effect, so the id and
// the effect commit together or not at all: there is no window in which the
// effect happened and a replay is accepted, or the id is recorded and the
// effect lost. Entries are kept until their expiry has passed.
type ReplayLog interface {
	// Seen reports whether id is recorded and not yet expired at now.
	Seen(r NamedReader, id party.MessageID, now time.Time) (bool, error)
	// Record stores id, sent by sender, until expires; ErrReplay if it is
	// already there, ErrReplayFull when the sender is over its quota.
	Record(w NamedWriter, sender party.Fingerprint, id party.MessageID, expires, now time.Time) error
}

// ---- sealing and opening (SPO-Xparty-OUT-002, PRE-002) ----------------------

// OpenedEnvelope is an envelope that decrypted and passed the first six
// steps of SPO-Xparty-PRE-002. Its body is reachable only through Admit,
// which runs the replay check and the authorisation, so a body cannot be read
// from an envelope that was not admitted.
type OpenedEnvelope interface {
	Sender() party.Party
	Type() party.Type
	ID() party.MessageID
	Created() time.Time
	Expires() time.Time
	// Admit runs step 7 (the message id is not in the replay log: seen) and
	// step 8 (the body decodes and the sender's roles and pools permit it:
	// authorise) and returns the body. It does not record the id: the caller
	// does, in the store transaction of the message's effect (INV-007).
	Admit(seen func(party.MessageID) (bool, error), authorise func(sender party.Party, t party.Type, body party.Body) error) (party.Body, error)
}

// EnvelopeSealer builds envelopes from the local identity. The private
// signing key stays behind it.
type EnvelopeSealer interface {
	// Identity is the local public identity.
	Identity() party.Identity
	// Seal signs and encrypts body from the local identity to the recipient,
	// valid from now to expires, and returns the envelope and its message id.
	Seal(to party.Identity, body party.Body, now, expires time.Time) (envelope []byte, id party.MessageID, err error)
}

// EnvelopeOpener opens envelopes addressed to the local identity.
type EnvelopeOpener interface {
	// Open runs SPO-Xparty-PRE-002 steps 1 to 6 against the lookup of
	// enrolled parties and returns the first refusal.
	Open(envelope []byte, lookup func(party.Fingerprint) (party.Party, bool), now time.Time) (OpenedEnvelope, error)
	// Audit says what a refusal returned by Open or Admit records: the
	// reason and, when the signature verified, the sender
	// (SPO-Xparty-INV-006). known false means the refusal came before the
	// signature step: nothing in it is authenticated.
	Audit(err error) (reason string, sender party.Fingerprint, known bool)
	// IsRefusal tells a refusal of an envelope from a failure of the
	// machinery (a store that could not be read): only a refusal is
	// recorded as an audit event and answered with nothing (INV-006).
	IsRefusal(err error) bool
}

// LocalIdentity is the party's own identity with its private keys in guarded
// memory. Destroy wipes them.
type LocalIdentity interface {
	EnvelopeSealer
	EnvelopeOpener
	// SignCard signs the content of a link card (party.LinkCardMessage).
	SignCard(body []byte) ([64]byte, error)
	// SignDeviceRevoke signs the withdrawal of this device's own wallet proofs up to
	// a unix time (walletproof.DeviceRevokeBytes), and nothing else.
	SignDeviceRevoke(notBefore int64) ([64]byte, error)
	Destroy()
}

// GeneratedIdentity is a new identity: the private keys for PutSecret under
// Ref{"local", PartyKeys}, the signed public document for PartyIdentity.
type GeneratedIdentity struct {
	Keys     *Secret
	Document []byte
	Identity party.Identity
}

// IdentityKit generates, parses and loads party identities.
type IdentityKit interface {
	Generate(label string, node *party.NodeKey, now time.Time) (GeneratedIdentity, error)
	// ParseDocument decodes a public identity document strictly. It does not
	// verify the signature: party.Enroll does (SPO-Xparty-PRE-001).
	ParseDocument(b []byte) (party.Document, error)
	// Local loads the workspace's own identity from the store and vault. The
	// caller destroys it.
	Local(ctx context.Context) (LocalIdentity, error)
	// ParseRotation decodes a rotation statement strictly. It does not verify
	// the signatures: party.Rotation.Verify does (SPO-Xparty-INV-030).
	ParseRotation(b []byte) (party.Rotation, error)
	// Rotate makes the new identity that replaces the workspace's own, the
	// statement signed by both and one announcement per peer sealed by the old
	// identity (SPO-Xparty-IF-008). It stores nothing.
	Rotate(ctx context.Context, req RotateRequest) (GeneratedRotation, error)
}

// RotateRequest is what a rotation needs from the caller: the new label ("" keeps
// the old one), the time, and the parties that get an announcement.
type RotateRequest struct {
	Label string
	// NewNode is the tailcat node key the new identity publishes; nil keeps what
	// the old one has (SPO-Xparty-INV-107). The caller stores its private half in
	// the rotation's transaction.
	NewNode *party.NodeKey
	// Address is where the device listens under NewNode. The announcement carries
	// it to the peers whose link card is here, sealed to each; nil tells nobody.
	Address *Secret
	Peers   []party.Party
	Now     time.Time
}

// SealedAnnouncement is a Rotation envelope sealed to one peer.
type SealedAnnouncement struct {
	To       party.Fingerprint
	ID       party.MessageID
	Envelope []byte
	Expires  time.Time
}

// GeneratedRotation is the result of IdentityKit.Rotate: the private keys of
// the new identity (for PutSecret under Ref{"local", PartyKeys}, replacing the
// old ones in the same transaction), its signed document, the statement, and
// the announcements.
type GeneratedRotation struct {
	Keys          *Secret
	Document      []byte
	Identity      party.Identity
	Old           party.Fingerprint
	Statement     []byte
	Announcements []SealedAnnouncement
}

// Multi-party records. All are one JSON blob each, so a change commits
// atomically with the replay entry of the message that caused it.
const (
	// MultisigCoordinator is the coordinator's view of the collections it
	// asked others to sign: per collection and slot, the request last sent.
	MultisigCoordinator Kind = "multisig.coordinator"
	// MultisigSigner is the signer's inbox: every admitted request, its
	// decision and the response it gave (SPO-Xparty-INV-017).
	MultisigSigner Kind = "multisig.signer"
	// MultisigOutbox holds the sealed envelopes not yet handed to a
	// transport (SPO-Xparty-SEC-003).
	MultisigOutbox Kind = "multisig.outbox"
	// MultisigEvents is the log of audit events of OUT-004 and INV-006.
	MultisigEvents Kind = "multisig.events"
	// MultisigSubmitted holds, per pool, the id of the registration transaction
	// `spo pool register` last submitted (hex text). The coordinator tells a
	// submitted collection from a discarded one by it (SPO-Xparty-INV-035).
	MultisigSubmitted Kind = "multisig.submitted"
	// MultisigCollection holds a witness collection of a transaction that is
	// not a pool registration (the pool's own is in its descriptor).
	MultisigCollection Kind = "multisig.collection"
	// SharedWallet holds the members of an address that several keys spend from
	// (domain/sharedwallet): names and public keys.
	SharedWallet Kind = "shared.wallet"
)

// OwnProof is this device's own wallet proof (ADR 0014 decision 3): its binding
// to a wallet key and a prepared request of an external wallet. One JSON record,
// so a change commits atomically. Nothing secret is in it.
const OwnProof Kind = "relay.own"

// PeerProofs is the fresh wallet proofs of this workspace and its peers
// (SPO-Xparty-INV-101): the challenges asked and received, and the answers that
// verified. It holds no secret; a workspace of an earlier version has none.
const PeerProofs Kind = "party.proofs"

// The mail records (spec/extensions/Xmail.md). MailInbox is what arrived, with
// the text of the notes; MailRoutes is when each peer was last connected. The
// outbox is MultisigOutbox. Nothing secret by its kind: the sealed store keeps
// every record encrypted.
const (
	MailInbox  Kind = "mail.inbox"
	MailRoutes Kind = "mail.routes"
	// The records of a holder peer (ADR 0017). MailHolds is who may hold whose
	// mail and what the peers last said of it; MailHeld lists what this device
	// holds for others, and MailHeldItem is one sealed envelope of that list.
	MailHolds    Kind = "mail.holds"
	MailHeld     Kind = "mail.held"
	MailHeldItem Kind = "mail.held.item"
)

// The kinds of the relay client that ADR 0016 removed: the list of relays and
// the address of one relay (a secret: it holds a pre-shared key). A workspace
// written by an earlier version may hold them, so they stay known: the store
// opens, lists, verifies and exports their records as they are. No
// command reads or writes one (SPO-Xparty-INV-043); "store purge-retired"
// lists and deletes them (SPO-Xparty-IF-103).
const (
	RetiredRelayList Kind = "relay.list"
	RetiredRelayAddr Kind = "relay.addr"
)

// Retired reports whether k is a kind of a removed feature.
func (k Kind) Retired() bool { return k == RetiredRelayList || k == RetiredRelayAddr }

func init() {
	for _, k := range []Kind{MultisigCoordinator, MultisigSigner, MultisigOutbox, MultisigEvents, MultisigCollection, MultisigSubmitted, SharedWallet, OwnProof, PeerProofs, MailInbox, MailRoutes, MailHolds, MailHeld, MailHeldItem, RetiredRelayList} {
		kinds[k] = kindInfo{}
	}
	kinds[RetiredRelayAddr] = kindInfo{secret: true}
}

// ApprovalGate asks the operator to authenticate again before a key signs
// (SPO-Xparty-INV-016): the wiring prompts for the store passphrase for the
// pool cold, payment and owner stake roles. Signer.Approve calls it with the
// key about to sign and the hash of the body that was reviewed, and signs only
// when it returns nil. There is no default: a Signer with no gate refuses
// to approve.
type ApprovalGate interface {
	Reauthenticate(ctx context.Context, key custody.KeyRef, bodyHash [32]byte) error
}

// WALCheckpointer is an optional capability of a Store whose files keep earlier
// versions of a record after a commit (a write-ahead log): CheckpointWAL folds
// the log into the database file and truncates it, so a record that a
// transaction replaced does not linger in the log. A rotation of the party
// identity calls it after its transaction; a store that has no such log does not
// implement it. It is best-effort: an error is reported to the operator and does
// not undo the commit.
type WALCheckpointer interface {
	CheckpointWAL(ctx context.Context) error
}
