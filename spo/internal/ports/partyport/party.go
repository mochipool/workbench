package partyport

import (
	"context"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// PartyReader reads the party registry inside a Store View or Update.
// Lookups return ErrNotFound for an unknown party.
type PartyReader interface {
	ByFingerprint(r ports.NamedReader, fp party.Fingerprint) (party.Party, error)
	ByName(r ports.NamedReader, name string) (party.Party, error)
	List(r ports.NamedReader) ([]party.Party, error)
}

// PartyWriter changes the registry inside a Store Update. The rules are the
// root's, party.Registry: a use case loads it, changes it and saves it, in one
// transaction.
type PartyWriter interface {
	// Load returns the whole registry; an empty one when nobody was enrolled.
	Load(r ports.NamedReader) (*party.Registry, error)
	// Save writes it.
	Save(w ports.NamedWriter, g *party.Registry) error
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
	Keep(w ports.NamedWriter, from party.Fingerprint, address string) error
	// Drop forgets it.
	Drop(w ports.NamedWriter, from party.Fingerprint) error
	// Prepare opens and checks, before the transaction, what the acceptance stores.
	Prepare(ctx context.Context, from party.Fingerprint, node party.NodeKey) (PeerMove, error)
}

// PeerMove is one prepared move.
type PeerMove interface {
	Node() party.NodeKey
	// Apply drops how the party was reached and, when a usable address came with the
	// announcement, records the new way. next is its new record in g; the result has
	// a dial key exactly when the party can be reached.
	Apply(w ports.NamedWriter, g *party.Registry, own *party.NodeKey, next party.Party, created time.Time) (party.Party, error)
	// Refused is why an address that came is not used.
	Refused() error
	Close()
}

// ErrReplay: the message id was already accepted (SPO-Xparty-INV-007).
var ErrReplay = party.ErrReplay

// ErrReplayFull: the sender already has as many live replay entries as it may
// (party.MaxReplayPerSender), or the log is full; the message is refused
// rather than accepted unrecorded. Only that sender is refused.
var ErrReplayFull = party.ErrReplayFull

// ReplayLog is the replay log of SPO-Xparty-INV-007. Record takes the Writer
// of the store transaction that applies the message's effect, so the id and
// the effect commit together or not at all: there is no window in which the
// effect happened and a replay is accepted, or the id is recorded and the
// effect lost. Entries are kept until their expiry has passed.
type ReplayLog interface {
	// Seen reports whether id is recorded and not yet expired at now.
	Seen(r ports.NamedReader, id party.MessageID, now time.Time) (bool, error)
	// Record stores id, sent by sender, until expires; ErrReplay if it is
	// already there, ErrReplayFull when the sender is over its quota.
	Record(w ports.NamedWriter, sender party.Fingerprint, id party.MessageID, expires, now time.Time) error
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
	Keys     *ports.Secret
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
	Address *ports.Secret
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
	Keys          *ports.Secret
	Document      []byte
	Identity      party.Identity
	Old           party.Fingerprint
	Statement     []byte
	Announcements []SealedAnnouncement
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
