package ports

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
