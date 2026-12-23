package ports

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// Artefact families of Pfiles that no other file of this package declares:
// BLS keys, minting policies and assets, Catalyst voting keys, Calidus keys.
// The Name of a reference is the operator's name for the owner; for the
// asset record it is `<policy>.<assetname>`, and for a token-registry
// submission file the subject (policy id and hex name).
const (
	// spec: SPO-Pfiles-OUT-016
	BLSVKey Kind = "bls.vkey"
	BLSSKey Kind = "bls.skey"

	// spec: SPO-Pfiles-OUT-031, SPO-Pfiles-OUT-032, SPO-Pfiles-OUT-033, SPO-Pfiles-OUT-034
	PolicyVKey        Kind = "policy.vkey"
	PolicySKey        Kind = "policy.skey"
	PolicyHwsFile     Kind = "policy.hwsfile"
	PolicyScript      Kind = "policy.script"
	PolicyID          Kind = "policy.id"
	AssetFile         Kind = "asset"
	TokenRegistration Kind = "token-registration.json"

	// spec: SPO-Pfiles-OUT-035
	VotingVKey          Kind = "voting.vkey"
	VotingSKey          Kind = "voting.skey"
	VotingHwsFile       Kind = "voting.hwsfile"
	VotingPKey          Kind = "voting.pkey"
	VotingMnemonics     Kind = "voting.mnemonics"
	CatalystQRCode      Kind = "catalyst-qrcode.png"
	VoteRegistration    Kind = "vote-registration.cbor"
	CalidusVKey         Kind = "calidus.vkey"
	CalidusSKey         Kind = "calidus.skey"
	CalidusHwsFile      Kind = "calidus.hwsfile"
	CalidusMnemonics    Kind = "calidus.mnemonics"
	CalidusID           Kind = "calidus.id"
	CalidusRegistration Kind = "calidus-registration.json"

	// UpstreamEncryptedSKey is a signing key kept in upstream's gpg-wrapped
	// form (SPO-Ckey-OUT-001) because no password was given at import. The
	// Name is the stem of the original file (`<pool>.node`, `<wallet>.payment`,
	// `<pool>.kes-003`). It is opaque: no signer reads it. Secret, because the
	// ciphertext protects a signing key only as well as its password does.
	UpstreamEncryptedSKey Kind = "upstream-encrypted.skey"
)

func init() {
	for k, info := range map[Kind]kindInfo{
		BLSVKey: {}, BLSSKey: {secret: true},
		PolicyVKey: {}, PolicySKey: {secret: true}, PolicyHwsFile: {}, PolicyScript: {}, PolicyID: {}, AssetFile: {}, TokenRegistration: {},
		VotingVKey: {}, VotingSKey: {secret: true}, VotingHwsFile: {}, VotingPKey: {}, VotingMnemonics: {secret: true},
		CatalystQRCode: {secret: true}, VoteRegistration: {},
		CalidusVKey: {}, CalidusSKey: {secret: true}, CalidusHwsFile: {}, CalidusMnemonics: {secret: true}, CalidusID: {},
		CalidusRegistration:   {},
		UpstreamEncryptedSKey: {secret: true},
	} {
		kinds[k] = info
	}
}

// SigningKeyRole describes a signing-key kind: the kind of the verification
// key that belongs to it ("" when it has none in the catalogue) and the role
// part of the file stem, used to name an upstream-encrypted record.
type SigningKeyRole struct {
	VKey Kind
	Role string // ".node", ".kes-%03d" for numbered kinds, "" for a plain wallet key
}

// SigningKeyKinds lists every kind whose content is a signing key envelope,
// plain or in upstream's encrypted form (SPO-Pfiles-SEC-001).
func SigningKeyKinds() map[Kind]SigningKeyRole {
	return map[Kind]SigningKeyRole{
		NodeSKey: {NodeVKey, ".node"}, VrfSKey: {VrfVKey, ".vrf"}, KesSKey: {KesVKey, ".kes-%03d"},
		AddrSKey: {AddrVKey, ""}, StakingSKey: {StakingVKey, ".staking"},
		PoolItnSKey: {PoolItnVKey, ".itn"}, DRepSKey: {DRepVKey, ".drep"},
		CCColdSKey: {CCColdVKey, ".cc-cold"}, CCHotSKey: {CCHotVKey, ".cc-hot"},
		BLSSKey: {BLSVKey, ".bls"}, PolicySKey: {PolicyVKey, ".policy"},
		VotingSKey: {VotingVKey, ".voting"}, CalidusSKey: {CalidusVKey, ".calidus"},
	}
}

// IsSigningKey reports whether k is a signing-key kind.
func (k Kind) IsSigningKey() bool { _, ok := SigningKeyKinds()[k]; return ok }

// HardwareFileKinds lists the kinds that are hardware signing files
// (SPO-Pfiles-OUT-004): sensitive, not secret.
func HardwareFileKinds() []Kind {
	return []Kind{NodeHwsFile, AddrHwsFile, StakingHwsFile, DRepHwsFile, CCColdHwsFile, CCHotHwsFile, PolicyHwsFile, VotingHwsFile, CalidusHwsFile}
}

// SourceEntry is one recognised artefact of a directory.
type SourceEntry struct {
	Ref NamedRef
}

// SourceUnknown is a file that is no artefact of the catalogue.
type SourceUnknown struct {
	File   string // base name as it is in the directory
	Reason string
}

// SourceListing is what a lister found.
type SourceListing struct {
	Entries []SourceEntry
	Unknown []SourceUnknown
}

// SourceLister enumerates the artefacts of a name-level store by the naming
// rules of Pfiles. The upstream-layout adapter implements it from its name
// mapping; the label resolver (ports/labels) implements it over a store from
// its records and labels.
type SourceLister interface {
	List(ctx context.Context) (SourceListing, error)
}

// AuditEvent is the record of a dangerous workspace operation. It holds
// counts and names the operator gave, never secret material.
type AuditEvent struct {
	Operation string // "export-workspace"; records of earlier versions also hold "unprotect-key"
	Owners    []string
	// PlaintextKeys and Acknowledged are what earlier versions recorded when
	// they could write keys in clear. This version writes none and always
	// leaves them zero; old records still carry them (SPO-Xcustody-INV-001).
	PlaintextKeys int
	ProtectedKeys int  // signing keys written in upstream's encrypted form
	Protected     bool // a password was used
	Acknowledged  bool

	// The fields below describe a read that rested on one chain source because
	// the operator gave --single-source (Operation "single-source-read").
	Command      string // the command, "spo stake deregister"
	Read         string // what was read, "reward balance and stake deposit"
	Source       string // the one provider the read rested on
	SingleSource bool   // --single-source was given and was needed

	// Detail is a list of "name=value" facts of the operation: the slot ids a
	// rotation removed, the recipient identifier and files of a node export. It
	// holds identifiers and names, never key material.
	Detail []string
}

// WorkspaceAuditor records AuditEvents. The use case records before it
// writes a secret and stops when the record cannot be made.
type WorkspaceAuditor interface {
	Record(ctx context.Context, e AuditEvent) error
}

// IsWorkspaceKind reports whether a kind is part of an upstream workspace
// (Pfiles). This program's own records (party identities, tailcat keys,
// multi-party state, provider tokens) are not, and neither import nor export
// touches them.
func IsWorkspaceKind(k Kind) bool {
	switch k {
	case PartyKeys, PartyIdentity, PartyRecords, PartyReplay, TailcatNodeKey, TailcatPSK, TailcatAddr,
		MultisigCoordinator, MultisigSigner, MultisigOutbox, MultisigEvents, MultisigCollection, MultisigSubmitted, SharedWallet, ProviderToken, CheckpointKey,
		WorkspaceAuditLog, OwnProof, PeerProofs, MailInbox, MailRoutes, MailHolds, MailHeld, MailHeldItem, RetiredRelayList, RetiredRelayAddr:
		return false
	}
	return k.Known()
}

// TakeSecret moves b into guarded memory and wipes b (secret.TryTake), so
// use cases, which may not import the platform layer, can build secrets.
func TakeSecret(b []byte) (*Secret, error) { return secret.TryTake(b) }

// FillSecret returns a guarded buffer of n bytes that fn writes into
// directly (secret.Fill).
func FillSecret(n int, fn func(b []byte) error) (*Secret, error) { return secret.Fill(n, fn) }
