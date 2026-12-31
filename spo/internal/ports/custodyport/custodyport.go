// Package custodyport is what the use cases of Custody ask of the sealed workspace file:
// to make, open, verify, copy and restore it, and to change the slots that open it. A
// store implements the optional interfaces it can serve.
//
// Who destroys a secret: a buffer that is an argument stays the caller's; one that a
// method or a callback returns is the receiver's.
package custodyport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/factorport"
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
)

// ErrOutcomeUnknown: a write may or may not have been stored (the sealed store
// could not read the file back after a failed COMMIT).
var ErrOutcomeUnknown = errors.New("the outcome of the write is unknown")

// SealedOps are the operations on the sealed workspace file.
type SealedOps struct {
	// Init creates the file and returns the recovery key text, shown once.
	Init func(path string, passphrase *secret.Buffer) (recovery *secret.Buffer, err error)
	Open func(path string, passphrase *secret.Buffer, o OpenOptions) (SealedStore, error)
	// OpenRecovery unlocks with the printed recovery key (grouped text).
	OpenRecovery func(path string, recovery *secret.Buffer, o OpenOptions) (SealedStore, error)
	// VerifyFile verifies a workspace or backup file read-only.
	VerifyFile func(path string, passphrase *secret.Buffer) (VerifyReport, error)
	// VerifyFileDeep is VerifyFile that also decrypts every record (store
	// verify --deep). Nil where it is not available.
	VerifyFileDeep func(path string, passphrase *secret.Buffer) (VerifyReport, error)
	Restore        func(backup, dest string, passphrase *secret.Buffer, o RestoreOptions) error
	// RestoreFactors restores a backup of a workspace that unlocks through FIDO2
	// factors, verifying it through them. Nil where it is not available.
	RestoreFactors func(backup, dest string, in FactorOpen, o RestoreOptions) error
	// Migrate converts a workspace file of the old format (records keyed by name)
	// to the current one (ADR 0010 decision 4). Nil where it is not available.
	Migrate func(path string, passphrase *secret.Buffer, o MigrateOptions) (MigrateReport, error)
	// Describe reads the policy and the slots of the file without any key. Nil
	// where it is not available (the command then asks for a passphrase).
	Describe func(path string) (WorkspaceInfo, error)
	// InspectHead reads the workspace id and the chain head of a backup or
	// workspace file without any key (what a backup says about itself). Nil
	// where it is not available.
	InspectHead func(path string) (id []byte, h Head, err error)
	// Contains reports whether the audit chain in the file has the head h; it
	// verifies nothing. Nil where it is not available.
	Contains func(path string, h Head) (bool, error)
	// InspectFacts reads, without any key, what a checkpoint statement names about
	// a backup or workspace file: workspace id, head and slot-table hash. Nil where
	// it is not available.
	InspectFacts func(path string) (BackupFacts, error)
	// OpenFactors unlocks through a fido2-hmac or composite slot.
	OpenFactors func(path string, in FactorOpen, o OpenOptions) (SealedStore, error)
	// VerifyFileFactors verifies a workspace or backup file read-only, unlocking
	// through its FIDO2 slots (a hardware workspace has no passphrase). deep also
	// decrypts every record.
	VerifyFileFactors func(path string, in FactorOpen, deep bool) (VerifyReport, error)
}

// OpenOptions are the choices of opening a sealed workspace.
type OpenOptions struct {
	// AcceptRollback opens a workspace older than its recorded head and
	// records the file's own state as the new head.
	AcceptRollback bool
}

// RestoreOptions are the choices of a restore.
type RestoreOptions struct {
	// ExpectedSHA256, when set, is checked on the restore's own private copy of
	// the backup before anything else is done with it.
	ExpectedSHA256 []byte
	// AcceptLowerCounters lets a restore of an older backup go on although the
	// counters of the workspace it replaces cannot be read.
	AcceptLowerCounters bool
	// Report, when set, is filled in with what the counter rule did.
	Report              *RestoreReport
	Overwrite           bool
	AllowOlder          bool
	AllowOtherWorkspace bool
	// AllowWeakerPolicy and CurrentRecovery: a backup whose unlock policy is
	// weaker than the workspace's replaces it only when both are given.
	AllowWeakerPolicy bool
	CurrentRecovery   *FactorOpen
}

// RestoreReport says what a restore did about the counter rule.
type RestoreReport struct {
	// CheckpointKeyHash is the hash of the restored file's checkpoint key ("" when
	// it has none); CheckpointKeyCarried says the replaced workspace's key was
	// carried into it; CheckpointKeyReplaced is the hash of the replaced
	// workspace's key when the backup holds a different one (the backup's is kept).
	CheckpointKeyHash     []byte
	CheckpointKeyCarried  bool
	CheckpointKeyReplaced []byte
	Carried               []CarriedCounter
	LowerAccepted         bool
	// HeadAhead: the replaced workspace's head file was ahead of its file; the
	// counters in the file were carried as a floor.
	HeadAhead bool
}

// CarriedCounter is one counter carried forward from the replaced workspace.
type CarriedCounter struct {
	Pool, Kind, Live, Backup string
}

// Head is the end of a workspace's audit chain.
type Head struct {
	Seq uint64
	MAC []byte
}

// VerifyReport is what a verification found besides pass or fail.
type VerifyReport struct {
	Head    Head
	Notices []string
}

// PayloadVerifier is the optional interface of a SealedStore that decrypts every
// record it holds, a cold-role record only as far as the workspace key goes
// (`store verify --deep`).
type PayloadVerifier interface {
	VerifyPayloads(ctx context.Context) error
}

// BackupFacts is what a file says about itself without a key.
type BackupFacts struct {
	WorkspaceID []byte
	Head        Head
	SlotTable   []byte
}

// CheckpointFacts is the optional interface of a SealedStore that lists the
// credential ids of its daily slots (the checkpoint key may not be one).
type CheckpointFacts interface {
	DailyCredentialIDs(ctx context.Context) ([][]byte, error)
}

// WorkspaceInfo is the policy and the slot table of a workspace file.
type WorkspaceInfo struct {
	Policy string // standard, hardware or strict
	Slots  []Slot
	// ID, Records and AuditRows are what the file shows without a key: its
	// workspace id and the number of records and audit rows it holds.
	ID        []byte
	Records   int
	AuditRows int
}

// FactorOpen is what a command can present of the factors a slot asks for. A
// nil callback means the command cannot present that factor. Passphrase and
// Recovery return text as typed (the recovery key as printed).
type FactorOpen struct {
	Source     factorport.FactorSource
	Device     string
	PIN        func(ctx context.Context) (*secret.Buffer, error)
	Passphrase func(ctx context.Context) (*secret.Buffer, error)
	Recovery   func(ctx context.Context) (*secret.Buffer, error)
	Notify     func(msg string)
	// Backend returns the client of the Vault or KMS backend a slot names; nil
	// when the command does not present a backend factor (--unlock backend).
	Backend func(ctx context.Context, ref wrapport.BackendRef) (wrapport.KeyWrapBackend, error)
	// BackendCheck compares the reference a slot claims with [vault] or [kms] of
	// config.toml, with no credential and no call; the store runs it before it asks
	// for any factor of the slot.
	BackendCheck func(ref wrapport.BackendRef) error
}

// AddBackendRequest is `workspace slot add-backend`: the backend client and the
// other factor of the composite (a new passphrase, or a new FIDO2 credential on
// the authenticator of FIDO2).
type AddBackendRequest struct {
	Client     wrapport.KeyWrapBackend
	Passphrase *secret.Buffer // the composite's own passphrase, when With is passphrase
	FIDO2      *FactorOpen    // the authenticator to enrol, when With is fido2
}

// BackendSlotAdmin is the optional interface of a SealedStore that can add a
// composite slot with a Vault or KMS factor.
type BackendSlotAdmin interface {
	AddBackendSlot(ctx context.Context, req AddBackendRequest) (id []byte, err error)
}

// RotateRequest is the table a rotation writes. Policy standard: Passphrase is
// the new passphrase and the table is that passphrase and a recovery key.
// hardware: Daily is the authenticator of the fido2-hmac slot and Recovery the
// second authenticator of the recovery composite. strict: Daily only.
type RotateRequest struct {
	// YesRemove are the slot ids (hex) the operator confirmed removing; the store
	// re-checks them against the table inside its transaction (strict rotations).
	YesRemove  []string
	Policy     string
	Passphrase *secret.Buffer
	// ColdPassphrase presents the sub-key passphrase of the new table (standard);
	// under hardware and strict the new daily authenticator (Daily) presents it.
	ColdPassphrase func(ctx context.Context, create bool) (*secret.Buffer, error)
	Daily          FactorOpen
	Recovery       FactorOpen
	// CurrentRecovery presents the workspace's current recovery credential: the
	// recovery key (Recovery returns the printed text) and, under hardware, the
	// recovery composite's second authenticator (Source, Device, PIN). ADR 0011
	// decision 6: the recovery path changes only in a rotation that presents it.
	// A strict workspace has none.
	CurrentRecovery FactorOpen
	// KeepCopy is the path of an explicit copy of the file made before the
	// rotation; it still opens with the old credentials (workspace rotate
	// --keep-copy). Empty makes no copy.
	KeepCopy string
	// LeaveUnreachable names the cold-role records (kind/label) the rotation may
	// leave under their old cold factor (--leave-unreachable); without it a record
	// that cannot be re-established refuses the rotation.
	LeaveUnreachable []string
}

// RemoveSlotRequest is `workspace slot remove`: the slot, what presents the
// factors of the slots that stay (Daily: the daily authenticator and, as
// Passphrase, the passphrase of a passphrase slot), and the current recovery
// credential.
type RemoveSlotRequest struct {
	ID              []byte
	Daily           FactorOpen
	CurrentRecovery FactorOpen
	KeepCopy        string
}

// RecoveryAdmin is the optional interface of a SealedStore that checks the
// current recovery key before the recovery path changes (a rekey).
type RecoveryAdmin interface {
	// PresentRecovery checks the recovery key (as printed) against the workspace.
	PresentRecovery(ctx context.Context, in FactorOpen) error
	// ChangePassphraseKeepRecovery changes the passphrase and keeps the recovery
	// key presented (no new recovery key is made).
	ChangePassphraseKeepRecovery(ctx context.Context, newPassphrase, recoveryText *secret.Buffer) error
}

// FactorReauth is the optional interface of a SealedStore that can ask for a
// fresh presentation of a factor of the slot it unlocked through (the approval
// gate of a factor session).
type FactorReauth interface {
	Reauthenticate(ctx context.Context, in FactorOpen) error
}

// SlotAdmin is the optional interface of a SealedStore that can change its slot
// table (ADR 0011).
type SlotAdmin interface {
	Policy(ctx context.Context) (string, error)
	// AddFIDO2Slot enrols the authenticator named by in and adds a fido2-hmac slot.
	AddFIDO2Slot(ctx context.Context, in FactorOpen) (id []byte, err error)
	// Rotate writes the table of req and returns the new recovery key (nil under
	// strict) and the path of the explicit copy when req.KeepCopy asked for one.
	Rotate(ctx context.Context, req RotateRequest) (recovery *secret.Buffer, backup string, err error)
	// RemoveSlot removes a slot by a rotation that re-creates the others, and
	// returns the new recovery key when a recovery slot or composite stays.
	RemoveSlot(ctx context.Context, req RemoveSlotRequest) (recovery *secret.Buffer, backup string, err error)
}

// MigrateOptions are the operator's choices for `workspace migrate`.
type MigrateOptions struct {
	// Quarantine names the pools to proceed with although their descriptor does
	// not resolve to keys or their records collide.
	Quarantine []string
	// Cold presents the sub-key factor the migration seals cold-role keys under.
	Cold ColdOpen
}

// MigrateReport says what a migration did.
type MigrateReport struct {
	Backup string
	// Backup3 is the copy made before the conversion to store format 3, when the
	// migration ran both steps; Format3Only says the workspace was already in
	// format 2 and Backup is that copy.
	Backup3     string
	Format3Only bool
	Records     int
	Merged      int
	Added       int
	Owners      int
	Rewritten   []string
	Quarantined []string
	Unassigned  []string
	// ColdNoWrap is the number of cold-role records the migration sealed with no
	// recovery wrap.
	ColdNoWrap int
}

// Slot describes a key slot. Nothing in it is secret.
type Slot struct {
	Legacy  bool
	Factors []string
	// Touch is parallel to Factors: for a FIDO2 factor the stored result of the
	// enrolment touch probe as a phrase ("touch not enforced"), else "".
	Touch []string
	// Backend is parallel to Factors: for a Vault or KMS factor its public
	// reference (kind, address, namespace, key), else "". BackendRef is parallel
	// too: the reference itself (zero for another factor), from which slot list
	// shows the fingerprint with config.toml's client settings (SPO-Xunlock-OUT-023).
	Backend    []string
	BackendRef []wrapport.BackendRef
	ID         []byte
	Kind       string // "passphrase" or "recovery"
	Detail     string // key-derivation parameters of a passphrase slot
}

// SealedStore is an unlocked sealed workspace.
type SealedStore interface {
	// The sealed workspace is the anchor-level store (ADR 0010): the commands
	// reach it by name through labels.Named, and the signers reach its keys
	// through ports.Vault and the key index.
	ports.Store
	ports.Vault
	VerifyDetailed(ctx context.Context) (VerifyReport, error)
	BackupWithHead(ctx context.Context, dest string) (Head, error)
	Slots(ctx context.Context) ([]Slot, error)
	// ChangePassphraseRekey replaces the passphrase and the master key and
	// returns the NEW recovery key; every earlier recovery key is revoked.
	ChangePassphraseRekey(ctx context.Context, newPassphrase *secret.Buffer) (*secret.Buffer, error)
	// RekeyKeepPassphrase replaces the master key, keeping the given current
	// passphrase, and returns the NEW recovery key; earlier ones are revoked.
	RekeyKeepPassphrase(ctx context.Context, current *secret.Buffer) (*secret.Buffer, error)
	// Notices are non-fatal messages from opening.
	Notices() []string
	Head() Head
	Close() error
}

// ColdOpen is what a command can present of the cold sub-key factor.
type ColdOpen struct {
	// Passphrase asks for the sub-key passphrase (standard). create is true when a
	// sub-key is being made: it is asked twice, and not accepted when it opens a
	// passphrase slot.
	Passphrase func(ctx context.Context, create bool) (*secret.Buffer, error)
	// Factors presents the authenticator (hardware, strict): the daily one, with
	// the PIN of this command.
	Factors *FactorOpen
	// LeaveUnreachable names the cold-role records (kind/label) a recovery may leave
	// under their old cold factor (--leave-unreachable).
	LeaveUnreachable []string
}

// ColdFactors is the optional interface of a SealedStore that takes the cold
// sub-key factor: the store asks it at the moment a cold-role record needs it.
type ColdFactors interface {
	SetColdSource(c ColdOpen)
}

// RecoveryDiscarder is the optional interface of a SealedStore that can drop a
// recovery presentation that was not used.
type RecoveryDiscarder interface{ DiscardRecovery() }

// ColdRecoverer is the optional interface of a SealedStore whose recovery rekey
// (`store recover`) also re-establishes the cold-role records under a new cold
// factor.
type ColdRecoverer interface {
	ChangePassphraseRekeyCold(ctx context.Context, newPassphrase *secret.Buffer, cold ColdOpen) (*secret.Buffer, error)
}

// ColdWrapCounter is the optional interface of a SealedStore that counts its
// cold-role records and those with no recovery wrap (readable with the workspace
// key: the wrap is authenticated by the outer layer).
type ColdWrapCounter interface {
	ColdWithoutWrap(ctx context.Context) (cold, without int, err error)
}

// ColdProblemLister is the optional interface of a SealedStore that names the
// cold-role records the workspace key alone shows to be out of step with the
// workspace (header kind against policy, credential of no current daily slot, a
// record a rotation or recovery left under its old cold factor). Each line is
// "kind/label: why".
type ColdProblemLister interface {
	ColdProblems(ctx context.Context) ([]string, error)
}

// ColdVerifier is the optional interface of a SealedStore that can open its
// cold-role payloads with the factor, read-only.
type ColdVerifier interface {
	VerifyColdPayloads(ctx context.Context) (int, error)
}
