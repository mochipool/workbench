package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/backupsink"
	"github.com/mochipool/workbench/spo/internal/app/layoutexport"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Deps is what the composition root hands to the command tree. Everything
// that touches a file format, a database or the network is a function here:
// this package imports no other adapter.
type Deps struct {
	// Relay runs a group's own relay, which has no workspace.
	Relay RelayOps
	// State finds where the sealed state is (state.go).
	State   StateOps
	Version string
	// Commit and BuildTags are what the build stamped into the binary, for
	// spo version; empty when the build did not say.
	Commit, BuildTags string
	Release           string
	Toolchain         ports.Toolchain
	Tools             []ports.ToolName
	// NoManifest: the operator named no tool manifest, so the external tools are
	// absent on purpose and nothing is wrong with the ones named.
	NoManifest bool
	Out        io.Writer
	Err        io.Writer

	// Terminal prompts the operator. Nil means stdin (fd 0), prompting on Err.
	Terminal Terminal

	Config ConfigOps
	// ParametersFile reads a copy of the light-mode parameters document that
	// the operator fetched (`offline new --parameters`), with the checks of the
	// fetched one. Nil where the binary cannot.
	ParametersFile func(preset NetworkPreset, path string) (ports.ProtocolParametersReader, error)
	// OpenSink builds a backup sink from its URL (s3://bucket/prefix or
	// dir:/absolute/path). It makes no network call. Nil where the binary has no sink.
	OpenSink func(ctx context.Context, url string) (backupsink.Sink, error)
	// OpenScratch gives private scratch space in a directory (the workspace
	// directory): temporary and partial files of a sink transfer. Nil where the
	// binary has no sink.
	OpenScratch func(dir string) (ports.Scratch, error)
	// OpenLayoutDir opens (and creates, when absent) the directory a sealed layout
	// is exported to, for the workspace whose file is workspaceFile: the object
	// ports, the single-writer lock and the pin file (ADR 0012 stage 3). It
	// refuses a directory that is the workspace directory or inside it and one
	// whose permissions are loose. Nil where it is not available.
	OpenLayoutDir func(dir, workspaceFile string) (layoutexport.Dir, error)
	// LayoutRead reads a sealed layout back: `store verify --layout` and `store
	// convert --from-layout`. Nil where it is not available.
	LayoutRead LayoutReadOps
	// Factors is the FIDO2 factor source (ADR 0011). Nil where the binary cannot
	// reach one: a command that needs a factor then fails before any prompt.
	Factors ports.FactorSource
	// Signer is the FIDO2 signing capability of the checkpoint key (ADR 0012
	// stage 2). Nil means Factors is asked for it (the libfido2 source has both).
	Signer ports.SignatureFactor
	// KeyWrap builds the client of a Vault or KMS backend (ADR 0011 decision 5)
	// for the reference a slot stores (or [vault]/[kms] names, when a slot is
	// added), with the client-side settings of spo.toml (either may be nil). Nil
	// where the binary has no backend client: a command that needs one fails
	// before any prompt.
	KeyWrap func(ref ports.BackendRef, vault *VaultConfig, kms *KMSConfig) (ports.KeyWrapBackend, error)
	// NodeAddressWarning returns the warning to print for a node address that
	// is plain TCP to a non-loopback host, "" otherwise. Nil: no warning.
	NodeAddressWarning func(address string) string
	Sealed             SealedOps
	// Shared is the workspace that is open in this program, for a driver that runs
	// several commands over it (shared.go). Nil on the command line.
	Shared *Shared
	// OpenUpstream opens a directory in the upstream scripts' file layout as
	// a WORKSPACE, with signing keys unsealed (--upstream-layout). The release
	// binary leaves it nil and has no such flag: it must be unable to write a
	// signing key in clear (SPO-Xcustody-INV-001). Only a build with the
	// `plainlayout` tag, and tests, set it, with spo/test/plainstore.
	OpenUpstream func(dir string) (ports.Store, error)

	// OpenUpstreamSource opens an upstream-layout directory to be read as the
	// source of a workspace import. The source is read only by type.
	OpenUpstreamSource func(dir string) (UpstreamSource, error)

	// OpenExportDir opens the destination of `workspace export`: a store that
	// accepts non-secret files and signing keys in upstream's encrypted form,
	// and refuses every other secret.
	OpenExportDir func(dir string) (ports.NamedStore, error)

	// WorkspaceAuditor makes the recorder of dangerous workspace operations
	// (export) over a store; reason is the operator's, kept with each event.
	// dir is the workspace directory: a store with no place for the log keeps
	// it in a file there.
	WorkspaceAuditor func(dir string, store ports.NamedStore, reason string) ports.WorkspaceAuditor

	// HotSealer and HotDeriver are the age sealer and the KES and VRF
	// verification-key deriver of `node export` (ADR 0011 decision 2). Nil: the
	// command is unavailable. Neither can write a file.
	HotSealer  ports.HotSealer
	HotDeriver ports.HotVKeyDeriver

	// Wire builds the Env a command runs in, from the open store (nil to
	// only inspect what the configuration yields) and the options. It
	// constructs; it does not touch the network. Adding a command never
	// needs a change here.
	Wire func(store ports.Store, o WireOptions) (*Env, error)

	// MapError turns the typed errors an adapter declares (this package
	// imports none) into what the operator should do next, with Explain. It
	// returns an error it does not know unchanged. Nil maps nothing.
	MapError func(error) error

	// Genesis returns the genesis files the release set bundles for a
	// network, or ok=false when the binary has no manifest or no entry: the
	// wiring then uses the values that are built in.
	Genesis func(network string) (shelley, byron string, ok bool)

	// Sleep and Now drive the pauses and the timeout of --wait; nil is the
	// real clock. A test passes a fake so no test sleeps.
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time
}

// UpstreamSource is an upstream-layout directory opened for an import.
type UpstreamSource interface {
	ports.NamedReadStore
	ports.NamedVault
	ports.SourceLister
	ports.SourceTree
}

// TUIConfig mirrors the [tui] section.
type TUIConfig struct {
	IdleLock      *int
	LockedSession string
}

// WorkspaceConfig mirrors spo.toml (see adapters/config).
type WorkspaceConfig struct {
	Network string
	Mode    string
	TUI     *TUIConfig   // nil: the defaults
	Koios   *KoiosConfig // nil: no Koios provider configured
	// Ogmios is the optional [ogmios] section: a second provider kind.
	Ogmios *OgmiosConfig
	// RemovedProvider: LoadMigrating dropped the settings of a provider this
	// program no longer has.
	RemovedProvider bool
	// Node is the optional [node] section: a node socket (node-to-client).
	Node *NodeConfig
	// Order is [provider] order, the operator's order of preference among the
	// configured providers (empty: the default order node, koios, ogmios).
	Order []string
	// SameHostOK is [provider] same_host_ok (see Env.SameHostOK).
	SameHostOK bool
	// Hardware is the optional [hardware] section; nil keeps every default.
	Hardware *HardwareConfig
	// Handles is the optional [handles] section; nil keeps the network's API.
	Handles *HandlesConfig
	// IPFS is nil when the file has no [ipfs] section.
	IPFS *IPFSConfig
	// Party and Tailcat are the optional [party] and [tailcat] sections.
	Party   *PartyConfig
	Mail    *MailConfig
	Tailcat *TailcatConfig
	// Registry is the optional [registry] section: the token-registry server.
	Registry *RegistryConfig
	// Catalyst is the optional [catalyst] section: the Catalyst service.
	Catalyst *CatalystConfig
	// Tickers is the optional [tickers] section: the ticker-protection service.
	Tickers *TickersConfig
	// Vault and KMS are the optional [vault] and [kms] sections: the backend of
	// a Vault or KMS unlock factor and how this client authenticates to it (ADR
	// 0011 decision 5). They never hold a credential.
	Vault *VaultConfig
	KMS   *KMSConfig
	// BackendRefusal is non-nil when the file these settings came from cannot
	// name a Vault or KMS backend (SPO-Xunlock-PRE-050: a symbolic link, another
	// user's file, a file group or others can write, an open directory). It
	// names the file and the remedy. Every other setting is used; any unlock
	// through a backend and any enrolment of one is refused with it. It is
	// never written back.
	BackendRefusal error
	// Store is the optional [store] section: where the sealed state is. Nil is
	// the workspace directory.
	Store *StoreConfig
	// RewriteRefusal is non-nil when the file these settings came from was
	// untrusted for a reason of its own (not only because this platform cannot
	// check it): every command that writes spo.toml back refuses with it and
	// writes nothing (SPO-Xunlock-PRE-051), since a rewrite would make another
	// user's [vault] and [kms] the user's own, trusted file.
	RewriteRefusal error
}

// StoreConfig is the [store] section. Location is opaque here.
type StoreConfig struct {
	Location string
	Device   string
}

// VaultConfig is the [vault] section. Its address, namespace, mount and key
// are the authority at every unlock (a slot's stored reference is a claim
// checked against them).
type VaultConfig struct {
	Address, Namespace, Mount, Key string
	CAFile                         string
	Auth                           string
	TokenFile                      string
	JWTMount, JWTRole, JWTFile     string
	TimeoutSeconds                 int
	AllowLoopbackHTTP              bool
}

// KMSConfig is the [kms] section. The KMS and STS endpoints are the public ones
// of the key ARN's region unless the Private* opt-ins name others.
type KMSConfig struct {
	KeyARN                                         string
	PrivateEndpoint, PrivateCAFile                 string
	PrivateSTSEndpoint, PrivateSTSCAFile           string
	RoleARN, WebIdentityTokenFile, RoleSessionName string
	TimeoutSeconds                                 int
	AllowLoopbackHTTP                              bool
}

// NodeConfig is the [node] section: Address is a socket path, unix:PATH or
// tcp://host:port; TimeoutSeconds bounds each operation (0: the default).
type NodeConfig struct {
	Address        string
	TimeoutSeconds int
}

// TickersConfig is the [tickers] section: URL is the ticker-protection service
// that is asked before a pool registration, or "off".
type TickersConfig struct{ URL string }

// RegistryConfig is the [registry] section: URL is the root of a CIP-26
// token-registry server.
type RegistryConfig struct{ URL string }

// CatalystConfig is the [catalyst] section: URL is the root of the Catalyst
// API, or HostOff.
type CatalystConfig struct{ URL string }

// PartyConfig is the [party] section: the file transport's directories.
type PartyConfig struct {
	Inbox, Outbox string
}

// MailConfig is the [mail] section. HoldPadding unset is true.
type MailConfig struct {
	HoldPadding *bool
}

// TailcatConfig is the [tailcat] section. Zero values keep the defaults.
type TailcatConfig struct {
	Port       int
	DERPMapURL string
	// Relay is the address of the group's own relay, in place of a map.
	Relay string
}

// HardwareConfig is the [hardware] section. Zero values keep the defaults.
type HardwareConfig struct {
	// WaitSeconds bounds the wait for the device to answer (default 60).
	WaitSeconds int
	// MinLedger, MinTrezor and MinKeystone override the minimum app or
	// firmware version of that vendor (dotted numbers).
	MinLedger, MinTrezor, MinKeystone string
}

// HandlesConfig is the [handles] section: URL overrides the ADA Handle API
// root of the network.
type HandlesConfig struct{ URL string }

// OgmiosConfig is the [ogmios] section. URL is required; TokenRecord names the
// Secret record of the API key (empty: "ogmios").
type OgmiosConfig struct{ URL, TokenRecord string }

// KoiosConfig is the [koios] section. URL empty means the network's public
// endpoint.
// ParametersURL is where light mode reads the protocol parameters document:
// empty for the network's hosted one, FromProvider for the provider's own answer.
type KoiosConfig struct{ URL, ParametersURL string }

// FromProvider and HostOff are the words of a host setting that name no host
// (SPO-Xhosts-IF-001, SPO-Xhosts-IF-002).
const (
	FromProvider = "provider"
	HostOff      = "off"
)

// IPFSConfig is the [ipfs] section: the gateway ipfs:// documents are read
// through, empty for the default, HostOff for none.
type IPFSConfig struct{ Gateway string }

// Modes of operation.
const (
	ModeOnline  = "online"
	ModeLight   = "light"
	ModeOffline = "offline"
)

// NetworkPreset is the per-network data of the upstream presets.
type NetworkPreset struct {
	Name                 string
	Magic                string
	AddressPrefix        string
	ByronToShelleyEpochs uint64
	KoiosURL             string
	LightParametersURL   string
	// HandleURL is the ADA Handle API root, "" where the network has none.
	HandleURL string
	// CatalystURL is the Catalyst API root, "" where the network has none.
	CatalystURL string
}

// ConfigOps reads and writes spo.toml. Load's error satisfies
// errors.Is(err, os.ErrNotExist) when the file is absent.
type ConfigOps struct {
	Load func(dir string) (WorkspaceConfig, error)
	// LoadMigrating is Load for "provider set": it accepts a file that still
	// names a removed provider and leaves that out. Nil: Load.
	LoadMigrating func(dir string) (WorkspaceConfig, error)
	Create        func(dir string, c WorkspaceConfig) error
	Save          func(dir string, c WorkspaceConfig) error
	Preset        func(network string) (NetworkPreset, bool)
	Networks      func() []string
}

// Sentinel errors the composition root maps the sealed store's errors to.
// The command tree turns each into one sentence that says what happened and
// what to do (see explain).
var (
	// ErrWrongPassphrase: no key slot opens with the given passphrase.
	ErrWrongPassphrase = errors.New("wrong passphrase")
	// ErrWrongRecoveryKey: no key slot opens with the given recovery key.
	ErrWrongRecoveryKey = errors.New("wrong recovery key")
	// ErrBadRecoveryKey: the text is not a recovery key.
	ErrBadRecoveryKey = errors.New("that is not a recovery key")
	// ErrRolledBack: the workspace file is older than the recorded head.
	ErrRolledBack = errors.New("workspace older than its recorded state")
	// ErrHeadMismatch: the head file belongs to another workspace.
	ErrHeadMismatch = errors.New("head file does not belong to this workspace")
	// ErrLocked: the workspace is open elsewhere or being replaced.
	ErrLocked = errors.New("workspace is locked")
	// ErrOtherWorkspace: the backup is of a different workspace.
	ErrOtherWorkspace = errors.New("backup of another workspace")
	// ErrCountersNeedCredential: the workspace a restore would replace cannot be
	// opened with the credential given for the backup, so its counters cannot be
	// compared. The message names the recovery flags. It is a credential problem:
	// the restore refused before replacing anything, and a verified download is kept.
	ErrCountersNeedCredential = errors.New("the counters of the workspace to be replaced cannot be compared")
	// ErrOlderBackup: the backup is older than, or diverged from, the workspace.
	ErrOlderBackup = errors.New("backup older than the workspace")
	// ErrLayoutReadOnly: the directory is a sealed layout, opened read-only; the
	// command writes (or needs what a layout does not hold). The SQLite file is the
	// only writable store.
	ErrLayoutReadOnly = errors.New("this is a sealed layout opened read-only; convert it into a workspace to change it: spo store convert --from-layout DIR --pin PIN")
	// ErrLayoutColdRecord: a cold-role record is never opened from a layout.
	ErrLayoutColdRecord = errors.New("this is a sealed layout opened read-only, and a cold-role record is never opened from it (a read-only open cannot rotate the per-use salt of its cold factor); convert the layout into a workspace to use the key: spo store convert --from-layout DIR --pin PIN")
)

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
	// ExportMaterial verifies the workspace file through the credential (the
	// passphrase, or the factors when factors is not nil) and takes its raw
	// snapshot, an object sealer and the record references, for `store convert
	// --to-layout`. Nil where it is not available.
	ExportMaterial func(ctx context.Context, path string, pass *secret.Buffer, factors *FactorOpen) (ExportTaken, error)
}

// LayoutReadOps are what the layout reader needs of the adapters.
type LayoutReadOps struct {
	// Open opens an EXISTING layout directory for reading (it never creates one),
	// refusing what the exporter's directory refuses: anything but regular files,
	// a directory that is the workspace directory, another user's or writable by
	// others. workspaceFile fixes where this machine's pin of the directory is
	// kept.
	Open func(dir, workspaceFile string) (LayoutDir, error)
	// Tables runs the store's unlock-policy check on a slot table, with no secret.
	Tables ports.SlotTableChecker
	// Credential binds the credential the command holds (the passphrase of a
	// standard workspace, or the factors of a hardware or strict one) to the
	// unlock of a layout's slot table and to the writing of the scratch store
	// file. It asks for nothing by itself.
	Credential func(pass *secret.Buffer, factors *FactorOpen) (ports.LayoutKeyOpener, ports.SnapshotFileWriter)
	// Session is Credential for a read-only open of the layout (`spo -C DIR`): the
	// one unlock of the slot table also serves the scratch file and the read-only
	// open, so the credential is presented once. Nil where it is not available.
	Session func(pass *secret.Buffer, factors *FactorOpen) LayoutSession
}

// LayoutSession is one unlock of a layout's slot table that is kept for the
// scratch store file and the read-only handle made from it. OpenLayoutKeys must
// run first and succeed; Close destroys what it kept and is safe to call twice.
type LayoutSession interface {
	ports.LayoutKeyOpener
	ports.SnapshotFileWriter
	// OpenReadOnly opens the scratch file as the read-only handle of the layout:
	// every write on it is ErrLayoutReadOnly, a cold-role record is
	// ErrLayoutColdRecord, and it holds no cold factor source.
	OpenReadOnly(path string) (SealedStore, error)
	Close()
}

// PayloadVerifier is the optional interface of a SealedStore that decrypts every
// record it holds, a cold-role record only as far as the workspace key goes
// (`store verify --deep`).
type PayloadVerifier interface {
	VerifyPayloads(ctx context.Context) error
}

// LayoutDir is an opened layout directory: its objects and this machine's pin of
// it.
type LayoutDir struct {
	Reader ports.ObjectReader
	Pins   ports.LayoutPins
	Close  func() error
}

// ExportTaken is what ExportMaterial returns: the material of the exporter
// (without its signing, which the command builds) and the checkpoint key record
// as stored, nil when the workspace has none.
type ExportTaken struct {
	Material      layoutexport.Material
	CheckpointKey []byte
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
	Source     ports.FactorSource
	Device     string
	PIN        func(ctx context.Context) (*secret.Buffer, error)
	Passphrase func(ctx context.Context) (*secret.Buffer, error)
	Recovery   func(ctx context.Context) (*secret.Buffer, error)
	Notify     func(msg string)
	// Backend returns the client of the Vault or KMS backend a slot names; nil
	// when the command does not present a backend factor (--unlock backend).
	Backend func(ctx context.Context, ref ports.BackendRef) (ports.KeyWrapBackend, error)
	// BackendCheck compares the reference a slot claims with [vault] or [kms] of
	// spo.toml, with no credential and no call; the store runs it before it asks
	// for any factor of the slot.
	BackendCheck func(ref ports.BackendRef) error
}

// AddBackendRequest is `workspace slot add-backend`: the backend client and the
// other factor of the composite (a new passphrase, or a new FIDO2 credential on
// the authenticator of FIDO2).
type AddBackendRequest struct {
	Client     ports.KeyWrapBackend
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
	// shows the fingerprint with spo.toml's client settings (SPO-Xunlock-OUT-023).
	Backend    []string
	BackendRef []ports.BackendRef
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

// signerProfile renders a profile for display: role and operations.
func signerProfile(s ports.Signer) (name string, lines []string) {
	p := s.Profile()
	for _, role := range custody.Roles() {
		ops := p.Operations(role)
		if len(ops) == 0 {
			continue
		}
		var names []string
		for _, op := range ops {
			names = append(names, string(op))
		}
		lines = append(lines, string(role)+" -> "+strings.Join(names, ", "))
	}
	return p.Name(), lines
}
