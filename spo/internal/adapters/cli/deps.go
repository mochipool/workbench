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
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/factorport"
	"github.com/mochipool/workbench/spo/internal/ports/importport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/layoutport"
	"github.com/mochipool/workbench/spo/internal/ports/nodeport"
	"github.com/mochipool/workbench/spo/internal/ports/objectport"
	"github.com/mochipool/workbench/spo/internal/ports/scratchport"
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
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
	ParametersFile func(preset NetworkPreset, path string) (chainport.ProtocolParametersReader, error)
	// OpenSink builds a backup sink from its URL (s3://bucket/prefix or
	// dir:/absolute/path). It makes no network call. Nil where the binary has no sink.
	OpenSink func(ctx context.Context, url string) (backupsink.Sink, error)
	// OpenScratch gives private scratch space in a directory (the workspace
	// directory): temporary and partial files of a sink transfer. Nil where the
	// binary has no sink.
	OpenScratch func(dir string) (scratchport.Scratch, error)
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
	Factors factorport.FactorSource
	// Signer is the FIDO2 signing capability of the checkpoint key (ADR 0012
	// stage 2). Nil means Factors is asked for it (the libfido2 source has both).
	Signer factorport.SignatureFactor
	// KeyWrap builds the client of a Vault or KMS backend (ADR 0011 decision 5)
	// for the reference a slot stores (or [vault]/[kms] names, when a slot is
	// added), with the client-side settings of spo.toml (either may be nil). Nil
	// where the binary has no backend client: a command that needs one fails
	// before any prompt.
	KeyWrap func(ref wrapport.BackendRef, vault *VaultConfig, kms *KMSConfig) (wrapport.KeyWrapBackend, error)
	// NodeAddressWarning returns the warning to print for a node address that
	// is plain TCP to a non-loopback host, "" otherwise. Nil: no warning.
	NodeAddressWarning func(address string) string
	Sealed             SealedOps
	// ExportMaterial verifies the workspace file through the credential (the
	// passphrase, or the factors when factors is not nil) and takes its raw
	// snapshot, an object sealer and the record references, for `store convert
	// --to-layout`. Nil where it is not available.
	ExportMaterial func(ctx context.Context, path string, pass *secret.Buffer, factors *FactorOpen) (ExportTaken, error)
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
	HotSealer  nodeport.HotSealer
	HotDeriver nodeport.HotVKeyDeriver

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
	importport.SourceTree
}

// TUIConfig mirrors the [tui] section.
type TUIConfig struct {
	IdleLock              *int
	LockedSession         string
	Theme, Glyphs, Motion string // the look of the TUI (adapters/config.TUI)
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

// LayoutReadOps are what the layout reader needs of the adapters.
type LayoutReadOps struct {
	// Open opens an EXISTING layout directory for reading (it never creates one),
	// refusing what the exporter's directory refuses: anything but regular files,
	// a directory that is the workspace directory, another user's or writable by
	// others. workspaceFile fixes where this machine's pin of the directory is
	// kept.
	Open func(dir, workspaceFile string) (LayoutDir, error)
	// Tables runs the store's unlock-policy check on a slot table, with no secret.
	Tables layoutport.SlotTableChecker
	// Credential binds the credential the command holds (the passphrase of a
	// standard workspace, or the factors of a hardware or strict one) to the
	// unlock of a layout's slot table and to the writing of the scratch store
	// file. It asks for nothing by itself.
	Credential func(pass *secret.Buffer, factors *FactorOpen) (layoutport.LayoutKeyOpener, layoutport.SnapshotFileWriter)
	// Session is Credential for a read-only open of the layout (`spo -C DIR`): the
	// one unlock of the slot table also serves the scratch file and the read-only
	// open, so the credential is presented once. Nil where it is not available.
	Session func(pass *secret.Buffer, factors *FactorOpen) LayoutSession
}

// LayoutSession is one unlock of a layout's slot table that is kept for the
// scratch store file and the read-only handle made from it. OpenLayoutKeys must
// run first and succeed; Close destroys what it kept and is safe to call twice.
type LayoutSession interface {
	layoutport.LayoutKeyOpener
	layoutport.SnapshotFileWriter
	// OpenReadOnly opens the scratch file as the read-only handle of the layout:
	// every write on it is ErrLayoutReadOnly, a cold-role record is
	// ErrLayoutColdRecord, and it holds no cold factor source.
	OpenReadOnly(path string) (SealedStore, error)
	Close()
}

// LayoutDir is an opened layout directory: its objects and this machine's pin of
// it.
type LayoutDir struct {
	Reader objectport.ObjectReader
	Pins   layoutport.LayoutPins
	Close  func() error
}

// ExportTaken is what ExportMaterial returns: the material of the exporter
// (without its signing, which the command builds) and the checkpoint key record
// as stored, nil when the workspace has none.
type ExportTaken struct {
	Material      layoutexport.Material
	CheckpointKey []byte
}

// signerProfile renders a profile for display: role and operations.
func signerProfile(s keyport.Signer) (name string, lines []string) {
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
