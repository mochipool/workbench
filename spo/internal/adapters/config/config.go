// Package config reads and writes the workspace configuration, config.toml: the
// non-secret settings of a workspace. Secrets (the passphrase, tokens) are
// never in it; they are records in the sealed store.
//
// The schema is strict. An unknown key, section or value is an error that
// names it, so a misspelt setting cannot silently fall back to a default.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/platform/tomlsubset"
)

// FileName is the configuration file in a workspace directory. oldFileName is what it
// was called before: a workspace that has it goes on with it (Path).
const (
	FileName    = "config.toml"
	oldFileName = "spo.toml"
)

const header = "# spo workspace configuration. No secrets belong here.\n"

// Modes of operation (spec: SPO-Cconf-MODE-001).
const (
	ModeOnline  = "online"
	ModeLight   = "light"
	ModeOffline = "offline"
)

// Koios configures the Koios chain provider (ADR 0006). The section's
// presence is the operator's choice of Koios for this workspace; URL is an
// optional override of the network's public endpoint.
type Koios struct {
	URL string
	// ParametersURL is where light mode reads the protocol parameters document
	// (SPO-Xhosts-IF-001): empty for the network's hosted document, as upstream;
	// FromProvider for the chain provider's own answer; else the URL of another
	// copy of the document.
	ParametersURL string
}

// FromProvider is the value of [koios] parameters_url that reads the protocol
// parameters from the configured chain provider and contacts no other host.
const FromProvider = "provider"

// Off is the value of a host setting that switches the host off: [handles] url,
// [registry] url, [catalyst] url, [ipfs] gateway and [tickers] url.
const Off = "off"

// DefaultIPFSGateway is the gateway an ipfs:// document is read through when
// [ipfs] gateway is not set: the one the upstream scripts name (SPO-21b-EXT-002).
const DefaultIPFSGateway = "https://ipfs.io/ipfs/"

// IPFS names the gateway that serves ipfs:// documents ([ipfs]).
type IPFS struct {
	// Gateway is the root that the path of an ipfs:// URL is appended to, or Off.
	Gateway string
}

// Ogmios configures an Ogmios endpoint as chain provider (ADR 0006, ADR 0016
// decision 7): one hosted by Demeter, or a self-hosted one. The section's
// presence is the operator's choice. URL is required: there is no public
// endpoint. TokenRecord names the Secret record that holds the API key (the key
// itself is never in config.toml); empty means the record named after the provider,
// "ogmios".
type Ogmios struct {
	URL         string
	TokenRecord string
}

// Node configures the node-to-client provider (ADR 0006): a cardano-node's
// UNIX socket, or that socket forwarded over TCP. The section's presence is the
// operator's choice.
type Node struct {
	// Address is a socket path, "unix:PATH" or "tcp://host:port". Required.
	Address string
	// TimeoutSeconds bounds each operation against the node (1 to
	// MaxNodeTimeoutSeconds); zero keeps the adapter's default.
	TimeoutSeconds int
}

// MaxNodeTimeoutSeconds is the longest per-operation wait config.toml may ask for.
const MaxNodeTimeoutSeconds = 600

// Provider kinds. Each has a section of the same name (the node's kind, "node",
// is the section [node] and the adapter n2c).
const (
	KindNode   = "node"
	KindKoios  = "koios"
	KindOgmios = "ogmios"
)

// kinds are the provider kinds in their default order of preference. A node
// the operator configured is asked first: it is the operator's own.
var kinds = []string{KindNode, KindKoios, KindOgmios}

// kindRemoved is the provider kind this program no longer has (ADR 0016).
const kindRemoved = "blockfrost"

// errRemoved is the answer to a config.toml that still names it.
var errRemoved = errors.New("Blockfrost support was removed from spo: the service has shut down (ADR 0016). Name its replacement with: spo provider set demeter --url <your Demeter Ogmios endpoint> (or spo provider set ogmios --url URL for your own); that also removes the [blockfrost] section and its place in the order")

// IsWebKind reports whether the kind is a third-party HTTP provider, which
// learns the addresses it is asked about (the node does not).
func IsWebKind(kind string) bool { return kind == KindKoios || kind == KindOgmios }

// Hardware tunes the hardware wallet signer ([hardware]). Every zero value
// keeps the adapter's default.
type Hardware struct {
	// WaitSeconds bounds the wait for a device to answer (1 to 3600; default 60).
	WaitSeconds int
	// MinLedger, MinTrezor and MinKeystone override the minimum app or
	// firmware version of a vendor: dotted decimal numbers such as "8.0.8".
	MinLedger, MinTrezor, MinKeystone string
}

// Handles overrides the ADA Handle API root of the network ([handles]); the URL
// Off asks no Handle API.
type Handles struct {
	URL string
}

// Registry names the token-registry server ([registry]): the root a subject is
// appended to (CIP-26), or Off. Without it mainnet uses the public server and the test
// networks have none.
type Registry struct {
	URL string
}

// Catalyst names the Catalyst API ([catalyst]): the root the registration
// paths are appended to, or Off. Without it mainnet and preprod use the one
// upstream uses and preview has none.
type Catalyst struct {
	URL string
}

// Tickers names the ticker-protection service ([tickers]) that is asked before a
// pool registration. There is no default: absent, or Off, no service is asked.
type Tickers struct {
	URL string
}

// Party sets where the multi-party file transport keeps its directories
// ([party]). A relative path is relative to the workspace directory. The
// inbox must be a local directory that only the operator can write to, and
// never a synced folder (ADR 0005, obligation 5).
type Party struct {
	Inbox, Outbox string
}

// Mail is the [mail] section. HoldPadding false gives a holder peer the envelopes at
// their own length; unset is true (SPO-Xmail-SEC-021).
type Mail struct {
	HoldPadding *bool
}

// Tailcat tunes the tailcat transport ([tailcat]). The node key, the
// pre-shared key and the coordinator's address are Secret records of the
// sealed store, never settings.
type Tailcat struct {
	// Port is the one TCP port a coordinator serves and a signer dials; zero
	// keeps the adapter's default, 7345 (adapters/tailcat.DefaultPort).
	Port int
	// DERPMapURL overrides where tailcat fetches its DERP map from (https
	// only, or a loopback host).
	DERPMapURL string
	// Relay is the address of the group's own relay (domain/relay), in place of a
	// map.
	Relay string
}

func (t Tailcat) check() error {
	if t.Relay != "" {
		if t.DERPMapURL != "" {
			return errors.New("[tailcat] has a relay and a derp_map_url: keep one")
		}
		if _, err := relay.Parse(t.Relay); err != nil {
			return fmt.Errorf("[tailcat] relay: %w", err)
		}
	}
	if t.DERPMapURL == "" {
		return nil
	}
	// whoever answers for the map chooses the relay: not anybody on the way
	u, err := url.Parse(t.DERPMapURL)
	if err == nil && u.Hostname() != "" {
		if u.Scheme == "https" || u.Scheme == "http" && endpoint.PlainHTTP(t.DERPMapURL) {
			return nil
		}
	}
	return errors.New("[tailcat] derp_map_url must be an https URL (http only on this computer)")
}

// Vault is the [vault] section: the Vault Transit key of a backend unlock
// factor and how this client authenticates to it (ADR 0011 decision 5). No
// token is ever in it: the token comes from VAULT_TOKEN, the token helper file
// or a JWT login, on this machine. Address, Namespace, Mount and Key are read
// when a slot is added, and they are the authority at every unlock: a slot
// stores them too, but a slot whose stored reference differs from these is
// refused before any credential is loaded or anything is sent.
type Vault struct {
	Address, Namespace, Mount, Key string
	CAFile                         string
	// Auth is "token" (default) or "jwt".
	Auth                       string
	TokenFile                  string
	JWTMount, JWTRole, JWTFile string
	TimeoutSeconds             int
	// AllowLoopbackHTTP is allow_loopback_http = true: plain http to a loopback
	// IP address (a test server, a local agent). Default false: TLS always.
	AllowLoopbackHTTP bool
}

// KMS is the [kms] section: the AWS KMS key of a backend unlock factor and the
// web identity this client exchanges for short-lived credentials. No access key
// is ever in it, and static keys are refused at use. The KMS and STS endpoints
// are the public ones of the key ARN's partition and region, with the system
// roots; the Private* fields are opt-ins for private endpoints (a VPC
// endpoint) only.
type KMS struct {
	KeyARN                                         string
	PrivateEndpoint, PrivateCAFile                 string
	PrivateSTSEndpoint, PrivateSTSCAFile           string
	RoleARN, WebIdentityTokenFile, RoleSessionName string
	TimeoutSeconds                                 int
	// AllowLoopbackHTTP is allow_loopback_http = true: plain http to a loopback
	// IP address for a private endpoint (a test server). Default false.
	AllowLoopbackHTTP bool
}

// MaxBackendTimeoutSeconds bounds [vault] and [kms] timeout_seconds.
const MaxBackendTimeoutSeconds = 600

func (v *Vault) fields() [][2]any {
	return [][2]any{{"address", &v.Address}, {"namespace", &v.Namespace}, {"mount", &v.Mount}, {"key", &v.Key}, {"ca_file", &v.CAFile},
		{"auth", &v.Auth}, {"token_file", &v.TokenFile}, {"jwt_mount", &v.JWTMount}, {"jwt_role", &v.JWTRole}, {"jwt_file", &v.JWTFile},
		{"timeout_seconds", &v.TimeoutSeconds}, {"allow_loopback_http", &v.AllowLoopbackHTTP}}
}

func (k *KMS) fields() [][2]any {
	return [][2]any{{"key_arn", &k.KeyARN}, {"private_endpoint", &k.PrivateEndpoint}, {"private_ca_file", &k.PrivateCAFile},
		{"private_sts_endpoint", &k.PrivateSTSEndpoint}, {"private_sts_ca_file", &k.PrivateSTSCAFile},
		{"role_arn", &k.RoleARN}, {"web_identity_token_file", &k.WebIdentityTokenFile}, {"role_session_name", &k.RoleSessionName},
		{"timeout_seconds", &k.TimeoutSeconds}, {"allow_loopback_http", &k.AllowLoopbackHTTP}}
}

// parseFields reads the entries of a section into the fields named.
func parseFields(section string, entries []entry, fields [][2]any) error {
	for _, e := range entries {
		var dst any
		for _, f := range fields {
			if f[0].(string) == e.key {
				dst = f[1]
			}
		}
		switch p := dst.(type) {
		case *string:
			s, err := e.val.str(section + "." + e.key)
			if err != nil {
				return err
			}
			*p = s
		case *int:
			if e.val.kind != kindInt {
				return fmt.Errorf("line %d: key %q must be a whole number", e.val.line, section+"."+e.key)
			}
			if e.val.i < 1 || e.val.i > MaxBackendTimeoutSeconds {
				return fmt.Errorf("line %d: [%s] %s must be 1 to %d", e.val.line, section, e.key, MaxBackendTimeoutSeconds)
			}
			*p = int(e.val.i)
		case *bool:
			if e.val.kind != kindBool {
				return fmt.Errorf("line %d: key %q must be true or false", e.val.line, section+"."+e.key)
			}
			*p = e.val.b
		default:
			return fmt.Errorf("line %d: unknown key %q in [%s]", e.val.line, e.key, section)
		}
	}
	return nil
}

func validateFields(section string, fields [][2]any) error {
	for _, f := range fields {
		if p, ok := f[1].(*string); ok && hasActiveChar(*p) {
			return fmt.Errorf("[%s] %s has a control or bidirectional character", section, f[0])
		}
	}
	return nil
}

func marshalFields(b *strings.Builder, q *quoter, section string, fields [][2]any) {
	fmt.Fprintf(b, "\n[%s]\n", section)
	for _, f := range fields {
		switch p := f[1].(type) {
		case *string:
			if *p != "" {
				fmt.Fprintf(b, "%s = %s\n", f[0], q.quote("["+section+"] "+f[0].(string), *p))
			}
		case *int:
			if *p > 0 {
				fmt.Fprintf(b, "%s = %d\n", f[0], *p)
			}
		case *bool:
			if *p {
				fmt.Fprintf(b, "%s = true\n", f[0])
			}
		}
	}
}

// Store is the [store] section: where the workspace's sealed state is. The file
// itself stays on each computer, so the state can never choose the settings
// (an unlock backend's address among them) it is opened with.
type Store struct {
	// Location is not interpreted here: the composition root does.
	Location string
	// Device is the label other computers see while this one holds the
	// workspace; empty for none.
	Device string
}

// MaxLocation bounds [store] location.
const MaxLocation = 1024

func (s *Store) validate() error {
	if s.Location == "" || len(s.Location) > MaxLocation || hasActiveChar(s.Location) {
		return errors.New("[store] needs a location: 1 to 1024 characters, none of them a control or bidirectional character (remove the section for a workspace in this directory)")
	}
	if s.Device != "" && !deviceText.MatchString(s.Device) {
		return errors.New("[store] device must be 1 to 32 of A-Z, a-z, 0-9, '.', '_' and '-'")
	}
	return nil
}

var deviceText = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// TUI is the [tui] section.
type TUI struct {
	// IdleLock is the idle time in minutes after which the screen locks; nil is
	// the default, 0 turns the idle lock off.
	IdleLock *int
	// LockedSession says what a locked screen does with a session: "stop" (the
	// default) or "keep".
	LockedSession string
	// Theme is the look of the TUI: "auto" (the default: from the terminal's
	// background), "dark", "light" or "mono". NO_COLOR makes it mono whatever this says.
	// Glyphs is "auto" (the default: ASCII when the locale is not UTF-8), "unicode"
	// or "ascii". Motion is "on" (the default: a spinner while something works)
	// or "off". The fields are in this order in cli.TUIConfig too.
	Theme, Glyphs, Motion string
	// Cards, Activity and Companion are extras, each "off" (the default) or "on": the
	// cards of the peers as pictures, what each peer in the session is doing (said and
	// shown only when both sides have it on), and the cat.
	Cards, Activity, Companion string
}

// MaxIdleLockMinutes bounds [tui] idle_lock: a day.
const MaxIdleLockMinutes = 24 * 60

// Config is the content of config.toml.
type Config struct {
	Network string
	Mode    string
	// Koios is nil when no Koios provider is configured.
	Koios *Koios
	// Ogmios is nil when no Ogmios provider is configured.
	Ogmios *Ogmios
	// RemovedProvider: LoadMigrating dropped the settings of a provider this
	// program no longer has.
	RemovedProvider bool
	// Node is nil when no node provider is configured.
	Node *Node
	// Order is the operator's order of preference among the configured
	// providers ([provider] order). The first answers reads; the next one
	// that is a different provider is the second source of the reads that
	// need corroboration. Empty means the default order. Use Providers for
	// the effective list.
	Order []string
	// TUI is the optional [tui] section; nil keeps every default.
	TUI *TUI
	// SameHostOK is [provider] same_host_ok = true: the operator states that
	// two providers that share a host are independent all the same (for
	// example two operators behind one reverse proxy). It switches off the
	// refusal of a cross-check whose two sources share a host, and so weakens
	// the check; the default is false.
	SameHostOK bool
	// Hardware and Handles are nil when the file has no such section.
	Hardware *Hardware
	Handles  *Handles
	// IPFS is nil when the file has no [ipfs] section.
	IPFS *IPFS
	// Party and Tailcat are nil when the file has no such section.
	Party   *Party
	Mail    *Mail
	Tailcat *Tailcat
	// Registry is nil when the file has no [registry] section.
	Registry *Registry
	// Catalyst is nil when the file has no [catalyst] section.
	Catalyst *Catalyst
	// Tickers is nil when the file has no [tickers] section.
	Tickers *Tickers
	// Vault and KMS are nil when the file has no [vault] or [kms] section.
	Vault *Vault
	KMS   *KMS
	// Store is nil when the file has no [store] section: the workspace is in the
	// directory of this file.
	Store *Store
	// Untrusted is set by Load when the file it read cannot be the authority
	// for a Vault or KMS backend (SPO-Xunlock-PRE-050): it wraps
	// ErrUntrustedFile and names the file, the reason and the remedy. Every
	// other setting is used all the same. Parse leaves it nil; it is never
	// written.
	Untrusted error
}

// ErrUntrustedFile: config.toml is a symbolic link, is owned by another user, can
// be written by group or others, or is in a directory any user can write. Such
// a file does not decide where a Vault token or an AWS identity goes.
var ErrUntrustedFile = errors.New("config.toml cannot name a Vault or KMS backend")

// ErrPlatformUnchecked is the reason of an untrusted file that this platform
// cannot check at all (no Unix owner, or, on the BSDs, an access control list
// nothing here reads). Such a file names no backend, but its rewrite is not
// refused: the new file is just as unchecked here, so a save trusts nothing.
var ErrPlatformUnchecked = errors.New("this platform cannot check who can change the file")

// RewriteRefusal is non-nil when Save must not write these settings back
// (SPO-Xunlock-PRE-051): the file they were read from was untrusted for a reason
// of its own (a link, a second name, another owner, a mode or a directory others
// can change). A rewrite would replace it with a regular 0600 file of the
// user's own and so make another user's [vault] and [kms] trusted. The error
// wraps Untrusted (and so ErrUntrustedFile) with its file, reason and remedy.
func (c Config) RewriteRefusal() error {
	if c.Untrusted == nil || errors.Is(c.Untrusted, ErrPlatformUnchecked) {
		return nil
	}
	return fmt.Errorf("%w. The file is not rewritten: a rewrite would make its settings trusted; nothing was changed", c.Untrusted)
}

// MaxFileSize bounds config.toml: a larger file is refused before it is read.
const MaxFileSize = 1 << 20

var versionText = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

// MaxWaitSeconds is the longest wait for a device that config.toml may ask for.
const MaxWaitSeconds = 3600

func (h *Hardware) validate() error {
	if h.WaitSeconds < 0 || h.WaitSeconds > MaxWaitSeconds {
		return fmt.Errorf("[hardware] wait_seconds must be 1 to %d", MaxWaitSeconds)
	}
	for k, v := range map[string]string{"min_ledger": h.MinLedger, "min_trezor": h.MinTrezor, "min_keystone": h.MinKeystone} {
		if v != "" && !versionText.MatchString(v) {
			return fmt.Errorf("[hardware] %s %q is not a version such as 8.0.8", k, v)
		}
	}
	return nil
}

// HandleURL is the ADA Handle API root in effect: the override, else the
// preset's; "" where the network has none or the operator switched it off.
func (c Config) HandleURL() string {
	if c.Handles != nil && c.Handles.URL == Off {
		return ""
	}
	if c.Handles != nil && c.Handles.URL != "" {
		return c.Handles.URL
	}
	p, _ := PresetFor(c.Network)
	return p.HandleURL
}

// KoiosURL is the Koios endpoint in effect: the override, else the preset's.
func (c Config) KoiosURL() string {
	if c.Koios == nil {
		return ""
	}
	if c.Koios.URL != "" {
		return c.Koios.URL
	}
	p, _ := PresetFor(c.Network)
	return p.KoiosURL
}

// ParametersURL is the light-mode parameters document in effect, "" where the
// chain provider answers for them itself (FromProvider, or no Koios).
func (c Config) ParametersURL() string {
	switch {
	case c.Koios == nil || c.Koios.ParametersURL == FromProvider:
		return ""
	case c.Koios.ParametersURL != "":
		return c.Koios.ParametersURL
	}
	p, _ := PresetFor(c.Network)
	return p.LightParametersURL
}

// CatalystURL is the Catalyst API root in effect: the override, else the
// preset's; "" where the network has none or the operator switched it off.
func (c Config) CatalystURL() string {
	if c.Catalyst != nil && c.Catalyst.URL == Off {
		return ""
	}
	if c.Catalyst != nil && c.Catalyst.URL != "" {
		return c.Catalyst.URL
	}
	p, _ := PresetFor(c.Network)
	return p.CatalystURL
}

// IPFSGateway is the gateway in effect, "" when the operator switched it off.
func (c Config) IPFSGateway() string {
	switch {
	case c.IPFS == nil || c.IPFS.Gateway == "":
		return DefaultIPFSGateway
	case c.IPFS.Gateway == Off:
		return ""
	}
	return c.IPFS.Gateway
}

// checkHostURL judges the URL of a host the operator names: https, or http to
// this computer, with no credentials.
func checkHostURL(key, raw string) error {
	if hasActiveChar(raw) {
		return fmt.Errorf("%s has a control or bidirectional character", key)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%s is not a URL such as https://host/path", key)
	}
	if u.User != nil {
		return fmt.Errorf("%s has a user name or password in it: no secret belongs in config.toml", key)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !endpoint.PlainHTTP(raw)) {
		return fmt.Errorf("%s must be https (http only to this computer)", key)
	}
	return nil
}

func (c Config) validateHosts() error {
	if t := c.Tickers; t != nil && t.URL != "" && t.URL != Off {
		if err := checkHostURL("[tickers] url", t.URL); err != nil {
			return fmt.Errorf(`%w; or "off"`, err)
		}
		if strings.Contains(t.URL, "#") {
			return errors.New("[tickers] url has no fragment")
		}
	}
	if k := c.Koios; k != nil && k.ParametersURL != "" && k.ParametersURL != FromProvider {
		if err := checkHostURL("[koios] parameters_url", k.ParametersURL); err != nil {
			return fmt.Errorf(`%w; or "provider"`, err)
		}
	}
	if k := c.Catalyst; k != nil && k.URL != "" && k.URL != Off {
		if err := checkHostURL("[catalyst] url", k.URL); err != nil {
			return fmt.Errorf(`%w; or "off"`, err)
		}
		if strings.ContainsAny(k.URL, "?#") {
			return errors.New("[catalyst] url is a root that a path is appended to: it has no query and no fragment")
		}
	}
	if i := c.IPFS; i != nil && i.Gateway != "" && i.Gateway != Off {
		if err := checkHostURL("[ipfs] gateway", i.Gateway); err != nil {
			return fmt.Errorf(`%w; or "off"`, err)
		}
		if strings.ContainsAny(i.Gateway, "?#") {
			return errors.New("[ipfs] gateway is a root that a path is appended to: it has no query and no fragment")
		}
	}
	return nil
}

// Configured reports whether the provider kind has a section.
func (c Config) Configured(kind string) bool {
	switch kind {
	case KindKoios:
		return c.Koios != nil
	case KindOgmios:
		return c.Ogmios != nil
	case KindNode:
		return c.Node != nil
	}
	return false
}

// Providers is the configured provider kinds in the order of preference: the
// kinds named by [provider] order first, then the others in the default order.
func (c Config) Providers() []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range append(append([]string(nil), c.Order...), kinds...) {
		if !seen[k] && c.Configured(k) {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// TokenRecord is the name of the Secret record that holds the provider's
// token: the configured name, else the provider kind.
func (c Config) TokenRecord(kind string) string {
	if kind == KindOgmios && c.Ogmios != nil && c.Ogmios.TokenRecord != "" {
		return c.Ogmios.TokenRecord
	}
	return kind
}

// OgmiosURL is the Ogmios endpoint ("" without the section).
func (c Config) OgmiosURL() string {
	if c.Ogmios == nil {
		return ""
	}
	return c.Ogmios.URL
}

var recordName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (c Config) validateProviders() error {
	seen := map[string]bool{}
	for _, k := range c.Order {
		switch {
		case k == kindRemoved:
			return fmt.Errorf("[provider] order names %s: %w", k, errRemoved)
		case !c.Configured(k) && (k == KindKoios || k == KindOgmios || k == KindNode):
			return fmt.Errorf("[provider] order names %s, which has no [%s] section", k, k)
		case k != KindKoios && k != KindOgmios && k != KindNode:
			return fmt.Errorf("[provider] order names %q, which is not one of %s", k, strings.Join(kinds, ", "))
		case seen[k]:
			return fmt.Errorf("[provider] order names %s twice: a second source must be a different provider", k)
		}
		seen[k] = true
	}
	for _, u := range []struct{ name, v string }{
		{"[koios] url", c.koiosOverride()}, {"[ogmios] url", c.OgmiosURL()},
	} {
		if hasActiveChar(u.v) {
			return fmt.Errorf("%s has a control or bidirectional character", u.name)
		}
	}
	if o := c.Ogmios; o != nil {
		if o.URL == "" {
			return errors.New("[ogmios] needs a url: there is no public Ogmios endpoint (run: spo provider set demeter --url URL, or spo provider set ogmios --url URL)")
		}
		if endpoint.HasDemeterKey(o.URL) {
			return errors.New("[ogmios] url has a Demeter API key in its host name: no secret belongs in config.toml. Use the endpoint without the key and store the key with: spo provider token set demeter")
		}
		if o.TokenRecord != "" && !recordName.MatchString(o.TokenRecord) {
			return fmt.Errorf("[ogmios] token_record %q is not a record name (lower-case letters, digits, '-' and '_')", o.TokenRecord)
		}
	}
	if n := c.Node; n != nil {
		if strings.TrimSpace(n.Address) == "" {
			return errors.New("[node] needs an address: a socket path, unix:PATH or tcp://host:port")
		}
		if hasActiveChar(n.Address) {
			return errors.New("[node] address has a control or bidirectional character")
		}
		if n.TimeoutSeconds < 0 || n.TimeoutSeconds > MaxNodeTimeoutSeconds {
			return fmt.Errorf("[node] timeout_seconds must be 1 to %d", MaxNodeTimeoutSeconds)
		}
	}
	return nil
}

// Validate checks a configuration.
func (c Config) Validate() error {
	if _, ok := PresetFor(c.Network); !ok {
		return fmt.Errorf("network %q is not one of %s", c.Network, strings.Join(Networks(), ", "))
	}
	switch c.Mode {
	case ModeOnline, ModeLight, ModeOffline:
	default:
		return fmt.Errorf("mode %q is not one of online, light, offline", c.Mode)
	}
	if c.Mode == ModeLight && c.Koios == nil && c.Ogmios == nil && c.Node == nil {
		return errors.New("mode light needs a [koios], [ogmios] or [node] section: light mode asks a third-party provider, and the workspace must name it (run: spo provider set koios)")
	}
	if err := c.validateProviders(); err != nil {
		return err
	}
	if err := c.validateHosts(); err != nil {
		return err
	}
	if c.Hardware != nil {
		if err := c.Hardware.validate(); err != nil {
			return err
		}
	}
	if c.Store != nil {
		if err := c.Store.validate(); err != nil {
			return err
		}
	}
	if t := c.Tailcat; t != nil {
		if t.Port < 0 || t.Port > 65535 {
			return errors.New("[tailcat] port must be 1 to 65535")
		}
		if err := t.check(); err != nil {
			return err
		}
	}
	if v := c.Vault; v != nil {
		if err := validateFields("vault", v.fields()); err != nil {
			return err
		}
		if v.Auth != "" && v.Auth != "token" && v.Auth != "jwt" {
			return fmt.Errorf("[vault] auth %q is not token or jwt", v.Auth)
		}
		if v.TimeoutSeconds < 0 || v.TimeoutSeconds > MaxBackendTimeoutSeconds {
			return fmt.Errorf("[vault] timeout_seconds must be 1 to %d", MaxBackendTimeoutSeconds)
		}
	}
	if k := c.KMS; k != nil {
		if err := validateFields("kms", k.fields()); err != nil {
			return err
		}
		if k.TimeoutSeconds < 0 || k.TimeoutSeconds > MaxBackendTimeoutSeconds {
			return fmt.Errorf("[kms] timeout_seconds must be 1 to %d", MaxBackendTimeoutSeconds)
		}
		if k.PrivateCAFile != "" && k.PrivateEndpoint == "" {
			return errors.New("[kms] private_ca_file is the CA of private_endpoint: set private_endpoint too, or remove it (the public endpoint uses the system roots)")
		}
		if k.PrivateSTSCAFile != "" && k.PrivateSTSEndpoint == "" {
			return errors.New("[kms] private_sts_ca_file is the CA of private_sts_endpoint: set private_sts_endpoint too, or remove it (the public STS endpoint uses the system roots)")
		}
	}
	return nil
}

// Parse reads configuration text.
func Parse(data []byte) (Config, error) { return parse(data, false) }

// parse is Parse; with migrating, what is left of the removed provider is
// dropped and RemovedProvider says so. What remains can then be invalid (light
// mode without a provider), so it is checked when it is saved, not here.
func parse(data []byte, migrating bool) (Config, error) {
	doc, err := parseDocument(data)
	if err != nil {
		return Config{}, err
	}
	return decode(doc, migrating)
}

func decode(doc *document, migrating bool) (Config, error) {
	var err error
	var c Config
	var haveNetwork, haveMode bool
	for _, sec := range doc.sections {
		switch sec.name {
		case "":
			for _, e := range sec.entries {
				switch e.key {
				case "network":
					if c.Network, err = e.val.str(e.key); err != nil {
						return Config{}, err
					}
					haveNetwork = true
				case "mode":
					if c.Mode, err = e.val.str(e.key); err != nil {
						return Config{}, err
					}
					haveMode = true
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q", e.val.line, e.key)
				}
			}
		case "koios":
			c.Koios = &Koios{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Koios.URL, err = e.val.str("koios.url"); err != nil {
						return Config{}, err
					}
				case "parameters_url":
					if c.Koios.ParametersURL, err = e.val.str("koios.parameters_url"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [koios]", e.val.line, e.key)
				}
			}
		case "ogmios":
			c.Ogmios = &Ogmios{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Ogmios.URL, err = e.val.str("ogmios.url"); err != nil {
						return Config{}, err
					}
				case "token_record":
					if c.Ogmios.TokenRecord, err = e.val.str("ogmios.token_record"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [ogmios]", e.val.line, e.key)
				}
			}
		case kindRemoved:
			if !migrating {
				return Config{}, fmt.Errorf("[%s]: %w", kindRemoved, errRemoved)
			}
			c.RemovedProvider = true
		case "node":
			c.Node = &Node{}
			for _, e := range sec.entries {
				switch e.key {
				case "address":
					if c.Node.Address, err = e.val.str("node.address"); err != nil {
						return Config{}, err
					}
				case "timeout_seconds":
					if e.val.kind != kindInt {
						return Config{}, fmt.Errorf("line %d: key \"node.timeout_seconds\" must be a whole number", e.val.line)
					}
					if e.val.i < 1 || e.val.i > MaxNodeTimeoutSeconds {
						return Config{}, fmt.Errorf("line %d: [node] timeout_seconds must be 1 to %d", e.val.line, MaxNodeTimeoutSeconds)
					}
					c.Node.TimeoutSeconds = int(e.val.i)
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [node]", e.val.line, e.key)
				}
			}
		case "provider":
			for _, e := range sec.entries {
				switch e.key {
				case "order":
					text, err := e.val.str("provider.order")
					if err != nil {
						return Config{}, err
					}
					c.Order = nil
					for _, k := range strings.Split(text, ",") {
						c.Order = append(c.Order, strings.TrimSpace(k))
					}
				case "same_host_ok":
					if e.val.kind != kindBool {
						return Config{}, fmt.Errorf("line %d: key \"provider.same_host_ok\" must be true or false", e.val.line)
					}
					c.SameHostOK = e.val.b
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [provider]", e.val.line, e.key)
				}
			}
		case "hardware":
			c.Hardware = &Hardware{}
			for _, e := range sec.entries {
				switch e.key {
				case "wait_seconds":
					if e.val.kind != kindInt {
						return Config{}, fmt.Errorf("line %d: key \"hardware.wait_seconds\" must be a whole number", e.val.line)
					}
					if e.val.i < 1 || e.val.i > MaxWaitSeconds {
						return Config{}, fmt.Errorf("line %d: [hardware] wait_seconds must be 1 to %d", e.val.line, MaxWaitSeconds)
					}
					c.Hardware.WaitSeconds = int(e.val.i)
				case "min_ledger":
					if c.Hardware.MinLedger, err = e.val.str("hardware.min_ledger"); err != nil {
						return Config{}, err
					}
				case "min_trezor":
					if c.Hardware.MinTrezor, err = e.val.str("hardware.min_trezor"); err != nil {
						return Config{}, err
					}
				case "min_keystone":
					if c.Hardware.MinKeystone, err = e.val.str("hardware.min_keystone"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [hardware]", e.val.line, e.key)
				}
			}
		case "handles":
			c.Handles = &Handles{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Handles.URL, err = e.val.str("handles.url"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [handles]", e.val.line, e.key)
				}
			}
		case "ipfs":
			c.IPFS = &IPFS{}
			for _, e := range sec.entries {
				switch e.key {
				case "gateway":
					if c.IPFS.Gateway, err = e.val.str("ipfs.gateway"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [ipfs]", e.val.line, e.key)
				}
			}
		case "catalyst":
			c.Catalyst = &Catalyst{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Catalyst.URL, err = e.val.str("catalyst.url"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [catalyst]", e.val.line, e.key)
				}
			}
		case "registry":
			c.Registry = &Registry{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Registry.URL, err = e.val.str("registry.url"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [registry]", e.val.line, e.key)
				}
			}
		case "tickers":
			c.Tickers = &Tickers{}
			for _, e := range sec.entries {
				switch e.key {
				case "url":
					if c.Tickers.URL, err = e.val.str("tickers.url"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [tickers]", e.val.line, e.key)
				}
			}
		case "party":
			c.Party = &Party{}
			for _, e := range sec.entries {
				switch e.key {
				case "inbox":
					if c.Party.Inbox, err = e.val.str("party.inbox"); err != nil {
						return Config{}, err
					}
				case "outbox":
					if c.Party.Outbox, err = e.val.str("party.outbox"); err != nil {
						return Config{}, err
					}
				case "relay_login_max":
					// A key of the relay session that ADR 0016 removed. It is accepted
					// and ignored, so that a config.toml written before still loads; the
					// next write drops it (SPO-Xparty-INV-043).
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [party]", e.val.line, e.key)
				}
			}
		case "mail":
			c.Mail = &Mail{}
			for _, e := range sec.entries {
				if e.key != "hold_padding" {
					return Config{}, fmt.Errorf("line %d: unknown key %q in [mail]", e.val.line, e.key)
				}
				if e.val.kind != kindBool {
					return Config{}, fmt.Errorf("line %d: [mail] hold_padding is true or false", e.val.line)
				}
				on := e.val.b
				c.Mail.HoldPadding = &on
			}
		case "tui":
			c.TUI = &TUI{}
			for _, e := range sec.entries {
				switch e.key {
				case "idle_lock":
					if e.val.kind != kindInt || e.val.i < 0 || e.val.i > MaxIdleLockMinutes {
						return Config{}, fmt.Errorf("line %d: [tui] idle_lock is a whole number of minutes, 0 (off) to %d", e.val.line, MaxIdleLockMinutes)
					}
					n := int(e.val.i)
					c.TUI.IdleLock = &n
				case "locked_session":
					if c.TUI.LockedSession, err = e.val.str("tui.locked_session"); err != nil {
						return Config{}, err
					}
					if s := c.TUI.LockedSession; s != "stop" && s != "keep" {
						return Config{}, fmt.Errorf("line %d: [tui] locked_session is \"stop\" or \"keep\"", e.val.line)
					}
				case "theme", "glyphs", "motion", "cards", "activity", "companion":
					if err := c.TUI.setLook(e.key, e.val); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [tui]", e.val.line, e.key)
				}
			}
		case "tailcat":
			c.Tailcat = &Tailcat{}
			for _, e := range sec.entries {
				switch e.key {
				case "port":
					if e.val.kind != kindInt {
						return Config{}, fmt.Errorf("line %d: key \"tailcat.port\" must be a whole number", e.val.line)
					}
					if e.val.i < 1 || e.val.i > 65535 {
						return Config{}, fmt.Errorf("line %d: [tailcat] port must be 1 to 65535", e.val.line)
					}
					c.Tailcat.Port = int(e.val.i)
				case "derp_map_url":
					if c.Tailcat.DERPMapURL, err = e.val.str("tailcat.derp_map_url"); err != nil {
						return Config{}, err
					}
				case "relay":
					if c.Tailcat.Relay, err = e.val.str("tailcat.relay"); err != nil {
						return Config{}, err
					}
					if c.Tailcat.Relay == "" {
						return Config{}, fmt.Errorf("line %d: [tailcat] relay is empty", e.val.line)
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [tailcat]", e.val.line, e.key)
				}
			}
		case "store":
			c.Store = &Store{}
			for _, e := range sec.entries {
				switch e.key {
				case "location":
					if c.Store.Location, err = e.val.str("store.location"); err != nil {
						return Config{}, err
					}
				case "device":
					if c.Store.Device, err = e.val.str("store.device"); err != nil {
						return Config{}, err
					}
				default:
					return Config{}, fmt.Errorf("line %d: unknown key %q in [store]", e.val.line, e.key)
				}
			}
		case "vault":
			c.Vault = &Vault{}
			if err := parseFields("vault", sec.entries, c.Vault.fields()); err != nil {
				return Config{}, err
			}
		case "kms":
			c.KMS = &KMS{}
			if err := parseFields("kms", sec.entries, c.KMS.fields()); err != nil {
				return Config{}, err
			}
		default:
			return Config{}, fmt.Errorf("line %d: unknown section [%s]", sec.line, sec.name)
		}
	}
	if !haveNetwork {
		return Config{}, ErrIncomplete
	}
	if !haveMode {
		c.Mode = ModeOffline // as spo init does when nobody names one
	}
	if migrating {
		kept := slices.DeleteFunc(c.Order, func(k string) bool { return k == kindRemoved })
		c.RemovedProvider = c.RemovedProvider || len(kept) < len(c.Order)
		c.Order = kept
	}
	if c.RemovedProvider {
		return c, nil
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (v value) str(key string) (string, error) {
	if v.kind != kindString {
		return "", fmt.Errorf("line %d: key %q must be a string", v.line, key)
	}
	return v.s, nil
}

// Marshal renders a configuration.
func Marshal(c Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	var q quoter
	b.WriteString(header)
	fmt.Fprintf(&b, "network = %s\nmode = %s\n", q.quote("network", c.Network), q.quote("mode", c.Mode))
	if s := c.Store; s != nil {
		fmt.Fprintf(&b, "\n[store]\nlocation = %s\n", q.quote("[store] location", s.Location))
		if s.Device != "" {
			fmt.Fprintf(&b, "device = %s\n", q.quote("[store] device", s.Device))
		}
	}
	if c.Koios != nil {
		b.WriteString("\n[koios]\n")
		if c.Koios.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[koios] url", c.Koios.URL))
		}
		if c.Koios.ParametersURL != "" {
			fmt.Fprintf(&b, "parameters_url = %s\n", q.quote("[koios] parameters_url", c.Koios.ParametersURL))
		}
	}
	if c.Ogmios != nil {
		b.WriteString("\n[ogmios]\n")
		if c.Ogmios.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[ogmios] url", c.Ogmios.URL))
		}
		if c.Ogmios.TokenRecord != "" {
			fmt.Fprintf(&b, "token_record = %s\n", q.quote("[ogmios] token_record", c.Ogmios.TokenRecord))
		}
	}
	if n := c.Node; n != nil {
		b.WriteString("\n[node]\n")
		fmt.Fprintf(&b, "address = %s\n", q.quote("[node] address", n.Address))
		if n.TimeoutSeconds > 0 {
			fmt.Fprintf(&b, "timeout_seconds = %d\n", n.TimeoutSeconds)
		}
	}
	if len(c.Order) > 0 || c.SameHostOK {
		b.WriteString("\n[provider]\n")
		if len(c.Order) > 0 {
			fmt.Fprintf(&b, "order = %s\n", q.quote("[provider] order", strings.Join(c.Order, ",")))
		}
		if c.SameHostOK {
			b.WriteString("same_host_ok = true\n")
		}
	}
	if h := c.Hardware; h != nil {
		b.WriteString("\n[hardware]\n")
		if h.WaitSeconds > 0 {
			fmt.Fprintf(&b, "wait_seconds = %d\n", h.WaitSeconds)
		}
		for _, kv := range [][2]string{{"min_ledger", h.MinLedger}, {"min_trezor", h.MinTrezor}, {"min_keystone", h.MinKeystone}} {
			if kv[1] != "" {
				fmt.Fprintf(&b, "%s = %s\n", kv[0], q.quote("[hardware] "+kv[0], kv[1]))
			}
		}
	}
	if p := c.Party; p != nil {
		b.WriteString("\n[party]\n")
		if p.Inbox != "" {
			fmt.Fprintf(&b, "inbox = %s\n", q.quote("[party] inbox", p.Inbox))
		}
		if p.Outbox != "" {
			fmt.Fprintf(&b, "outbox = %s\n", q.quote("[party] outbox", p.Outbox))
		}
	}
	if t := c.TUI; t != nil {
		b.WriteString("\n[tui]\n")
		if t.IdleLock != nil {
			fmt.Fprintf(&b, "idle_lock = %d\n", *t.IdleLock)
		}
		if t.LockedSession != "" {
			fmt.Fprintf(&b, "locked_session = %s\n", q.quote("[tui] locked_session", t.LockedSession))
		}
		for _, kv := range [][2]string{{"theme", t.Theme}, {"glyphs", t.Glyphs}, {"motion", t.Motion}, {"cards", t.Cards}, {"activity", t.Activity}, {"companion", t.Companion}} {
			if kv[1] != "" {
				fmt.Fprintf(&b, "%s = %s\n", kv[0], q.quote("[tui] "+kv[0], kv[1]))
			}
		}
	}
	if m := c.Mail; m != nil {
		b.WriteString("\n[mail]\n")
		if m.HoldPadding != nil {
			fmt.Fprintf(&b, "hold_padding = %t\n", *m.HoldPadding)
		}
	}
	if t := c.Tailcat; t != nil {
		b.WriteString("\n[tailcat]\n")
		if t.Port > 0 {
			fmt.Fprintf(&b, "port = %d\n", t.Port)
		}
		if t.DERPMapURL != "" {
			fmt.Fprintf(&b, "derp_map_url = %s\n", q.quote("[tailcat] derp_map_url", t.DERPMapURL))
		}
		if t.Relay != "" {
			fmt.Fprintf(&b, "relay = %s\n", q.quote("[tailcat] relay", t.Relay))
		}
	}
	if c.Registry != nil {
		b.WriteString("\n[registry]\n")
		if c.Registry.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[registry] url", c.Registry.URL))
		}
	}
	if c.Catalyst != nil {
		b.WriteString("\n[catalyst]\n")
		if c.Catalyst.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[catalyst] url", c.Catalyst.URL))
		}
	}
	if c.Tickers != nil {
		b.WriteString("\n[tickers]\n")
		if c.Tickers.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[tickers] url", c.Tickers.URL))
		}
	}
	if c.Handles != nil {
		b.WriteString("\n[handles]\n")
		if c.Handles.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", q.quote("[handles] url", c.Handles.URL))
		}
	}
	if c.IPFS != nil {
		b.WriteString("\n[ipfs]\n")
		if c.IPFS.Gateway != "" {
			fmt.Fprintf(&b, "gateway = %s\n", q.quote("[ipfs] gateway", c.IPFS.Gateway))
		}
	}
	if c.Vault != nil {
		marshalFields(&b, &q, "vault", c.Vault.fields())
	}
	if c.KMS != nil {
		marshalFields(&b, &q, "kms", c.KMS.fields())
	}
	if q.err != nil {
		return nil, fmt.Errorf("the configuration cannot be saved: %w", q.err)
	}
	return []byte(b.String()), nil
}

// Load reads the configuration of a workspace directory. A missing file
// returns an error satisfying errors.Is(err, os.ErrNotExist). Errors name the
// file. The file is read through one checked descriptor, and Untrusted says
// whether it may name a Vault or KMS backend (SPO-Xunlock-PRE-050).
func Load(dir string) (Config, error) { return load(dir, false) }

// LoadMigrating is Load for the command that names a provider: it accepts a file
// that still configures the removed provider and leaves that out
// (Config.RemovedProvider). Every other command gets the error of Load.
func LoadMigrating(dir string) (Config, error) { return load(dir, true) }

func load(dir string, migrating bool) (Config, error) {
	p := Path(dir)
	data, untrusted, err := readFile(p)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return Config{}, err
	}
	doc, perr := parseDocument(data)
	if perr != nil {
		return Config{}, fmt.Errorf("%s: %w", p, perr)
	}
	used, eerr := doc.overlay()
	if eerr != nil {
		return Config{}, eerr
	}
	if missing && doc.section("").find("network") < 0 {
		return Config{}, err // no file, and the environment does not stand in for one
	}
	c, derr := decode(doc, migrating)
	if errors.Is(derr, ErrIncomplete) {
		return Config{}, fmt.Errorf("%s has settings but does not say which network: %w. Run spo init, which adds it, or set SPO_NETWORK", p, derr)
	}
	if derr != nil && len(used) > 0 {
		if s := derr.Error(); strings.Contains(s, "line 0: ") { // no line of the file: a variable
			derr = errors.New(strings.ReplaceAll(s, "line 0: ", ""))
		}
		return Config{}, fmt.Errorf("%s with %s: %w", p, strings.Join(used, ", "), derr)
	}
	if derr != nil {
		return Config{}, fmt.Errorf("%s: %w", p, derr)
	}
	c.Untrusted = untrusted
	return c, nil
}

// Create writes a new configuration file (mode 0600) and refuses to replace
// an existing one. Only a file that has settings but neither a network nor a mode, such
// as one with a [tui] section alone, is completed: what it has is kept.
func Create(dir string, c Config) error {
	p := Path(dir)
	if done, err := complete(p, &c); err != nil || done {
		return err
	}
	data, err := Marshal(c)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	return f.Close()
}

// complete adds c to the settings of a file that says no network and no mode. done is
// false for every other file, and for one that others can change.
func complete(p string, c *Config) (done bool, err error) {
	data, untrusted, err := readFile(p)
	if err != nil || (Config{Untrusted: untrusted}).RewriteRefusal() != nil {
		return false, nil
	}
	doc, err := parseDocument(data)
	if err != nil || len(doc.sections) == 0 {
		return false, nil
	}
	if top := doc.section(""); top != nil && len(top.entries) > 0 {
		return false, nil
	}
	add, err := Marshal(*c)
	if err != nil {
		return false, err
	}
	more, err := parseDocument(add)
	if err != nil {
		return false, err
	}
	for _, sec := range more.sections {
		if doc.section(sec.name) == nil {
			doc.sections = append(doc.sections, sec)
			continue
		}
		for _, e := range sec.entries {
			doc.set(setting{section: sec.name, key: e.key}, e.val)
		}
	}
	slices.SortStableFunc(doc.sections, func(a, b *section) int { // the keys without a section stand first
		return min(len(a.name), 1) - min(len(b.name), 1)
	})
	if _, err := decode(doc, false); err != nil {
		return false, fmt.Errorf("%s: %w", p, err)
	}
	text, err := doc.text()
	if err != nil {
		return false, err
	}
	return true, replace(p, text)
}

// Save replaces the configuration file atomically (write beside, rename). It
// refuses settings read from an untrusted file (c.RewriteRefusal) and, checking
// the file on disk again, a file that is untrusted now, whatever c says
// (SPO-Xunlock-PRE-051): nothing is written then.
func Save(dir string, c Config) error {
	if err := c.RewriteRefusal(); err != nil {
		return err
	}
	p := Path(dir)
	old, untrusted, err := readFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := (Config{Untrusted: untrusted}).RewriteRefusal(); err != nil {
			return err
		}
	}
	data, err := Marshal(c)
	if err != nil {
		return err
	}
	if data, err = withoutEnv(data, old); err != nil {
		return err
	}
	return replace(p, data)
}

func replace(p string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func (c Config) koiosOverride() string {
	if c.Koios == nil {
		return ""
	}
	return c.Koios.URL
}

// hasActiveChar is true for a string with a character a terminal acts on or
// that changes what a reader sees. The set is tomlsubset.ActiveRune, the one the
// file's parser and writer use.
func hasActiveChar(s string) bool { return tomlsubset.HasActive(s) }

// tuiLooks are the values of the [tui] keys of the look.
var tuiLooks = map[string][]string{
	"theme":  {"auto", "dark", "light", "mono"},
	"glyphs": {"auto", "unicode", "ascii"},
	"motion": {"on", "off"},
	"cards":  {"off", "on"}, "activity": {"off", "on"}, "companion": {"off", "on"},
}

// setLook sets one of the [tui] keys that are a word, refusing any other value.
//
// spec: SPO-Xmail-IF-705, SPO-Xmail-IF-730
func (t *TUI) setLook(key string, v value) error {
	s, err := v.str("tui." + key)
	if err != nil {
		return err
	}
	if !slices.Contains(tuiLooks[key], s) {
		return fmt.Errorf("line %d: [tui] %s is one of %s", v.line, key, `"`+strings.Join(tuiLooks[key], `", "`)+`"`)
	}
	switch key {
	case "theme":
		t.Theme = s
	case "glyphs":
		t.Glyphs = s
	case "motion":
		t.Motion = s
	case "cards":
		t.Cards = s
	case "activity":
		t.Activity = s
	default:
		t.Companion = s
	}
	return nil
}
