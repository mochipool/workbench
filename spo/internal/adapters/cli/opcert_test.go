package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/providerport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

type cliIssuer struct{}

func (cliIssuer) Profile() custody.Profile {
	return custody.NewProfile("fake").Allow(custody.RolePoolCold, custody.OpIssueOpCert)
}

// cliCold is the cold key of the workspace these tests write.
var cliCold = ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))

func (cliIssuer) IssueOpCert(_ context.Context, _ custody.Key[custody.PoolCold], req signatureport.OpCertRequest) ([]byte, error) {
	m := append([]byte(nil), req.KesVKey...)
	m = binary.BigEndian.AppendUint64(m, req.Counter)
	m = binary.BigEndian.AppendUint64(m, req.KesPeriod)
	head := func(major byte, n uint64) []byte {
		if n < 24 {
			return []byte{major<<5 | byte(n)}
		}
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
	b := []byte{0x82, 0x84}
	b = append(append(b, head(2, 32)...), req.KesVKey...)
	b = append(b, head(0, req.Counter)...)
	b = append(b, head(0, req.KesPeriod)...)
	b = append(append(b, head(2, 64)...), ed25519.Sign(cliCold, m)...)
	b = append(append(b, head(2, 32)...), cliCold.Public().(ed25519.PublicKey)...)
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: pool.TypeOpCert, CborHex: hex.EncodeToString(b)}), nil
}

type cliDir struct{}

func (cliDir) SignerFor(custody.KeyRef) (keyport.Signer, error) { return cliIssuer{}, nil }

// Connected implements keyport.SignerDirectory.
func (d cliDir) Connected(k custody.KeyRef) ([]keyport.ConnectedSigner, error) {
	return keyport.ConnectedVia(d, k)
}

type cliTip struct{}

func (cliTip) Source() chain.Source                   { return "fake" }
func (cliTip) Tip(context.Context) (chain.Tip, error) { return chain.Tip{Slot: 129600 * 5}, nil }

type cliGenesis struct{}

func (cliGenesis) Genesis(context.Context) (chain.Genesis, error) {
	return chain.Genesis{SlotLength: time.Second, SlotsPerKESPeriod: 129600, MaxKESEvolutions: 62}, nil
}

// cliCounters answers like a chain that has seen no block from the pool,
// unless unknown is set.
type cliCounters struct{ unknown bool }

func (cliCounters) Source() chain.Source { return "fake chain" }
func (c cliCounters) OpCertCounter(context.Context, chain.PoolID) (chain.Reading[uint64], error) {
	if c.unknown {
		return chain.Unknown[uint64]("offline"), nil
	}
	return chain.None[uint64](), nil
}

type cliClock struct{}

func (cliClock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

// memConfig is an in-memory ConfigOps keyed by directory.
func memConfig(cfgs map[string]WorkspaceConfig) ConfigOps {
	presets := map[string]NetworkPreset{
		"preview": {Name: "preview", Magic: "2", KoiosURL: "https://preview.koios.rest/api/v1"},
		"preprod": {Name: "preprod", Magic: "1", ByronToShelleyEpochs: 4, KoiosURL: "https://preprod.koios.rest/api/v1"},
	}
	return ConfigOps{
		Load: func(dir string) (WorkspaceConfig, error) {
			if c, ok := cfgs[dir]; ok {
				return c, nil
			}
			return WorkspaceConfig{}, os.ErrNotExist
		},
		Create:   func(dir string, c WorkspaceConfig) error { cfgs[dir] = c; return nil },
		Save:     func(dir string, c WorkspaceConfig) error { cfgs[dir] = c; return nil },
		Preset:   func(n string) (NetworkPreset, bool) { p, ok := presets[n]; return p, ok },
		Networks: func() []string { return []string{"preprod", "preview"} },
		Providers: func(dir string) providerport.Settings {
			return memProviders{cfgs, dir}
		},
	}
}

// memProviders are the provider settings of memConfig. It writes whatever it is given:
// what must not be written is the use case's to refuse.
type memProviders struct {
	cfgs map[string]WorkspaceConfig
	dir  string
}

func (m memProviders) Edit(_ bool, change func(*providerport.Providers) error) error {
	c, ok := m.cfgs[m.dir]
	if !ok {
		return providerport.ErrNoSettings
	}
	p := providerport.Providers{Koios: (*providerport.Koios)(c.Koios), Ogmios: (*providerport.Ogmios)(c.Ogmios), Node: (*providerport.Node)(c.Node),
		Order: c.Order, Network: c.Network, Mode: c.Mode, Refusal: c.RewriteRefusal}
	if err := change(&p); err != nil {
		return err
	}
	c.Koios, c.Ogmios, c.Node, c.Order = (*KoiosConfig)(p.Koios), (*OgmiosConfig)(p.Ogmios), (*NodeConfig)(p.Node), p.Order
	m.cfgs[m.dir] = c
	return nil
}

type wired struct {
	got  WireOptions
	unk  bool
	seen bool
}

func (w *wired) wire(_ ports.Store, o WireOptions) (*Env, error) {
	w.got, w.seen = o, true
	env := &Env{Mode: o.Mode, Signers: cliDir{}, SignerKinds: []keyport.Signer{cliIssuer{}}, KesKeys: fakeKeyGen{},
		Clock: cliClock{}, AllowUnverified: o.Mode == ModeOffline}
	if o.Genesis.Shelley != "" {
		env.Genesis = cliGenesis{}
	}
	switch o.Mode {
	case ModeOffline:
		if o.Genesis.ByronEpochs > 0 && o.Genesis.Byron == "" {
			env.Absent(CapTip, "the offline slot needs a Byron genesis")
		} else {
			env.Tip = cliTip{}
		}
		env.OpCertCounters = cliCounters{unknown: true}
	case ModeLight:
		env.Tip, env.OpCertCounters = cliTip{}, cliCounters{unknown: w.unk}
	case ModeOnline:
		for _, c := range []Cap{CapTip, CapOpCertCount} {
			env.Absent(c, "online mode needs a cardano-node socket adapter, which is not built yet")
		}
	}
	return env, nil
}

func opcertDeps(out *bytes.Buffer, cfgs map[string]WorkspaceConfig, w *wired) Deps {
	return Deps{
		Out: out, Err: out,
		Config:       memConfig(cfgs),
		OpenUpstream: plainstore.Upstream,
		Wire:         w.wire,
		Genesis: func(n string) (string, string, bool) {
			if n == "preview" {
				return "/bundled/shelley.json", "", true
			}
			return "", "", false
		},
	}
}

func runWith(t *testing.T, d Deps, args ...string) error {
	t.Helper()
	root := NewRoot(d)
	root.SetArgs(append([]string{"--upstream-layout"}, args...))
	return root.ExecuteContext(context.Background())
}

func seedPool(t *testing.T, dir string) {
	t.Helper()
	w := func(n, c string) { os.WriteFile(filepath.Join(dir, n), []byte(c), 0o400) }
	w("p.node.vkey", `{"type":"StakePoolVerificationKey_ed25519","cborHex":"5820`+hex.EncodeToString(cliCold.Public().(ed25519.PublicKey))+`"}`)
	w("p.node.skey", "x")
	w("p.kes.counter", "000\n")
	w("p.kes.counter-next", "000\n")
	w("p.kes-000.vkey", `{"type":"KesVerificationKey_ed25519_kes_2^6","cborHex":"5820`+strings.Repeat("22", 32)+`"}`)
}

// spec: SPO-04d-IF-001, SPO-04d-IF-002
//
// Decisions: the pool is the one required argument (IF-001); the counter is
// the explicit flag --counter (IF-002) and is a number or the command is
// refused by the parser. With no config.toml and no --offline the mode is
// unknown, so the command refuses before it touches the workspace; online
// mode names the adapter that is missing.
func TestOpcertIssueArguments(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	cfgs := map[string]WorkspaceConfig{}
	d := opcertDeps(&out, cfgs, &wired{})
	for _, args := range [][]string{
		{"-C", dir, "pool", "opcert", "issue"},
		{"-C", dir, "pool", "opcert", "issue", "p", "--offline"},                                                             // no genesis, no config
		{"-C", dir, "pool", "opcert", "issue", "p", "--shelley-genesis", "g.json"},                                           // no config, not offline
		{"-C", dir, "pool", "opcert", "issue", "p", "--offline", "--shelley-genesis", "g", "--counter", "x"},                 // not a number
		{"-C", dir, "pool", "opcert", "issue", "p", "--offline", "--shelley-genesis", "g", "--byron-to-shelley-epochs", "4"}, // Byron needs a file
	} {
		if err := runWith(t, d, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	cfgs[dir] = WorkspaceConfig{Network: "preview", Mode: ModeOnline}
	err := runWith(t, d, "-C", dir, "pool", "opcert", "issue", "p")
	if err == nil || !strings.Contains(err.Error(), "node socket adapter") {
		t.Errorf("online: %v", err)
	}
}

// spec: SPO-04d-SEC-001, SPO-04d-OUT-003
func TestOpcertIssueOfflineAndNewCounter(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	seedPool(t, dir)
	w := &wired{}
	d := opcertDeps(&out, map[string]WorkspaceConfig{}, w)

	args := []string{"-C", dir, "pool", "opcert", "issue", "p", "--offline", "--shelley-genesis", "g.json"}
	if err := runWith(t, d, args...); err == nil {
		t.Fatal("issued without a counter")
	}
	if err := runWith(t, d, "-C", dir, "pool", "opcert", "new-counter", "p"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runWith(t, d, args...); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "counter 0 for KES period 5") || !strings.Contains(out.String(), "not checked against the chain") {
		t.Errorf("output:\n%s", out.String())
	}
	if w.got.Mode != ModeOffline || w.got.Genesis.Shelley != "g.json" {
		t.Errorf("wiring %+v", w.got)
	}
	// spec: SPO-04d-SEC-001
	// The report shows the certificate's name, counters and expiry only.
	if strings.Contains(out.String(), "skey") || strings.Contains(out.String(), "5820") {
		t.Errorf("key material in the report:\n%s", out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "p.kes.counter-next")); string(b) != "001\n" {
		t.Errorf("counter-next %q", b)
	}
}

// The certificate for a KES agent's key is written to a new file; nothing that is
// refused leaves a file, asks for anything or shows what a wrong file held.
//
// spec: SPO-Xcustody-IF-020, SPO-Xcustody-PRE-036
func TestOpcertIssueForAKesAgent(t *testing.T) {
	var out bytes.Buffer
	dir, files := t.TempDir(), t.TempDir()
	seedPool(t, dir)
	d := opcertDeps(&out, map[string]WorkspaceConfig{}, &wired{})
	at := func(n string) string { return filepath.Join(files, n) }
	write := func(n string, b []byte) string {
		if err := os.WriteFile(at(n), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return at(n)
	}
	vkey := write("kes.vkey", pool.KesVKeyEnvelope(bytes.Repeat([]byte{7}, 32)))
	skey := write("kes.skey", []byte(`{"type":"KesSigningKey_ed25519_kes_2^6","description":"","cborHex":"590260`+strings.Repeat("cd", 608)+`"}`))
	old := write("old.opcert", []byte("old"))
	issue := func(more ...string) error {
		out.Reset()
		return runWith(t, d, append([]string{"-C", dir, "pool", "opcert", "issue", "p", "--offline", "--shelley-genesis", "g.json"}, more...)...)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--kes-vkey-file", vkey}, "out"},
		{[]string{"--out", at("a")}, "kes-vkey-file"},
		{[]string{"--kes-vkey-file", "", "--out", at("a")}, "both name a file"},
		{[]string{"--kes-vkey-file", skey, "--out", at("a")}, "SIGNING key"},
		{[]string{"--kes-vkey-file", old, "--out", at("a")}, "not a KES verification key"},
		{[]string{"--kes-vkey-file", vkey, "--out", old}, "exists"},
		{[]string{"--kes-vkey-file", vkey, "--out", at("a")}, "issue counter"}, // the pool has none yet
	} {
		err := issue(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
		if err != nil && strings.Contains(err.Error()+out.String(), "cdcd") {
			t.Errorf("%v: the signing key is shown", c.args)
		}
		if _, serr := os.Stat(at("a")); !os.IsNotExist(serr) {
			t.Errorf("%v: a refusal left the certificate file", c.args)
		}
	}
	if b, _ := os.ReadFile(old); string(b) != "old" {
		t.Error("a file that was there is changed")
	}
	if err := runWith(t, d, "-C", dir, "pool", "opcert", "new-counter", "p"); err != nil {
		t.Fatal(err)
	}
	if err := issue("--kes-vkey-file", vkey, "--out", at("node.opcert")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"p.node-001.opcert with counter 0 for KES period 5", "KES key 000 of this workspace waited", "held elsewhere", "install-key --opcert-file " + at("node.opcert")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
	b, err := os.ReadFile(at("node.opcert"))
	if err != nil {
		t.Fatal(err)
	}
	if oc, err := pool.ParseOpCert(b); err != nil || oc.KesVKey != [32]byte(bytes.Repeat([]byte{7}, 32)) {
		t.Errorf("%+v %v", oc, err)
	}
	if stored, _ := os.ReadFile(filepath.Join(dir, "p.node-001.opcert")); !bytes.Equal(stored, b) {
		t.Error("the file is not the stored certificate")
	}
}

// Light mode enforces the chain check; the genesis comes from the bundle
// unless a flag overrides it; the preset gives the Byron epochs.
func TestOpcertIssueLightMode(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	seedPool(t, dir)
	cfgs := map[string]WorkspaceConfig{dir: {Network: "preview", Mode: ModeLight, Koios: &KoiosConfig{}}}
	w := &wired{}
	d := opcertDeps(&out, cfgs, w)
	if err := runWith(t, d, "-C", dir, "pool", "opcert", "new-counter", "p"); err != nil {
		t.Fatal(err)
	}
	if err := runWith(t, d, "-C", dir, "pool", "opcert", "issue", "p", "--single-source"); err != nil {
		t.Fatal(err)
	}
	if w.got.Mode != ModeLight || w.got.Genesis.Shelley != "/bundled/shelley.json" || w.got.Config.Network != "preview" {
		t.Errorf("wiring %+v", w.got)
	}
	if !strings.Contains(out.String(), "checked against the chain (fake chain)") {
		t.Errorf("output:\n%s", out.String())
	}

	// A provider that cannot answer stops the issue; it is never read as "no blocks".
	w.unk = true
	for _, n := range []string{"p.kes.counter", "p.kes.counter-next", "p.node.vkey", "p.node.skey", "p.kes-000.vkey"} {
		os.Remove(filepath.Join(dir, n))
	}
	seedPool(t, dir)
	err := runWith(t, d, "-C", dir, "pool", "opcert", "issue", "p", "--counter", "0")
	if err == nil || !strings.Contains(err.Error(), "could not be determined") {
		t.Errorf("unknown chain: %v", err)
	}

	// --offline overrides the workspace mode for one invocation.
	w.seen = false
	if err := runWith(t, d, "-C", dir, "pool", "opcert", "issue", "p", "--counter", "0", "--offline"); err != nil {
		t.Fatal(err)
	}
	if w.got.Mode != ModeOffline {
		t.Errorf("mode %q", w.got.Mode)
	}
}

// A network the wiring has no genesis values of needs the flag, and the error says
// so.
func TestOpcertIssueNeedsGenesisOfAnUnknownNetwork(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	cfgs := map[string]WorkspaceConfig{dir: {Network: "preprod", Mode: ModeLight, Koios: &KoiosConfig{}}}
	err := runWith(t, opcertDeps(&out, cfgs, &wired{}), "-C", dir, "pool", "opcert", "issue", "p")
	if err == nil || !strings.Contains(err.Error(), "--shelley-genesis") || !strings.Contains(err.Error(), "built in") {
		t.Errorf("got %v", err)
	}
}
