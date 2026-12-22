package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/test/netguard"
)

const paramsLoopback = "127.0.0.1:2"

// ownHosts is the Koios stand-in with the parameters document at another host
// of the operator's, and Koios' own parameters. The network's hosted document
// (uptime.live) fails the test.
type ownHosts struct {
	*koiosStandIn
	seen []string
}

func (o *ownHosts) RoundTrip(req *http.Request) (*http.Response, error) {
	o.seen = append(o.seen, req.URL.Host+req.URL.Path)
	switch {
	case req.URL.Host == "uptime.live":
		o.t.Errorf("the default host was asked: %s", req.URL)
	case req.URL.Host == paramsLoopback:
		r2 := req.Clone(req.Context())
		r2.URL.Host = "uptime.live" // the stand-in's name for the document
		return o.koiosStandIn.RoundTrip(r2)
	case req.URL.Path == "/api/v1/epoch_params":
		b, err := os.ReadFile("../../internal/adapters/koios/testdata/epoch_params.json")
		if err != nil {
			return nil, err
		}
		return o.respond(200, b, req), nil
	}
	return o.koiosStandIn.RoundTrip(req)
}

func newOwnHosts(t *testing.T, toml string) (*ownHosts, string) {
	t.Helper()
	o := &ownHosts{koiosStandIn: &koiosStandIn{t: t}}
	old := http.DefaultTransport
	http.DefaultTransport = o
	t.Cleanup(func() { http.DefaultTransport = old })
	dir := copyWorkspace(t)
	writeToml(t, dir, "network = \"preview\"\nmode = \"light\"\n"+toml)
	return o, dir
}

func writeToml(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "spo.toml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wireDir(t *testing.T, dir string, errw *bytes.Buffer) *cli.Env {
	t.Helper()
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := presetFor(cfg.Network)
	env, err := wireTo(errw, nil, cli.WireOptions{Workspace: dir, Config: cfg, HaveConfig: true, Mode: cfg.Mode, Preset: p,
		TransferFile: filepath.Join(dir, cli.TransferFileName)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)
	return env
}

// With every setting given, a light workspace contacts the operator's hosts and
// none of the defaults.
//
// spec: SPO-Xhosts-IF-001, SPO-Xhosts-INV-003, SPO-Xhosts-OUT-001, SPO-Xhosts-OUT-002
func TestALightWorkspaceContactsOnlyTheHostsItNames(t *testing.T) {
	var gateway []string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateway = append(gateway, r.URL.Path)
		w.Write([]byte(`{"a":1}`))
	}))
	defer gw.Close()
	o, dir := newOwnHosts(t, "[koios]\nurl = \"http://"+koiosLoopback+"/api/v1\"\nparameters_url = \"http://"+paramsLoopback+"/p.json\"\n"+
		"[handles]\nurl = \"http://127.0.0.1:3\"\n[registry]\nurl = \"http://127.0.0.1:4/metadata\"\n[ipfs]\ngateway = \""+gw.URL+"/ipfs/\"\n"+
		"[tailcat]\nderp_map_url = \"http://127.0.0.1:5/derp.json\"\n")
	_, addr := importWallet(t, dir)

	out, err := withPass(t, dir, testPass, "offline", "new")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "light-parameters "+paramsLoopback)
	if out, err = withPass(t, dir, testPass, "wallet", "send", walletName, addr, "5000000", "--yes", "--shelley-genesis", writeGenesis(t)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !slices.Contains(o.seen, paramsLoopback+"/p.json") || len(o.submitted) != 1 {
		t.Errorf("asked %v, submitted %d", o.seen, len(o.submitted))
	}

	var said bytes.Buffer
	env := wireDir(t, dir, &said)
	if _, err := env.AnchorFetcher.Fetch(context.Background(), "ipfs://Qm1/a.json"); err != nil || len(gateway) != 1 || gateway[0] != "/ipfs/Qm1/a.json" {
		t.Errorf("the gateway was asked for %v: %v", gateway, err)
	}
	mustHave(t, said.String(), "the IPFS gateway ([ipfs] gateway in spo.toml names another)")

	if out, err = exec(t, nil, "-C", dir, "capabilities"); err != nil {
		t.Fatal(err)
	}
	mustHave(t, out, "Hosts that commands can contact here:", "http://"+paramsLoopback+"/p.json", "http://127.0.0.1:3", "http://127.0.0.1:4/metadata", gw.URL, "http://127.0.0.1:5/derp.json")
	if strings.Contains(out, "a default you did not choose") {
		t.Errorf("a default is left:\n%s", out)
	}

	// naming Koios again keeps where the parameters come from
	if out, err = exec(t, nil, "-C", dir, "provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "spo.toml")); !strings.Contains(string(b), "parameters_url = \"http://"+paramsLoopback) {
		t.Errorf("the setting was dropped:\n%s", b)
	}
}

// parameters_url = "provider": Koios answers for the parameters, and what only
// the hosted document holds is refused with the reason, never made up.
//
// spec: SPO-Xhosts-IF-001, SPO-Xhosts-INV-002, SPO-01workOffline-EXT-002
func TestParametersFromTheProviderItself(t *testing.T) {
	o, dir := newOwnHosts(t, "[koios]\nurl = \"http://"+koiosLoopback+"/api/v1\"\nparameters_url = \"provider\"\n")
	_, addr := importWallet(t, dir)
	out, err := withPass(t, dir, testPass, "wallet", "send", walletName, addr, "5000000", "--yes", "--shelley-genesis", writeGenesis(t))
	if err != nil || len(o.submitted) != 1 {
		t.Fatalf("%v\n%s", err, out)
	}
	if !slices.Contains(o.seen, koiosLoopback+"/api/v1/epoch_params") {
		t.Errorf("the parameters did not come from Koios: %v", o.seen)
	}
	out, err = withPass(t, dir, testPass, "offline", "new")
	if err == nil || !strings.Contains(err.Error(), "cannot be used offline") {
		t.Errorf("a transfer file from Koios' own names: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, cli.TransferFileName)); err == nil {
		t.Error("a transfer file was written")
	}
	env := wireDir(t, dir, new(bytes.Buffer))
	for _, c := range []cli.Cap{cli.CapConstitution, cli.CapLastEnacted} {
		if env.Has(c) || !strings.Contains(env.Reason(c), "parameters_url") {
			t.Errorf("%s: %v %q", c, env.Has(c), env.Reason(c))
		}
	}
}

// Ogmios before Koios answers for the parameters and the constitution too.
//
// spec: SPO-Xhosts-INV-002
func TestParametersFromTheProviderWithOgmiosFirst(t *testing.T) {
	_, dir := newOwnHosts(t, "[koios]\nparameters_url = \"provider\"\n[ogmios]\nurl = \"http://"+ogmiosLoopback+"\"\n[provider]\norder = \"ogmios,koios\"\n")
	env := wireDir(t, dir, new(bytes.Buffer))
	for _, c := range []cli.Cap{cli.CapParams, cli.CapConstitution} {
		if !strings.HasPrefix(string(env.Source(c)), "ogmios") {
			t.Errorf("%s comes from %q", c, env.Source(c))
		}
	}
}

// "off" switches a host off.
//
// spec: SPO-Xhosts-IF-002, SPO-Caddr-PRE-007
func TestHostsSwitchedOff(t *testing.T) {
	_, dir := newOwnHosts(t, "[koios]\n[handles]\nurl = \"off\"\n[ipfs]\ngateway = \"off\"\n[registry]\nurl = \"off\"\n")
	env := wireDir(t, dir, new(bytes.Buffer))
	if _, err := env.AnchorFetcher.Fetch(context.Background(), "ipfs://Qm1"); err == nil || !strings.Contains(err.Error(), "[ipfs] gateway") {
		t.Errorf("ipfs: %v", err)
	}
	if _, err := env.Handles.Resolve(context.Background(), "$sub@name"); err == nil || !strings.Contains(err.Error(), "[handles] url") {
		t.Errorf("a sub-handle: %v", err)
	}
	if env.Has(cli.CapTokenRegistry) || !strings.Contains(env.Reason(cli.CapTokenRegistry), "switched off") {
		t.Errorf("registry: %q", env.Reason(cli.CapTokenRegistry))
	}
	for _, h := range env.Hosts {
		if strings.Contains(h.URL, "handle.me") || strings.Contains(h.URL, "ipfs") {
			t.Errorf("still listed: %+v", h)
		}
	}
}

// Offline mode contacts nothing, with every section of spo.toml filled in and
// every command of the tree run: netguard sees no attempt, and no HTTP request
// is made. The wiring holds no reader of a host.
//
// spec: SPO-Xhosts-INV-001
func TestOfflineModeContactsNoHost(t *testing.T) {
	web := installWeb(t)
	dir := copyWorkspace(t)
	importWallet(t, dir)
	config := "network = \"mainnet\"\nmode = \"offline\"\n[koios]\n[ogmios]\nurl = \"https://ogmios.spo-hosts-test.net\"\n[node]\naddress = \"tcp://node.spo-hosts-test.net:3001\"\n[handles]\n[ipfs]\n[registry]\n[tailcat]\n"
	writeToml(t, dir, config)
	env := wireDir(t, dir, new(bytes.Buffer))
	if len(env.Hosts) != 0 || env.AnchorFetcher != nil || env.Metadata != nil || env.Registry != nil || env.Submitter != nil || env.OwnUtxos != nil {
		t.Errorf("a reader of a host is wired: %+v", env.Hosts)
	}
	if _, err := env.Handles.Resolve(context.Background(), "$name"); err == nil {
		t.Error("a handle was resolved")
	}
	if _, err := env.Party.Link.Start(context.Background(), cli.LinkConfig{}); err != errOfflineLink {
		t.Errorf("the link: %v", err)
	}
	if _, err := env.Party.Link.NewAddress(context.Background(), ""); err != errOfflineLink {
		t.Errorf("the link address: %v", err)
	}
	if _, err := env.Party.Tailcat.NewServer(cli.TailcatServerConfig{}); err != errOfflineLink {
		t.Errorf("party serve: %v", err)
	}
	if _, err := env.Party.Tailcat.NewClient(cli.TailcatClientConfig{}); err != errOfflineLink {
		t.Errorf("party connect: %v", err)
	}
	out, err := exec(t, nil, "-C", dir, "capabilities")
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, out, "none: offline mode makes no network request")

	before := len(netguard.Attempts())
	t.Chdir(t.TempDir()) // a command given a word as a file writes it here
	ran := 0
	for _, path := range leaves(cli.NewRoot(newDeps(&bytes.Buffer{}, &bytes.Buffer{}, &fakeTerm{}))) {
		switch strings.Join(path, " ") {
		case "tui", "mode set", "provider set", "provider order", "init", "completion bash", "completion zsh", "completion fish", "completion powershell":
			continue // the screen, and what changes the configuration under test
		}
		for _, words := range [][]string{nil, {walletName}, {walletName, "$name"}, {walletName, destAddress, "1000000"}} {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			f, fd := fdIn(t, testPass+"\n")
			var b bytes.Buffer
			root := cli.NewRoot(newDeps(&b, &b, &fakeTerm{out: &b}))
			root.SetArgs(append(append([]string{"-C", dir, "--passphrase-fd", fd}, path...), words...))
			_ = root.ExecuteContext(ctx) // most refuse: what matters is what they ask
			if ctx.Err() != nil {
				t.Errorf("%v %v did not end", path, words)
			}
			cancel()
			f.Close()
			ran++
		}
	}
	if ran < 400 {
		t.Errorf("only %d runs: the walk no longer covers the tree", ran)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "spo.toml")); string(b) != config {
		t.Errorf("a command of the walk changed the configuration:\n%s", b)
	}
	if a := netguard.Attempts(); len(a) != before || len(web.calls()) != 0 {
		t.Errorf("offline mode tried to reach %v, %v", a[before:], web.calls())
	}
}

func leaves(root *cobra.Command) (out [][]string) {
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		if c.Runnable() && len(path) > 0 {
			out = append(out, slices.Clone(path))
		}
		for _, s := range c.Commands() {
			walk(s, append(slices.Clone(path), s.Name()))
		}
	}
	walk(root, nil)
	return out
}

// The relay map's host is said once, before the first request.
//
// spec: SPO-Xhosts-OUT-002
func TestTheRelayMapsHostIsSaid(t *testing.T) {
	for setting, want := range map[string]string{
		"":                                "\"tailcat.dev\", the default of the tunnel (not a host you configured; [tailcat] derp_map_url names another)",
		"https://relays.example/map.json": "\"relays.example\", which [tailcat] derp_map_url names",
	} {
		var b bytes.Buffer
		m := newRelayMap(cli.ModeLight, &b)
		if m.open(setting) != nil || m.open(setting) != nil {
			t.Fatal("refused in light mode")
		}
		if strings.Count(b.String(), "\n") != 1 || !strings.Contains(b.String(), want) {
			t.Errorf("%q: %q", setting, b.String())
		}
	}
}

// The page names the host the tunnel library has compiled in (archtest compares
// the other built-in hosts).
//
// spec: SPO-Xhosts-OUT-001
func TestTheTunnelsDefaultHostIsOnThePage(t *testing.T) {
	page, err := os.ReadFile("../../../docs/reference/hosts.md")
	if err != nil {
		t.Skip("the documentation is not beside the module")
	}
	if h, _ := endpoint.Host(tailcat.DefaultDERPMapURL); h == "" || !strings.Contains(string(page), "| `"+h+"` |") {
		t.Errorf("docs/reference/hosts.md has no row for %q", h)
	}
}
