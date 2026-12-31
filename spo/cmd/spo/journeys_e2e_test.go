package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/tstest/integration"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/systemclock"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

// The ten user journeys of ADR 0016, each from an empty directory to its outcome,
// with the commands an operator types and nothing else: no test here reaches into
// a store. docs/explanation/user-journeys.md describes them and names these tests.
//
// What stands in: Koios (koiosStandIn), the bucket (s3stand), the authenticator
// (fakefido) and the relay, which is a private one in this process that the
// operators name in config.toml, as a group with its own DERP does. All peers run in
// one process on one host. Nothing here shows that two machines behind two routers
// find each other, or what a real device does.

// operator is a person with a computer: a directory, and a paper with groups.
type operator struct {
	t        *testing.T
	name     string
	dir      string
	genesis  string
	groups   string // the first four groups of the own fingerprint
	recovery string
	procs    *procWorld // set: every command is a process of its own (procs_e2e_test.go)
}

// newOperator runs spo init in an empty directory.
func newOperator(t *testing.T, name, mode string) *operator {
	t.Helper()
	o := &operator{t: t, name: name, dir: filepath.Join(t.TempDir(), name), genesis: writeGenesis(t)}
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	rf, rfd := fdOut(t)
	out, err := exec(t, &fakeTerm{}, "-C", o.dir, "init", "--network", "preview", "--mode", mode, "--yes", "--passphrase-fd", pfd, "--recovery-key-fd", rfd)
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if o.recovery = strings.TrimSpace(contents(rf)); !recoveryKeyRE.MatchString(o.recovery) {
		t.Fatal("no recovery key")
	}
	mustHave(t, out, "Created workspace", "Next:", "wallet new NAME --stake")
	return o
}

// newPeers are operators in light mode who can reach each other.
func newPeers(t *testing.T, derp string, names ...string) []*operator {
	t.Helper()
	var out []*operator
	for _, n := range names {
		o := newOperator(t, n, "light")
		o.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
		o.setting("\n[tailcat]\nderp_map_url = \"" + derp + "\"\n")
		out = append(out, o)
	}
	return out
}

// setting adds a section to config.toml, which an operator edits by hand.
func (o *operator) setting(s string) {
	o.t.Helper()
	f, err := os.OpenFile(filepath.Join(o.dir, "config.toml"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		o.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		o.t.Fatal(err)
	}
}

// try runs a command and types lines at its questions; the passphrase is typed
// wherever it is asked.
func (o *operator) try(lines []string, args ...string) (string, error) {
	o.t.Helper()
	if o.procs != nil {
		return o.procs.run(o.t, o.name, o.dir, lines, args...)
	}
	return party3(o.t, o.dir, lines, []string{testPass}, args...)
}

func (o *operator) do(args ...string) string { o.t.Helper(); return o.answer(nil, args...) }

func (o *operator) answer(lines []string, args ...string) string {
	o.t.Helper()
	out, err := o.try(lines, args...)
	if err != nil {
		o.t.Fatalf("%s: spo %v: %v\n%s", o.name, args, err, out)
	}
	return out
}

// g adds the genesis file, which the release's toolchain manifest names for a real
// operator.
func (o *operator) g(args ...string) []string { return append(args, "--shelley-genesis", o.genesis) }

func (o *operator) refused(want string, args ...string) {
	o.t.Helper()
	out, err := o.try(nil, args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		o.t.Errorf("%s: spo %v: want an error with %q, have %v\n%s", o.name, args, want, err, out)
	}
}

func (o *operator) start(args ...string) *bg {
	o.t.Helper()
	if o.procs != nil {
		return o.procs.start(o.t, o.name, o.dir, o.g(args...)...).bg
	}
	return startBg(o.t, o.dir, o.g(args...)...)
}

func (o *operator) identity() {
	o.t.Helper()
	out := o.do("party", "init", "--label", o.name)
	mustHave(o.t, out, "tailcat node key") // light mode: no flag to know about
	o.groups = first4(o.t, out)
}

func (o *operator) wallet(name string) (payment, stake string) {
	o.t.Helper()
	for _, m := range addrLine.FindAllStringSubmatch(o.do("wallet", "new", name, "--stake"), -1) {
		switch m[1] {
		case "Payment address":
			payment = m[2]
		case "Stake address":
			stake = m[2]
		}
	}
	if payment == "" || stake == "" {
		o.t.Fatal("no addresses")
	}
	return payment, stake
}

// meet is the exchange with sealed cards: an identity and a card each way, and each
// reads four groups to the other over the phone. roles are what b gives a.
func meet(a, b *operator, roles ...string) {
	a.t.Helper()
	dir := a.t.TempDir()
	id, back, forth := filepath.Join(dir, "a.id"), filepath.Join(dir, "b.card"), filepath.Join(dir, "a.card")
	a.do("party", "export", id)
	lines := []string{a.groups}
	if slices.Contains(roles, "--unscoped") {
		lines = []string{"y", a.groups}
	}
	b.answer(lines, append([]string{"party", "enroll", id, "--as", a.name}, roles...)...)
	b.do("party", "card", "export", back, "--for", a.name)
	mustHave(a.t, a.answer([]string{b.groups}, "party", "enroll", back, "--as", b.name, "--role", "signer"), "Enrolled "+b.name, "Imported the link card of "+b.name)
	a.do("party", "card", "export", forth, "--for", b.name)
	mustHave(a.t, b.do("party", "card", "import", forth), "Imported the link card of "+a.name)
}

// ownAddress is an address of this machine that a link card may name as a relay:
// a loopback one is refused (stream.CheckPeerAddress).
func ownAddress(t *testing.T) string {
	t.Helper()
	as, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("this machine has no address besides the loopback, and a relay at a loopback address is refused")
	return ""
}

// privateDERP runs a relay of the operators' own and serves its map, which config.toml
// names: nobody's public relay is used.
func privateDERP(t *testing.T) string {
	t.Helper()
	ip := ownAddress(t)
	m := integration.RunDERPAndSTUN(t, func(string, ...any) {}, ip)
	n := m.Regions[1].Nodes[0]
	ownRelays.Store(ip, true)
	t.Cleanup(func() { ownRelays.Delete(ip) })
	c, err := tls.Dial("tcp", net.JoinHostPort(ip, fmt.Sprint(n.DERPPort)), &tls.Config{InsecureSkipVerify: true}) // only to read the certificate that the map pins
	if err != nil {
		t.Fatal(err)
	}
	n.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw))
	n.InsecureForTests = false
	c.Close()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	// The library keeps a map for an hour by its URL, for the whole process, and a later
	// test can be given the port of an earlier one: it then read the earlier map, of a
	// relay that is gone, and no region answered. The path makes each URL its own. It
	// was the end of the certificate's hash, and every relay of httptest has the same
	// certificate; a count is what differs.
	return "http://" + l.Addr().String() + "/" + strconv.FormatInt(derpMaps.Add(1), 10) + "/derpmap"
}

// derpMaps counts the relay maps this process served.
var derpMaps atomic.Int64

// moveClock lets d pass for every command; nothing may be running.
func moveClock(t *testing.T, d time.Duration) {
	wallClock = laterClock(d)
	t.Cleanup(func() { wallClock = systemclock.Clock{} })
}

type laterClock time.Duration

func (l laterClock) Now() time.Time { return time.Now().Add(time.Duration(l)) }

var _ ports.Clock = laterClock(0)

var poolIDRE = regexp.MustCompile(`pool1[0-9a-z]{51}`)

// ownPool makes the keys of pool quartz, and returns its id.
func (o *operator) ownPool() string {
	o.t.Helper()
	id := poolIDRE.FindString(o.do("pool", "keys", "generate", "quartz"))
	if id == "" {
		o.t.Fatal("no pool id")
	}
	o.do("pool", "vrf", "generate", "quartz")
	return id
}

func (o *operator) describe(owners ...string) {
	o.t.Helper()
	published := "https://example.org/p.json"
	if o.procs != nil {
		published = o.procs.web + "/p.json"
	}
	args := []string{"pool", "descriptor", "new", "quartz", "--reward", "apay", "--pledge", "100000000", "--cost", "200000000", "--margin", "0.05",
		"--relay", "DNS:relay.example.org:3001", "--meta-name", "Quartz", "--meta-description", "A pool for tests", "--meta-ticker", "QRTZ",
		"--meta-homepage", "https://example.org", "--meta-url", published}
	for _, w := range owners {
		args = append(args, "--owner", w)
	}
	o.do(args...)
}

// Journey 1. One binary, an empty directory, no peer, no service: from the first
// word typed to a signed registration of a pool with one owner.
//
// spec: SPO-Xcustody-IF-010, SPO-Xparty-OUT-008
func TestJourney01StartAlone(t *testing.T) {
	typed := func(dir string, args ...string) (string, error) {
		t.Helper()
		here, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir(here)
		var out bytes.Buffer
		err = cli.Execute(context.Background(), buildRoot(newDeps(&out, &out, &fakeTerm{})), args, &out)
		return out.String(), err
	}
	empty := t.TempDir()
	out, err := typed(empty)
	if err != nil {
		t.Fatal(err)
	}
	mustHave(t, out, "There is no workspace in this directory", "spo init --network preview --mode light")
	for _, args := range [][]string{{"session"}, {"serve"}, {"inbox"}, {"wallet", "new", "a"}} {
		if out, err := typed(empty, args...); err == nil || !strings.Contains(err.Error(), "spo init --network") {
			t.Errorf("%v with no workspace: %v\n%s", args, err, out)
		}
	}

	alice := newOperator(t, "alice", "offline")
	pay, _ := alice.wallet("apay")
	alice.ownPool()
	alice.do("pool", "kes", "generate", "quartz")
	alice.do(alice.g("pool", "opcert", "issue", "quartz")...)
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.describe("apay")
	poolSnapshot(t, filepath.Join(alice.dir, cli.TransferFileName), pay)
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	out = alice.answer([]string{"y", "y"}, alice.g("pool", "register", "quartz", "apay")...)
	mustHave(t, out, "Queued transaction ")
	// the operator is asked to sign away a deposit: the summary must not deny it
	if strings.Contains(out, "deposit      none") {
		t.Errorf("a first registration is said to pay no deposit:\n%s", out)
	}
	if txs := queuedTxs(t, filepath.Join(alice.dir, cli.TransferFileName)); len(txs) != 1 || len(txs[0].witness[0]) != 3 {
		t.Errorf("%d queued transactions", len(txs))
	}
	alice.refused("offline mode has no network transport", alice.g("session")...)

	if out, err := typed(alice.dir); err != nil || !strings.Contains(out, "there is a workspace in this directory") {
		t.Errorf("%v\n%s", err, out)
	}
}

var addressGroupsRE = regexp.MustCompile(`(?m)(?:^  |read out: )([0-9a-z]{4}(?: [0-9a-z]{4}){3})\s*$`)

// addressGroups is what the owner of a stake key reads out.
func addressGroups(t *testing.T, out string) string {
	t.Helper()
	m := addressGroupsRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no groups to read out:\n%s", out)
	}
	return m[1]
}

// Journey 2. Two operators who have only a phone and a way to hand over files:
// each ends with the other's device, and the wallet that vouches for it. An
// identity that could never connect says so when it is made.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-IF-011, SPO-Xparty-SEC-006, SPO-Xparty-SEC-202, SPO-Xmail-IF-025
func TestJourney02MeetAPeer(t *testing.T) {
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.wallet("apay")
	_, bobStake := bob.wallet("bpay")
	alice.identity()
	bob.identity()
	for _, o := range ps {
		o.do("party", "bind", "--key", o.name[:1]+"pay")
	}
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }

	alice.do("party", "export", at("alice.id"), "--binding", at("alice.proof"))
	// somebody else's groups enroll nobody
	if out, err := bob.try([]string{bob.groups}, "party", "enroll", at("alice.id"), "--as", "alice", "--role", "signer"); err == nil {
		t.Fatalf("enrolled on the wrong groups:\n%s", out)
	}
	bob.answer([]string{alice.groups}, "party", "enroll", at("alice.id"), "--as", "alice", "--role", "signer", "--binding", at("alice.proof"))
	mustHave(t, bob.do("message", "alice", "too early"), "there is no link card of alice here", "spo party card export FILE --for alice")
	bob.do("party", "export", at("bob.id"), "--binding", at("bob.proof"))
	bob.do("party", "card", "export", at("bob.card"), "--for", "alice")
	alice.answer([]string{bob.groups}, "party", "enroll", at("bob.card"), "--as", "bob", "--role", "signer", "--binding", at("bob.proof"))
	alice.do("party", "card", "export", at("alice.card"), "--for", "bob")
	bob.do("party", "card", "import", at("alice.card"))
	for _, o := range []struct {
		o    *operator
		peer string
	}{{alice, "bob"}, {bob, "alice"}} {
		mustHave(t, o.o.do("party", "show", o.peer), "proven: the key signed for this device", "key wallet")
		mustHave(t, o.o.do("party", "card", "list"), `"`+o.peer+`"  card imported`)
	}

	// what an owner of a pool also gives: the public half of the stake key
	out := bob.do("stake", "export-key", "bpay", at("bpay.vkey"))
	mustHave(t, out, bobStake, "holds no secret")
	if out, err := alice.try([]string{"aaaa aaaa aaaa aaaa"}, "stake", "import-key", "bpay", at("bpay.vkey")); err == nil || strings.Contains(out, bobStake) {
		t.Errorf("a key was taken on the wrong groups, or its address was shown before they were typed: %v\n%s", err, out)
	}
	mustHave(t, alice.answer([]string{addressGroups(t, out)}, "stake", "import-key", "bpay", at("bpay.vkey")), bobStake, "Its signing key is not here")
	alice.refused("already has stake records", "stake", "import-key", "bpay", at("bpay.vkey"))

	carol := newOperator(t, "carol", "offline")
	mustHave(t, carol.do("party", "init", "--label", "carol"), "FILE ONLY", "cannot open a session", "spo party rotate --tailcat")
}

// Journey 3. Both open a session: each sees the other come and go, the inbox, and
// the outbox with the time that is left, and works on beside it.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-IF-024, SPO-Xmail-SEC-005
func TestJourney03OpenASession(t *testing.T) {
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.identity()
	bob.identity()
	meet(alice, bob, "--role", "signer")
	alice.do("message", "bob", "are you there?", "--days", "2")
	mustHave(t, alice.do("outbox"), "message for bob", "h left)", "waiting: bob has not been online yet")

	a := alice.start("session")
	a.waitFor(t, "Outbox: 1 waiting")
	b := bob.start("session")
	b.waitFor(t, "alice is online")
	b.waitFor(t, "    | are you there?")
	a.waitFor(t, "bob is online")
	a.waitFor(t, "was delivered to bob's device")
	mustHave(t, bob.do("inbox"), "message from alice", `"are you there?"`)
	bob.refused("control character", "message", "alice", "yes \x1b[2J I am") // nor would her device show it
	bob.do("message", "alice", "yes I am")
	a.waitFor(t, "    | yes I am")
	mustHave(t, alice.do("outbox"), "delivered to bob's device at ")
	b.stop(t)
	a.waitFor(t, "bob is offline")
	a.stop(t)
}

// chainFor is Koios with one funded address and the accounts of a registration.
//
// The two sides of a journey run at once, so it is asked one at a time. What is not
// Koios (the map of the private relay) goes where it is addressed.
type chainFor struct {
	*koiosStandIn
	mu     sync.Mutex
	others http.RoundTripper
	funded string // the address that holds the one output
	// registry is the host of a token-registry stand-in on the loopback
	registry string
	down     bool // the provider does not answer about outputs
	// newcomer: no stake address was ever registered
	newcomer bool
	// rewards is what every reward account holds, in lovelace ("" is none), and drep
	// its vote delegation as Koios gives it ("" is none)
	rewards, drep string
	// pool is the pool_info row of quartz once it is on the chain
	pool []byte
}

func (c *chainFor) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/derpmap") || req.URL.Host == c.registry && c.registry != "" {
		return c.others.RoundTrip(req)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if req.URL.Host == koiosLoopback && req.URL.Path == "/api/v1/address_utxos" {
		return c.respond(200, []byte(`[{"tx_hash":"`+strings.Repeat("6b", 32)+`","tx_index":0,"value":"1000000000","asset_list":[`+c.assets+`],"datum_hash":null,"inline_datum":null,"reference_script":null}]`), req), nil
	}
	if req.URL.Host == koiosLoopback && req.URL.Path == "/api/v1/utxo_info" {
		if c.down {
			return c.respond(400, []byte(`"down"`), req), nil
		}
		return c.respond(200, []byte(`[{"tx_hash":"`+strings.Repeat("6b", 32)+`","tx_index":0,"address":"`+c.funded+`","value":"1000000000","asset_list":[`+c.assets+`],"is_spent":false}]`), req), nil
	}
	if req.URL.Host == koiosLoopback && req.URL.Path == "/api/v1/account_info" {
		var q struct {
			A []string `json:"_stake_addresses"`
		}
		if body, _ := io.ReadAll(req.Body); json.Unmarshal(body, &q) != nil || len(q.A) != 1 {
			return c.respond(400, []byte(`"bad"`), req), nil
		}
		status := "registered"
		if c.newcomer {
			status = "not registered"
		}
		rewards, drep := "0", "null"
		if c.rewards != "" {
			rewards = c.rewards
		}
		if c.drep != "" {
			drep = `"` + c.drep + `"`
		}
		return c.respond(200, []byte(`[{"stake_address":"`+q.A[0]+`","status":"`+status+`","delegated_pool":null,"delegated_drep":`+drep+`,"rewards_available":"`+rewards+`","deposit":"2000000"}]`), req), nil
	}
	if c.pool != nil && req.URL.Host == koiosLoopback && req.URL.Path == "/api/v1/pool_info" {
		return c.respond(200, c.pool, req), nil
	}
	if req.URL.Host == koiosLoopback && req.URL.Path == "/api/v1/proposal_list" {
		return c.respond(200, []byte(`[]`), req), nil
	}
	return c.koiosStandIn.RoundTrip(req)
}

// standIns answers for the chain, and nothing reaches another host.
func standIns(t *testing.T) *chainFor {
	t.Helper()
	old := http.DefaultTransport
	k := &chainFor{koiosStandIn: &koiosStandIn{t: t}, others: old}
	http.DefaultTransport = k
	t.Cleanup(func() { http.DefaultTransport = old })
	return k
}

// coSigners are alice, who builds the registration of quartz, and bob, who owns a
// stake key that never leaves his computer, up to the queued signing request.
func coSigners(t *testing.T) (alice, bob *operator, k *chainFor) {
	t.Helper()
	k = standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	coSign(t, k, ps[0], ps[1])
	return ps[0], ps[1], k
}

func coSign(t *testing.T, k *chainFor, alice, bob *operator) {
	t.Helper()
	pay, _ := alice.wallet("apay")
	k.funded = pay
	bob.wallet("bpay")
	alice.identity()
	bob.identity()
	id := alice.ownPool()
	meet(alice, bob, "--role", "coordinator", "--key-role", "stake", "--pool", id)
	pub := filepath.Join(t.TempDir(), "bpay.vkey")
	alice.answer([]string{addressGroups(t, bob.do("stake", "export-key", "bpay", pub))}, "stake", "import-key", "bpay", pub)
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.do("stake", "delegation-cert", "quartz", "bpay")
	alice.describe("apay", "bpay:bob")
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	alice.publish()
	// Koios cannot say "no such pool", so a first registration stops there once
	alice.refused("Pass --first-registration", alice.g("pool", "register", "quartz", "apay", "--allow-pending")...)
	// an owner who is not on the chain is found now, not after everybody signed
	k.mu.Lock()
	k.newcomer = true
	k.mu.Unlock()
	alice.refused("spo stake register bpay.staking PAYER, on the computer that holds the key", alice.g("pool", "register", "quartz", "apay", "--allow-pending", "--first-registration")...)
	k.mu.Lock()
	k.newcomer = false
	k.mu.Unlock()
	// an hour under five days: at five, the first second still says "5 days left"
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay", "--allow-pending", "--first-registration", "--valid-for", "119h")...),
		"(4 days left)", "leave the paying address alone",
		"delegation of apay.staking to pool ", "delegation of bpay.staking to pool ", "waiting for 1 signature(s)", `remote party "bob"`, "spo party request queue quartz")
	mustHave(t, alice.do(alice.g("party", "request", "queue", "quartz", "--purpose", "register quartz")...), "1 request(s) sealed into the outbox", "The transaction is valid until slot ")
	mustHave(t, alice.do("outbox"), "(4 days left); its transaction is valid until slot ")
}

var reviewIDRE = regexp.MustCompile(`spo party review ([0-9a-f]+)`)

// Journey 4. A pool with two owners on two computers: alice asks, bob reads what his
// key would sign in his own words, signs, and alice submits it. The cold key signs
// on alice's computer and is in no request.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-OUT-008, SPO-Xmail-IF-021, SPO-Xparty-SEC-201
func TestJourney04AskAndAnswer(t *testing.T) {
	alice, bob, k := coSigners(t)
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	m := reviewIDRE.FindStringSubmatch(bob.do("inbox"))
	if m == nil {
		t.Fatal("the inbox names no request")
	}
	review := bob.do(bob.g("party", "review", m[1])...)
	mustHave(t, bob.do("inbox"), "stake key, valid until slot ", "(4 days left)")
	if !strings.Contains(review[:strings.Index(review, "Whose money moves")], "!! the rewards of ALL owners, yours too, go to an address that is not yours:") {
		t.Errorf("the review does not begin with who gets the rewards:\n%s", review)
	}
	mustHave(t, review, "BEFORE YOU SIGN (worked out from the transaction itself)", "1 of the 2 owner(s) are not you:", "delegates all the stake of your key", "valid until   slot ", "(4 days left)", "Whose money moves", "certificate  pool-registration", "NET", "(this key)", `"register quartz"`)
	if out, err := bob.try([]string{""}, bob.g("party", "approve", m[1])...); err != nil || !strings.Contains(out, "Not signed") {
		t.Fatalf("the default answer: %v\n%s", err, out)
	}
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", m[1])...), "Signed.")
	a.waitFor(t, "The collection is complete: finish it with spo pool register quartz apay")
	b.stop(t)
	a.stop(t)

	out := alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...)
	mustHave(t, out, "deposit      500", "LEAVES       500", "leaves apay in all", "valid until  slot ", "(4 days left)", "Submitted transaction ", "Recorded the registration of pool quartz")
	if len(k.submitted) != 1 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}

// Journey 4, the other answer: bob says no, alice is told, and nothing can be
// finished. An owner whose party nobody named is not a dead end.
//
// spec: SPO-Xparty-OUT-008, SPO-Xparty-INV-203
func TestJourney04PeerDeclinesAndWrongWitness(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	alice, bob, _ := coSigners(t)
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	m := reviewIDRE.FindStringSubmatch(b.out.String())
	bob.do(bob.g("party", "refuse", m[1], "--reason", "not my pool")...)
	a.waitFor(t, "refusal to sign from bob")
	b.stop(t)
	a.stop(t)
	notLeaked(t, a.out.String()+alice.do("outbox"), "not my pool") // the reason stays with bob
	mustHave(t, alice.do("outbox"), "declined by bob")

	// who is asked is not part of the transaction: it changes without a new one
	clock := regexp.MustCompile(`(?m)^  valid until .*$|^    \[.\] .*bpay.*$`)
	info := alice.do(alice.g("pool", "witness", "info", "quartz")...)
	mustHave(t, info, "[-] bob (stake key bpay.staking): DECLINED")
	mustHave(t, a.out.String(), "[-] bob (stake key bpay.staking): DECLINED")
	before := clock.ReplaceAllString(info, "")
	mustHave(t, alice.do(alice.g("pool", "witness", "assign", "quartz", "bpay", "external")...),
		"bpay.staking is now with external. The transaction and the signatures collected so far stay.", "\"bob\" was asked before", "spo pool witness import quartz FILE")
	if after := clock.ReplaceAllString(alice.do(alice.g("pool", "witness", "info", "quartz")...), ""); after != before {
		t.Errorf("the collection changed:\n%s\n%s", before, after)
	}
	alice.refused("the slot of an owner", alice.g("pool", "witness", "assign", "quartz", "quartz.node", "bob")...)
	mustHave(t, alice.do("pool", "descriptor", "show", "quartz"), "external")
	out, err := alice.try(nil, alice.g("party", "request", "queue", "quartz")...)
	if err == nil {
		t.Fatalf("a slot of no party was requested:\n%s", out)
	}
	mustHave(t, out, "To ask a party over a session", "spo pool witness assign quartz bpay PARTY")

	// back to bob, who now says yes
	mustHave(t, alice.do(alice.g("pool", "witness", "assign", "quartz", "bpay", "bob")...), "bpay.staking is now with \"bob\"", "spo party request queue quartz")
	mustHave(t, alice.do(alice.g("pool", "witness", "assign", "quartz", "bpay", "bob")...), "nothing changed")
	alice.do(alice.g("party", "request", "queue", "quartz")...)
	a, b = alice.start("session"), bob.start("session")
	b.waitFor(t, "was withdrawn: somebody else is asked for that signature")
	b.waitFor(t, "is pending. Read it with: spo party review")
	n := reviewIDRE.FindStringSubmatch(bob.do("inbox"))
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", n[1])...), "Signed.")
	a.waitFor(t, "The collection is complete: finish it with spo pool register quartz apay")
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...), "Submitted transaction ")
}

// Journey 4 when bob's chain provider has a bad moment. His device cannot say whose
// money moves, so nobody can sign yet; the request is kept, both screens say so, and
// it is checked again without anybody asking twice.
//
// spec: SPO-Xparty-PRE-007, SPO-Xparty-INV-201
func TestJourney04ProviderFailsAtDelivery(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	alice, bob, k := coSigners(t)
	k.mu.Lock()
	k.down = true
	k.mu.Unlock()
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "arrived, not yet checked: your chain provider gave no answer")
	a.waitFor(t, "the request arrived and is not yet checked, because their device could not look at the chain")
	mustHave(t, alice.do("outbox"), "arrived on bob's device, not yet checked", "nothing was refused")
	in := bob.do("inbox")
	mustHave(t, in, "Waiting for your decision (1)", "arrived, not yet checked")
	m := reviewIDRE.FindStringSubmatch(in)
	bob.refused("could not be checked against the chain yet", bob.g("party", "review", m[1])...)
	if out, err := bob.try([]string{"y"}, bob.g("party", "approve", m[1])...); err == nil || strings.Contains(out, "Signed.") {
		t.Fatalf("approved without a check: %v\n%s", err, out)
	}
	mustHave(t, bob.do(bob.g("party", "requests")...), "arrived, not yet checked")
	k.mu.Lock()
	k.down = false
	k.mu.Unlock()
	mustHave(t, bob.do(bob.g("party", "review", m[1])...), "Whose money moves", "NET")
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", m[1])...), "Signed.")
	a.waitFor(t, "The collection is complete: finish it with spo pool register quartz apay")
	b.stop(t)
	a.stop(t)
	notLeaked(t, alice.do("outbox"), "not yet checked")
}

// Journey 5. Bob is away. What waits shows how long, bob gets it once when he comes,
// and what he never came for expires, is not sent, and alice is told.
//
// spec: SPO-Xmail-INV-001, SPO-Xmail-INV-002, SPO-Xmail-INV-003, SPO-Xmail-INV-005, SPO-Xmail-OUT-001
func TestJourney05PeerOffline(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two devices over a relay, one of them away for a time")
	}
	alice, bob, _ := coSigners(t)
	a := alice.start("session")
	a.waitFor(t, "bob has not been online yet")
	a.stop(t)
	mustHave(t, a.out.String(), "1 item(s) still wait in the outbox")
	mustHave(t, alice.do("outbox"), "signing request for bob", "left)", "waiting: bob has not been online yet")

	// two sessions of bob's: it comes once
	a = alice.start("session")
	for range 2 {
		b := bob.start("session")
		b.waitFor(t, "alice is online")
		a.waitFor(t, "was delivered to bob's device")
		b.stop(t)
	}
	if n := strings.Count(a.out.String(), "was delivered to bob's device"); n != 1 {
		t.Errorf("delivered %d times:\n%s", n, a.out.String())
	}
	if n := strings.Count(bob.do("inbox"), "signing request from alice"); n != 1 {
		t.Errorf("%d signing requests in the inbox", n)
	}
	a.stop(t)

	// one that nobody comes for
	alice.do("message", "bob", "until tomorrow", "--days", "1")
	moveClock(t, 25*time.Hour)
	mustHave(t, alice.do("outbox"), "expired at ", "it was not delivered to bob, and it is not sent any more")
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "alice is online")
	a.waitFor(t, "1 item(s) you sent ran out of time in the last 7 days and were never delivered")
	alice.do("message", "bob", "after it")
	b.waitFor(t, "    | after it")
	b.stop(t)
	a.stop(t)
	notLeaked(t, b.out.String(), "until tomorrow")
}

// Journey 6. A machine that stays on: bob's serves with nobody at the keyboard,
// alice comes and goes, and bob finds her messages later. The log of the service
// holds no text of a message, and it cannot sign.
//
// spec: SPO-Xmail-IF-022, SPO-Xmail-SEC-003
func TestJourney06AlwaysReachable(t *testing.T) {
	if testing.Short() {
		t.Skip("long: three devices over a relay")
	}
	alice, bob, _ := coSigners(t)
	b := bob.start("serve")
	b.waitFor(t, "Serving as")
	for i := range 2 {
		a := alice.start("session")
		a.waitFor(t, "bob is online")
		text := fmt.Sprintf("visit number %d", i+1)
		alice.do("message", "bob", text)
		a.waitFor(t, "the message ")
		a.stop(t)
		b.waitFor(t, "alice is offline")
	}
	in := bob.do("inbox")
	mustHave(t, in, "visit number 1", "visit number 2", "Waiting for your decision (1):")
	notLeaked(t, b.out.String(), "visit number")
	mustHave(t, bob.do(bob.g("party", "requests")...), "from \"alice\"") // it waits: the service signed nothing
	bob.refused("", bob.g("session")...)                                 // one of the two
	b.stop(t)
	mustHave(t, b.out.String(), "Stopped serving.")
}

// Journey 8. The cold key lives on a computer without a network. A file carries the
// chain there and the signed transaction back; the online computer submits it. No
// command puts the cold key's work into a session.
//
// A real cold key is often on a device: TestHardwareColdKeyAndOpCert does that
// against a stand-in, and docs/development/hardware-device-checklist.md says what a
// Ledger or a Trezor must still confirm.
//
// spec: SPO-Xmail-SEC-001, SPO-Xcustody-IF-011
func TestJourney08ColdKeyByFile(t *testing.T) {
	k := standIns(t)
	hot, cold := newPeers(t, "http://127.0.0.1:1/unused", "hot")[0], newOperator(t, "cold", "offline")
	pay, _ := cold.wallet("apay")
	cold.ownPool()
	cold.do("stake", "delegation-cert", "quartz", "apay")
	cold.describe("apay")

	hot.do("offline", "new")
	hot.refused("--address ADDR", "offline", "add", "apay.payment")
	hot.do("offline", "add", "apay.payment", "--address", pay)
	carry := func(from, to *operator) {
		b, err := os.ReadFile(filepath.Join(from.dir, cli.TransferFileName))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to.dir, cli.TransferFileName), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	carry(hot, cold)
	cold.do(cold.g("pool", "cert", "generate", "quartz")...)
	mustHave(t, cold.answer([]string{"y", "y"}, cold.g("pool", "register", "quartz", "apay")...), "Queued transaction ", "pool-cold  this workspace")
	carry(cold, hot)
	cold.publish()
	exact := metadataFetcher
	out := cold.do("pool", "metadata", "show", "quartz")
	metadataFetcher = webHost(strings.TrimSpace(out[strings.Index(out, "{"):]) + "\n\n") // saved from an editor
	hot.refused("spo pool metadata show POOL > FILE", "offline", "execute", "--yes")
	metadataFetcher = exact
	mustHave(t, hot.do("offline", "execute", "--yes"), "Submitted transaction ")
	if len(k.submitted) != 1 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
	cold.refused("offline mode has no network transport", cold.g("party", "request", "queue", "quartz")...)
}

// Journey 8, with a co-owner: the cold key is on a computer without a network, bob's
// stake key is on his. Alice's online computer has the public half of both, builds the
// registration, asks bob over a session and the cold computer by file.
//
// spec: SPO-Xparty-PRE-202, SPO-Xparty-IF-201, SPO-Xparty-PRE-004
func TestJourney08ColdKeyAndCoOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob, cold := ps[0], ps[1], newOperator(t, "cold", "offline")
	k.funded, _ = alice.wallet("apay")
	bob.wallet("bpay")
	alice.identity()
	bob.identity()
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }

	id := poolIDRE.FindString(cold.do("pool", "keys", "generate", "quartz"))
	mustHave(t, cold.do("pool", "export-key", "quartz", at("quartz.vkey")), id, "It holds no secret")
	mustHave(t, alice.do("pool", "import-key", "quartz", at("quartz.vkey")), id, "Its signing key is not here")
	alice.do("pool", "vrf", "generate", "quartz")
	meet(alice, bob, "--role", "coordinator", "--key-role", "stake", "--pool", id)
	alice.answer([]string{addressGroups(t, bob.do("stake", "export-key", "bpay", at("bpay.vkey")))}, "stake", "import-key", "bpay", at("bpay.vkey"))
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.do("stake", "delegation-cert", "quartz", "bpay")
	alice.describe("apay", "bpay:bob")
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	alice.publish()
	alice.refused("Is the cold key on another computer? Pass --allow-pending", alice.g("pool", "register", "quartz", "apay", "--first-registration")...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay", "--allow-pending", "--first-registration", "--valid-for", "5d")...),
		"waiting for 2 signature(s)", "spo party request queue quartz", "spo pool witness export quartz quartz.node FILE")

	// only bob's is queued: nothing for the cold key is in the outbox
	out := alice.do(alice.g("party", "request", "queue", "quartz")...)
	mustHave(t, out, "by-file", "the cold key never signs over a session, and nothing was sent", "1 request(s) sealed into the outbox")
	if box := alice.do("outbox"); strings.Count(box, "for bob") != 1 || strings.Contains(box, "cold") {
		t.Errorf("the outbox:\n%s", box)
	}
	alice.refused("the slot of an owner", alice.g("pool", "witness", "assign", "quartz", "quartz.node", "bob")...)

	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	bob.answer([]string{"y"}, bob.g("party", "approve", reviewIDRE.FindStringSubmatch(bob.do("inbox"))[1])...)
	a.waitFor(t, ": filled")
	b.stop(t)
	a.stop(t)
	if out, err := alice.try(nil, alice.g("pool", "register", "quartz", "apay")...); err == nil || len(k.submitted) != 0 {
		t.Fatalf("sent without the cold key: %v\n%s", err, out)
	}

	mustHave(t, alice.do("pool", "witness", "export", "quartz", "quartz.node", at("reg.witness")), "spo pool witness sign reg.witness --key quartz.node")
	alice.refused("--overwrite", "pool", "witness", "export", "quartz", "quartz.node", at("reg.witness"))
	cold.refused("signs only when you name it", cold.g("pool", "witness", "sign", at("reg.witness"), "--key", "quartz")...)
	signed := cold.answer([]string{"y"}, cold.g("pool", "witness", "sign", at("reg.witness"), "--key", "quartz.node")...)
	mustHave(t, signed, "BEFORE YOU SIGN", "you sign with the COLD KEY of the pool", "the rewards of all owners go to", "certificate  pool-registration", "Signed.")
	mustHave(t, alice.do(alice.g("pool", "witness", "import", "quartz", at("reg.witness"))...), "Every slot is signed")
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...), "deposit      500", "Submitted transaction ")
	if len(k.submitted) != 1 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}

var shownHashRE = regexp.MustCompile(`[0-9a-f]{56}`)

// Journey 9. Alice asks bob's device for a fresh proof of its wallet: first a wallet
// with one key, then one that needs two keys on two computers, first with too few.
//
// spec: SPO-Xparty-INV-101, SPO-Xparty-INV-104
func TestJourney09CheckAPeer(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob", "carol")
	alice, bob, carol := ps[0], ps[1], ps[2]
	bob.wallet("bpay")
	carol.wallet("cpay")
	alice.identity()
	bob.identity()
	meet(alice, bob, "--role", "signer")
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "alice is online")

	alice.do("party", "challenge", "bob")
	b.waitFor(t, "a question for a wallet proof from alice")
	mustHave(t, bob.do("inbox"), "spo party prove alice --key WALLET")
	bob.answer([]string{"y"}, "party", "prove", "alice", "--key", "bpay")
	a.waitFor(t, "a wallet proof from bob: proven")
	if box := alice.do("inbox"); strings.Contains(box, "proven: proven") || !strings.Contains(box, "proven: the key signed this device's challenge") {
		t.Errorf("the inbox:\n%s", box)
	}
	mustHave(t, alice.do("party", "show", "bob"), "fresh proof", "proven: the key signed this device's challenge", "a software key, by the peer's own word")

	// a 2-of-2 wallet of bob and carol
	hash := func(o *operator, key string) string {
		out := o.answer([]string{"y"}, "party", "bind", "--key", key)
		h := shownHashRE.FindString(out)
		if h == "" {
			t.Fatalf("no key hash:\n%s", out)
		}
		return h
	}
	carol.identity()
	script := filepath.Join(t.TempDir(), "shared.json")
	if err := os.WriteFile(script, []byte(fmt.Sprintf(`{"type":"all","scripts":[{"type":"sig","keyHash":"%s"},{"type":"sig","keyHash":"%s"}]}`, hash(bob, "bpay"), hash(carol, "cpay"))), 0o600); err != nil {
		t.Fatal(err)
	}
	again := func(s *bg, want string, do func()) { // the same line, once more
		n := strings.Count(s.out.String(), want)
		do()
		for end := time.Now().Add(time.Minute); strings.Count(s.out.String(), want) == n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no new %q:\n%s", want, s.out.String())
			}
		}
	}
	ask := func() {
		again(b, "a question for a wallet proof", func() { alice.do("party", "challenge", "bob") })
	}
	ask()
	// bob has bound bpay by now: it is the key offered, and no other
	// spec: SPO-Xwalletproof-OUT-881
	mustHave(t, bob.do("inbox"), "spo party prove alice --key bpay")
	mustHave(t, bob.do("party", "prove"), "answer with: spo party prove alice --key bpay")
	bob.answer([]string{"y", "y"}, "party", "prove", "alice", "--script", script, "--key", "bpay")
	a.waitFor(t, "only partly proven")
	mustHave(t, alice.do("party", "show", "bob"), "partly proven, 1 of 2")

	ask()
	text := strings.TrimSpace(bob.do("party", "prove", "alice", "--script", script, "--print"))
	line := regexp.MustCompile(`(?m)^\s*(spo-\S.*)$`).FindStringSubmatch(text)
	if line == nil {
		t.Fatalf("no text to sign:\n%s", text)
	}
	signed := carol.answer([]string{"y"}, "party", "cosign", strings.TrimSpace(line[1]), "--script", script, "--key", "cpay")
	hexes := regexp.MustCompile(`[0-9a-f]{80,}`).FindAllString(signed, -1)
	if len(hexes) != 2 {
		t.Fatalf("%d values from cosign:\n%s", len(hexes), signed)
	}
	again(a, "a wallet proof from bob: proven. See: spo party show bob", func() {
		bob.answer([]string{"y"}, "party", "prove", "alice", "--script", script, "--key", "bpay", "--import", "--sign1", hexes[0], "--cose-key", hexes[1])
	})
	mustHave(t, alice.do("party", "show", "bob"), "native script: multi-signature, 2 keys", "proven: 2 of its 2 keys")
	b.stop(t)
	a.stop(t)
}

// Journey 10. Bob replaces his identity and alice confirms the new one over the
// phone; then his computer is stolen. His wallet withdraws the device from another
// one of his, and alice's revoke shuts it out: the thief, who has the sealed store
// open, reaches nobody.
//
// spec: SPO-Xparty-IF-008, SPO-Xparty-IF-003, SPO-Xmail-IF-005, SPO-Xmail-SEC-002
func TestJourney10LoseADevice(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two devices over a relay, and three seconds in which nothing may arrive")
	}
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.identity()
	bob.identity()
	meet(alice, bob, "--role", "signer")
	a := alice.start("session")
	// a session that runs already is found before the question, not after
	// (SPO-Xmail-IF-005)
	running := bob.start("session")
	running.waitFor(t, "alice is online")
	if out, err := bob.try(nil, "party", "rotate", "--link"); err == nil || !strings.Contains(err.Error(), "not rotated, the identity is unchanged") || strings.Contains(err.Error(), "terminal") {
		t.Fatalf("rotate beside a session: %v\n%s", err, out)
	}
	running.stop(t)
	out := bob.answer([]string{"y"}, "party", "rotate", "--link", "--label", "bob two")
	m := newFPRE.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, `announced to the device of: "bob"`) && !strings.Contains(out, "announced to the device of: \"alice\"") {
		t.Fatalf("rotate:\n%s", out)
	}
	mustHave(t, alice.do("inbox"), "bob has a new identity", "spo party rotation accept bob")
	if out, err := alice.try([]string{bob.groups}, "party", "rotation", "accept", "bob"); err == nil {
		t.Fatalf("the old groups were taken:\n%s", out)
	}
	alice.answer([]string{m[1][:19], "y"}, "party", "rotation", "accept", "bob")
	b := bob.start("session")
	b.waitFor(t, "alice is online")
	bob.do("message", "alice", "from the new identity")
	a.waitFor(t, "    | from the new identity")
	b.stop(t)

	// stolen: whoever has it open is still bob to alice until she revokes
	alice.answer([]string{"y"}, "party", "revoke", "bob")
	thief := bob.start("session")
	bob.do("message", "alice", "please sign this")
	alice.refused("is revoked", "message", "bob", "hello")
	time.Sleep(3 * time.Second)
	mustHave(t, bob.do("outbox"), "waiting: ")
	notLeaked(t, a.out.String(), "please sign this")
	thief.stop(t)
	a.stop(t)
	mustHave(t, alice.do("party", "list"), "bob  revoked")
}

// webHost is the web server on which the operator published the pool metadata.
type webHost []byte

func (h webHost) Fetch(context.Context, string) ([]byte, error) { return h, nil }

// publish puts the metadata document of quartz where the descriptor says it is.
func (o *operator) publish() {
	o.t.Helper()
	out := o.do("pool", "metadata", "show", "quartz")
	doc := out[strings.Index(out, "{"):]
	if o.procs != nil {
		o.procs.publish(o.t, doc)
		return
	}
	old := metadataFetcher
	metadataFetcher = webHost(doc)
	o.t.Cleanup(func() { metadataFetcher = old })
}

// Journey 7. Alice keeps her workspace in her own bucket and works from two
// computers: the same identity, the same inbox, one writer at a time. She leaves a
// session open at the desk and works beside it, at the desk and on the laptop; what
// arrives there is read here, and the laptop opens the next session.
//
// The authenticator is a stand-in (fakefido) and so is the bucket (s3stand): a real
// security key and a real object store must still confirm this.
//
// spec: SPO-Xstate-IF-002, SPO-Xstate-INV-003, SPO-Xstate-INV-010, SPO-Xstate-INV-012, SPO-Xmail-IF-021, SPO-Xmail-INV-025
func TestJourney07AnyComputer(t *testing.T) {
	if testing.Short() {
		t.Skip("long: leases and turns on a shared workspace run their real times")
	}
	bucket := remoteEnv(t)
	standIns(t)
	derp := privateDERP(t)
	bob := newPeers(t, derp, "bob")[0]
	bob.identity()

	rig := newFidoRig(t, "journey7", "")
	settings := "\n[tailcat]\nderp_map_url = \"" + derp + "\"\n"
	desk := filepath.Join(t.TempDir(), "desk")
	pin, pinFD := fdIn(t, fidoPIN+"\n")
	defer pin.Close()
	rpin, rpinFD := fdIn(t, fidoPIN2+"\n")
	defer rpin.Close()
	rf, rfd := fdOut(t)
	out, err := runFido(t, rig, nil, "-C", desk, "init", "--network", "preview", "--mode", "light", "--yes", "--policy", "hardware",
		"--fido2-device", dev0, "--fido2-pin-fd", pinFD, "--recovery-device", dev1, "--recovery-pin-fd", rpinFD, "--recovery-key-fd", rfd)
	if err != nil || contents(rf) == "" {
		t.Fatalf("init: %v\n%s", err, out)
	}
	set := func(dir string) {
		f, err := os.OpenFile(filepath.Join(dir, "config.toml"), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(settings)
	}
	mustOn(t, rig, desk, "provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	set(desk)
	groups := first4(t, mustOn(t, rig, desk, "party", "init", "--label", "alice"))
	out = mustOn(t, rig, desk, "store", "move", homeURL, "--device", "desk", "--yes")
	head := attachRE.FindStringSubmatch(out)
	if head == nil {
		t.Fatalf("no command for the next computer:\n%s", out)
	}

	// they meet; alice types at the desk
	typedAt := func(dir string, lines []string, args ...string) string {
		t.Helper()
		pin, fd := fdIn(t, fidoPIN+"\n")
		defer pin.Close()
		out, err := runFido(t, rig, &fakeTerm{lines: lines}, append([]string{"-C", dir, "--fido2-device", dev0, "--fido2-pin-fd", fd}, args...)...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	tmp := t.TempDir()
	id, back, forth := filepath.Join(tmp, "a.id"), filepath.Join(tmp, "b.card"), filepath.Join(tmp, "a.card")
	typedAt(desk, nil, "party", "export", id)
	bob.answer([]string{groups}, "party", "enroll", id, "--as", "alice", "--role", "signer")
	bob.do("party", "card", "export", back, "--for", "alice")
	typedAt(desk, []string{bob.groups}, "party", "enroll", back, "--as", "bob", "--role", "signer")
	typedAt(desk, nil, "party", "card", "export", forth, "--for", "bob")
	bob.do("party", "card", "import", forth)

	session := func(dir string) *bg { return startOnBucket(t, rig, dir, "session", "--shelley-genesis", bob.genesis) }
	b := bob.start("serve")
	bob.do("message", "alice", "wherever you are")
	at := session(desk)
	at.waitFor(t, "    | wherever you are")

	// He leaves the session open and works beside it: on this computer, and on the
	// other one. What he queues goes out through the session that is open.
	mustHave(t, mustOn(t, rig, desk, "message", "bob", "from beside it"), "Queued")
	at.waitFor(t, "was delivered to bob's device")
	laptop := filepath.Join(t.TempDir(), "laptop")
	mustOn(t, rig, laptop, "store", "attach", homeURL, "--network", "preview", "--head", head[1], "--device", "laptop")
	mustOn(t, rig, laptop, "provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	mustOn(t, rig, laptop, "mode", "set", "light")
	set(laptop)
	mustHave(t, mustOn(t, rig, laptop, "inbox"), "wherever you are", "message from bob")
	mustOn(t, rig, laptop, "message", "bob", "I am at the laptop")
	eventually(t, "both messages reach bob through the session at the desk", func() bool {
		in := bob.do("inbox")
		return strings.Contains(in, "I am at the laptop") && strings.Contains(in, "from beside it")
	})
	mustHave(t, mustOn(t, rig, laptop, "store", "location"), `Session: runs at "desk"`)

	// one session at a time, and the second computer hears where it is
	if out, err := onComputer(t, rig, laptop, "session", "--shelley-genesis", bob.genesis); err == nil || !strings.Contains(err.Error(), `already running at "desk"`) {
		t.Fatalf("a second session: %v\n%s", err, out)
	}

	// while a command on the laptop has the workspace (it waits for the operator),
	// a message for alice stays with bob, and it arrives when the command is done
	places := newStatePlaces()
	pl, err := places.resolve("", laptop)
	if err != nil {
		t.Fatal(err)
	}
	command, err := pl.Open(context.Background(), cli.StateRequest{Write: true, Note: func(string) {}})
	if err != nil {
		t.Fatal(err)
	}
	queued := bob.do("message", "alice", "while you were busy")
	time.Sleep(5 * time.Second)
	mustHave(t, bob.itemOf(queued), "waiting")
	if err := command.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	at.waitFor(t, "    | while you were busy")
	eventually(t, "bob's outbox says delivered", func() bool { return strings.Contains(bob.itemOf(queued), "delivered") })

	// the bucket stores nothing for a while: what bob sends is not lost, he is not
	// told that it was delivered, and it is there once afterwards
	bucket.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/pool/blobs/"})
	queued = bob.do("message", "alice", "in the storm")
	time.Sleep(5 * time.Second)
	if st := bob.itemOf(queued); strings.Contains(st, "delivered to") {
		t.Fatalf("said to be delivered and stored nowhere: %s", st)
	}
	bucket.ClearFaults()
	eventually(t, "the message arrives after all", func() bool { return strings.Contains(bob.itemOf(queued), "delivered") })
	at.stop(t)
	if n := strings.Count(mustOn(t, rig, laptop, "inbox"), "in the storm"); n != 1 {
		t.Fatalf("the message is there %d times", n)
	}

	// and the next session is on the laptop
	mustOn(t, rig, laptop, "message", "bob", "good night")
	at = session(laptop)
	at.waitFor(t, "was delivered to bob's device")
	at.stop(t)
	b.stop(t)
	mustHave(t, bob.do("inbox"), "good night")
	mustHave(t, mustOn(t, rig, desk, "outbox"), "delivered to bob's device")
	mustHave(t, mustOn(t, rig, desk, "inbox"), "while you were busy")
}

// Journey 4 with bob's workspace in his bucket. What his session could not check
// against the chain is checked by the next one, which stores that in a turn of its
// own: a command beside the session reads it, and approves.
//
// spec: SPO-Xparty-INV-201, SPO-Xstate-INV-010
func TestJourney07UncheckedRequestInABucket(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	remoteEnv(t)
	alice, bob, k := coSigners(t)
	rig := newFidoRig(t, "journey7u", "")
	rotateToHardwareWith(t, rig, bob.dir, bob.recovery)
	mustOn(t, rig, bob.dir, "store", "move", homeURL, "--device", "desk", "--yes")
	down := func(v bool) { k.mu.Lock(); k.down = v; k.mu.Unlock() }

	down(true)
	a := alice.start("session")
	b := startOnBucket(t, rig, bob.dir, bob.g("session")...)
	b.waitFor(t, "arrived, not yet checked: your chain provider gave no answer")
	m := reviewIDRE.FindStringSubmatch(mustOn(t, rig, bob.dir, "inbox"))
	b.stop(t)
	down(false)
	b = startOnBucket(t, rig, bob.dir, bob.g("session")...)
	b.waitFor(t, "is checked now: your chain provider answers again")
	// what was printed is stored: seen from beside the session, with no answer of the
	// provider since
	down(true)
	notLeaked(t, mustOn(t, rig, bob.dir, bob.g("party", "requests")...), "not yet checked")
	down(false)
	mustHave(t, mustOn(t, rig, bob.dir, bob.g("party", "review", m[1])...), "Whose money moves", "NET")
	b.stop(t)
	a.stop(t)
}

// Journey 10, a computer of one's own. Bob has two, each with its own identity,
// and one wallet that vouches for both. The laptop is lost: from the desk his
// wallet takes its word back, and alice sees it before he has called her.
//
// spec: SPO-Xmail-IF-011, SPO-Xmail-OUT-002
func TestJourney10LostOwnDevice(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "desk", "laptop")
	alice, desk, laptop := ps[0], ps[1], ps[2]
	for _, o := range ps {
		o.identity()
	}
	// the same wallet on both computers
	for _, o := range []*operator{desk, laptop} {
		f, fd := fdIn(t, strings.Repeat("abandon ", 23)+"art\n")
		o.do("wallet", "new", "bpay", "--mnemonic-in-fd", fd)
		f.Close()
	}
	proof := filepath.Join(t.TempDir(), "laptop.proof")
	laptop.do("party", "bind", "--key", "bpay")
	laptopID := filepath.Join(t.TempDir(), "laptop.id")
	laptop.do("party", "export", laptopID, "--binding", proof)
	alice.answer([]string{laptop.groups}, "party", "enroll", laptopID, "--as", "laptop", "--role", "signer", "--binding", proof)
	mustHave(t, alice.do("party", "show", "laptop"), "proven: the key signed for this device")
	desk.answer([]string{laptop.groups}, "party", "enroll", laptopID, "--as", "laptop", "--role", "machine")
	meet(alice, desk, "--role", "signer")

	mustHave(t, desk.answer([]string{"y"}, "party", "proof", "revoke", "--key", "bpay", "--of", "laptop", "--to", "alice"), "alice")
	a, d := alice.start("session"), desk.start("session")
	a.waitFor(t, "a wallet key's revoke")
	mustHave(t, alice.do("party", "show", "laptop"), "REVOKED", "laptop  active") // a label only: she must still revoke it
	alice.answer([]string{"y"}, "party", "revoke", "laptop")
	d.stop(t)
	a.stop(t)
}

// eventually waits until f is true.
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !f(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in a minute: %s", what)
		}
	}
}

var queuedRE = regexp.MustCompile(`Queued ([0-9a-f]{8}),`)

// itemOf is what the outbox says of the item that out reports as queued.
func (o *operator) itemOf(out string) string {
	o.t.Helper()
	m := queuedRE.FindStringSubmatch(out)
	if m == nil {
		o.t.Fatalf("nothing was queued:\n%s", out)
	}
	_, rest, ok := strings.Cut(o.do("outbox"), m[1])
	if !ok {
		o.t.Fatalf("%s is not in the outbox", m[1])
	}
	lines := strings.SplitN(rest, "\n", 3)
	return strings.Join(lines[:min(2, len(lines))], "\n")
}
