//go:build linux

package devnet

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// Every transaction here is built and signed by the native ledger code and judged
// by a real cardano-node. A refusal by the ledger is a failure of the test.

// located is what both adapters say of a transaction that is in a block.
func located(t *testing.T, id chain.TxID, depth uint64) chain.TxStatus {
	t.Helper()
	n := theNode(t)
	var got chain.TxStatus
	until(t, id.String()+" in a block", 2*time.Minute, func() bool {
		r, err := n.TxStatus(t.Context(), chainport.TxStatusQuery{ID: id, Outputs: 1, Depth: depth})
		if err != nil {
			t.Fatal(err)
		}
		st, ok := r.Get()
		got = st
		return ok && st.State == chain.TxInBlock && st.Confirmations >= depth
	})
	if r, err := theOgmios(t).TxStatus(t.Context(), chainport.TxStatusQuery{ID: id, Outputs: 1}); err != nil {
		t.Error(err)
	} else if st, ok := r.Get(); !ok || st.State != chain.TxInBlock {
		t.Logf("ogmios: %+v (%s): outputs may be spent", st, r.Why())
	}
	return got
}

func rewards(t *testing.T, stake string) (chain.RewardAccount, bool) {
	t.Helper()
	r, err := theNode(t).RewardAccount(t.Context(), chain.StakeAddress(stake))
	if err != nil || r.IsUnknown() {
		t.Fatalf("%+v %v", r, err)
	}
	return r.Get()
}

func balance(t *testing.T, addr string) (total uint64) {
	t.Helper()
	us, err := theNode(t).Utxos(t.Context(), chain.Address(addr))
	if err != nil {
		t.Fatal(err)
	}
	other, err := theOgmios(t).Utxos(t.Context(), chain.Address(addr))
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != len(other) {
		t.Errorf("%s: %d outputs from the node, %d from Ogmios", addr, len(us), len(other))
	}
	for _, u := range us {
		total += uint64(u.Lovelace)
	}
	return total
}

// Money: ada and a native token, minted and sent, through the node and through
// Ogmios alone, waited for to a depth of three.
func TestJourneyMoney(t *testing.T) {
	for _, p := range []string{"node", "ogmios"} {
		t.Run(p, func(t *testing.T) {
			f := faucet(t, p)
			alice := newOperator(t, "alice", p)
			addr, _ := alice.wallet("alice")
			bob, _ := alice.wallet("bob")
			f.send("wallet", "send", "faucet", addr, "5000000000")
			out := f.answer([]string{"y"}, f.g("wallet", "send", "faucet", addr, "7000000", "--message", "hello", "--wait", "--wait-confirmations", "3")...)
			mustHave(t, out, "3 confirmation(s)")
			id := f.sent(out)[0]
			if st := located(t, id, 3); st.BlockHeight == 0 || st.AtLeast {
				t.Errorf("%+v", st)
			}
			if p == "node" {
				mustHave(t, f.do("tx", "status", id.String(), "--confirmations", "2"), "Confirmed")
			} else {
				mustHave(t, f.do("tx", "status", id.String()), "Confirmed")
			}
			alice.do(alice.g("policy", "new", "coins")...)
			alice.send("asset", "mint", "coins.gold", "1000", "alice")
			alice.send("wallet", "send-assets", "alice", bob, "coins.gold=250")
			alice.send("asset", "burn", "coins.gold", "50", "alice")
			mustHave(t, alice.do("asset", "show", "coins.gold"), "950")
			alice.send("wallet", "send", "alice", bob, "ALL")
			if n := balance(t, addr); n > 2_000_000 { // what the change with the rest of the tokens must hold
				t.Errorf("%d lovelace left after ALL", n)
			}
			// a payment out of several outputs, some with tokens
			alice.send("wallet", "send", "bob", addr, "1000000000")
			// below the minimum of an output: refused here, not by the ledger
			if out, err := alice.try([]string{"y"}, alice.g("wallet", "send", "bob", addr, "1000")...); err == nil || strings.Contains(out, "Submitted") {
				t.Error("a dust output was sent")
			}
			alice.do(alice.g("address", "bob")...)
		})
	}
}

// web serves the metadata of the pools.
func web(t *testing.T) (url string, doc *atomic.Value) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	doc = &atomic.Value{}
	doc.Store("")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(doc.Load().(string))) })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return "http://" + l.Addr().String() + "/p.json", doc
}

var poolIDRE = regexp.MustCompile(`pool1[a-z0-9]{51}`)
var groupsRE = regexp.MustCompile(`(?m)(?:^  |read out: )([0-9a-z]{4}(?: [0-9a-z]{4}){3})\s*$`)

func putFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Rewards, from delegating to a pool of the genesis, which makes blocks: they are
// paid four epochs later.
func TestJourneyRewards(t *testing.T) {
	bob := newOperator(t, "bob", "node")
	bpay, stake := bob.wallet("bpay")
	faucet(t, "node").send("wallet", "send", "faucet", bpay, "1000000000000")
	bob.send("stake", "register", "bpay", "bpay")
	pools, _ := genesisPools(t)
	bob.send("stake", "delegate", "bpay", pools[0].Bech32(), "--single-source")
	// a withdrawal needs a vote delegation since Plomin (protocol version 10)
	bob.send("stake", "vote-delegate", "bpay", "always-abstain")
	until(t, "rewards", 12*time.Minute, func() bool { a, _ := rewards(t, stake); return a.Withdrawable > 0 })
	before := balance(t, bpay)
	bob.send("wallet", "claim-rewards", "bpay", "bpay")
	if after := balance(t, bpay); after <= before {
		t.Errorf("claiming made %d of %d", after, before)
	}
	if a, ok := rewards(t, stake); !ok || a.Withdrawable != 0 {
		t.Errorf("after the claim: %+v", a)
	}
	bob.send("stake", "deregister", "bpay", "bpay", "--single-source")
	if _, ok := rewards(t, stake); ok {
		t.Error("the account is still registered")
	}
}

// A pool from its keys to its retirement. The cold key is on a computer without a
// network, one of the two owners is another person: both sign by file.
func TestJourneyPool(t *testing.T) {
	f := faucet(t, "node")
	alice := newOperator(t, "alice", "node", "ogmios")
	bob, cold := newOperator(t, "bob", "node"), newOperator(t, "cold")
	apay, astake := alice.wallet("apay")
	bpay, bstake := bob.wallet("bpay")
	f.send("wallet", "send", "faucet", apay, "2000000000000")
	f.send("wallet", "send", "faucet", bpay, "1000000000000")

	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	id := poolIDRE.FindString(cold.do("pool", "keys", "generate", "quartz"))
	cold.do("pool", "export-key", "quartz", at("quartz.vkey"))
	alice.do("pool", "import-key", "quartz", at("quartz.vkey"))
	alice.do("pool", "vrf", "generate", "quartz")
	alice.do("pool", "kes", "generate", "quartz")
	m := groupsRE.FindStringSubmatch(bob.do("stake", "export-key", "bpay", at("bpay.vkey")))
	if m == nil {
		t.Fatal("no groups")
	}
	alice.answer([]string{m[1]}, "stake", "import-key", "bpay", at("bpay.vkey"))

	// the two owners' accounts
	alice.send("stake", "register", "apay", "apay")
	bob.send("stake", "register", "bpay", "bpay")

	// the registration, signed by three computers
	url, doc := web(t)
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.do("stake", "delegation-cert", "quartz", "bpay")
	alice.do("pool", "descriptor", "new", "quartz", "--owner", "apay", "--owner", "bpay:external", "--reward", "apay", "--pledge", "100000000", "--cost", "200000000", "--margin", "0.05",
		"--relay", "DNS:relay.example.org:3001", "--relay", "IP:192.0.2.7:3001", "--meta-name", "Quartz", "--meta-description", "A pool for tests", "--meta-ticker", "QRTZ",
		"--meta-homepage", "https://example.org", "--meta-url", url)
	publish := func() {
		out := alice.do("pool", "metadata", "show", "quartz")
		doc.Store(out[strings.Index(out, "{"):]) // to its last line end, which counts
	}
	register := func(first bool, more ...string) []chain.TxID {
		t.Helper()
		alice.do(alice.g("pool", "cert", "generate", "quartz")...)
		publish()
		out := alice.answer([]string{"y", "y"}, alice.g(append([]string{"pool", "register", "quartz", "apay", "--allow-pending"}, more...)...)...)
		mustHave(t, out, "waiting for ")
		sign := func(o *operator, slot, key string) {
			file := at(slot + "." + strconv.Itoa(int(time.Now().UnixNano())))
			alice.do("pool", "witness", "export", "quartz", slot, file)
			mustHave(t, o.answer([]string{"y"}, o.g("pool", "witness", "sign", file, "--key", key)...), "Signed.")
			alice.do(alice.g("pool", "witness", "import", "quartz", file)...)
		}
		sign(cold, "quartz.node", "quartz.node")
		sign(bob, "bpay.staking", "bpay.staking")
		out = alice.answer([]string{"y", "y"}, alice.g("pool", "register", "quartz", "apay")...)
		if deposit := strings.Contains(out, "deposit      500"); deposit != first {
			t.Errorf("the summary shows a deposit: %v; a first registration: %v", deposit, first)
		}
		return alice.sent(out)
	}
	before := balance(t, apay)
	register(true)
	if d := before - balance(t, apay); d < 500_000_000 || d > 501_000_000 {
		t.Errorf("the registration cost %d lovelace", d)
	}
	pid, err := chain.ParsePoolBech32(id)
	if err != nil {
		t.Fatal(err)
	}
	state := func() chain.PoolState {
		t.Helper()
		a, err := theNode(t).PoolState(t.Context(), pid)
		if err != nil {
			t.Fatal(err)
		}
		b, err := theOgmios(t).PoolState(t.Context(), pid)
		if err != nil {
			t.Fatal(err)
		}
		x, ok := a.Get()
		y, ok2 := b.Get()
		if !ok || !ok2 || x.Pledge != y.Pledge || x.Cost != y.Cost || x.Margin != y.Margin || x.RewardAddress != y.RewardAddress || x.MetaURL != y.MetaURL || x.MetaHash != y.MetaHash {
			t.Errorf("the pool\nnode   %+v\nogmios %+v", a, b)
		}
		return x
	}
	if p, _ := state().Pledge.Get(); p != 100_000_000 {
		t.Errorf("pledge %d", p)
	}
	for who, s := range map[string]string{"alice": astake, "bob": bstake} {
		a, ok := rewards(t, s)
		if d, _ := a.DelegatedPool.Get(); !ok || d != pid {
			t.Errorf("%s does not delegate to the pool: %+v", who, a)
		}
	}
	alice.do(alice.g("pool", "status", "quartz")...)
	alice.do(alice.g("stake", "status", "apay")...)

	// the operational certificate, issued on the cold computer with what the node
	// knows of the counter
	mustHave(t, alice.do(alice.g("pool", "opcert", "counter", id)...), "none")
	pools, _ := genesisPools(t)
	alice.do(alice.g("pool", "opcert", "counter", pools[0].Bech32())...)
	cold.do("pool", "kes", "generate", "quartz")
	cold.do(cold.g("pool", "opcert", "issue", "quartz")...)

	// the pool votes: cold key by file
	coldSigns := func(name string) string {
		t.Helper()
		alice.do("tx", "witness", "export", name, "quartz.node", at(name))
		shown := cold.answer([]string{"y"}, cold.g("tx", "witness", "sign", at(name), "--key", "quartz.node")...)
		alice.do(alice.g("tx", "witness", "import", name, at(name))...)
		alice.sent(alice.answer([]string{"y"}, alice.g("tx", "witness", "send", name, "--wait")...))
		return shown
	}
	anchor := alice.anchors()
	noConf := actionRE.FindString(alice.answer([]string{"y"}, alice.g("action", "submit", "apay", alice.action(anchor, "no-confidence"), "--wait")...))
	alice.answer([]string{"y"}, alice.g("vote", "submit", "apay", alice.vote(anchor, "quartz", noConf, "no"), "--collect", "ballot")...)
	coldSigns("ballot")
	voted(t, noConf, governance.RolePool, id, governance.No)

	// an update: another pledge, no second deposit; the new pledge is the pool's one
	// epoch later
	alice.do("pool", "descriptor", "set", "quartz", "poolPledge=150000000")
	before = balance(t, apay)
	register(false)
	if d := before - balance(t, apay); d > 1_000_000 {
		t.Errorf("the update cost %d lovelace", d)
	}
	until(t, "the update is in force", 3*time.Minute, func() bool { p, _ := state().Pledge.Get(); return p == 150_000_000 })

	// the retirement: cold key by file
	alice.do(alice.g("pool", "retire-cert", "quartz")...)
	alice.answer([]string{"y"}, alice.g("pool", "retire", "quartz", "apay", "--collect", "goodbye")...)
	mustHave(t, coldSigns("goodbye"), "RETIRE")
	alice.do(alice.g("pool", "status", "quartz")...)
	was, _ := rewards(t, astake)
	until(t, "the pool is retired", 4*time.Minute, func() bool {
		r, err := theNode(t).PoolState(t.Context(), pid)
		if err != nil {
			t.Fatal(err)
		}
		return r.IsNone()
	})
	if a, _ := rewards(t, astake); a.Withdrawable < was.Withdrawable+500_000_000 {
		t.Errorf("the pool deposit did not come back: %d, then %d", was.Withdrawable, a.Withdrawable)
	}

	// and what the accounts hold is taken out
	alice.send("stake", "vote-delegate", "apay", "always-abstain")
	alice.send("wallet", "claim-rewards", "apay", "apay")
	// alice's is not yet: the deposit of the open action comes back to it, and
	// would be lost with the account
	out, err := alice.try(nil, alice.g("stake", "deregister", "apay", "apay", "--wait")...)
	if err == nil {
		t.Error("an account that an open action pays back to was given up")
	}
	mustHave(t, out, "whose deposits are still to be refunded", noConf)
	if _, ok := rewards(t, astake); !ok {
		t.Error("alice's account is gone")
	}
	bob.send("stake", "deregister", "bpay", "bpay", "--single-source")
	if _, ok := rewards(t, bstake); ok {
		t.Error("bob's account is still registered")
	}
}

// anchors gives the operator an IPFS gateway of this machine with a document for
// every action and vote, and returns the flags that name it.
func (o *operator) anchors() []string {
	o.t.Helper()
	url, doc := web(o.t)
	doc.Store(`{"body":{"title":"devnet"}}`)
	o.config("ipfs", `gateway = "`+strings.TrimSuffix(url, "p.json")+`ipfs/"`)
	return []string{"--anchor-url", "ipfs://bafkreiabc", "--anchor-unverified"}
}

// action makes an action file paid by apay and returns its name.
func (o *operator) action(anchor []string, kind string, more ...string) string {
	o.t.Helper()
	return o.stored(`\S+\.action`, append(append([]string{"action", "create", kind, "apay"}, anchor...), more...))
}

func (o *operator) vote(anchor []string, voter, action, decision string) string {
	o.t.Helper()
	return o.stored(`\S+\.vote`, append([]string{"vote", "create", voter, action, decision}, anchor...))
}

func (o *operator) stored(pattern string, args []string) string {
	o.t.Helper()
	m := regexp.MustCompile(pattern).FindString(o.do(o.g(args...)...))
	if m == "" {
		o.t.Fatal("no file")
	}
	return filepath.Base(m)
}

// voted: the node holds the vote of a DRep or a pool, named by its bech32 id, as
// soon as it is in a block.
func voted(t *testing.T, action string, role governance.Role, by string, want governance.Decision) {
	t.Helper()
	as, err := theNode(t).GovActions(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := as.Get()
	for _, a := range all {
		if a.ID.Hex() == action {
			for v, d := range a.Votes {
				id := chain.PoolID(v.Cred.Hash).Bech32()
				if role == governance.RoleDRep {
					id = chain.DRepCIP129(chain.DRepID{Script: v.Cred.Script, Hash: v.Cred.Hash})
				}
				if v.Role == role && id == by && d == want {
					return
				}
			}
			t.Errorf("the votes on %s: %+v", action, a.Votes)
			return
		}
	}
	t.Errorf("the node does not list %s: %+v", action, as)
}

var actionRE = regexp.MustCompile(`[0-9a-f]{64}#[0-9]+`)

// Governance: a DRep, an information action and the vote of the DRep on it, and an
// action to vote against. The pool's vote is in TestJourneyPool.
func TestJourneyGovernance(t *testing.T) {
	f := faucet(t, "node")
	alice := newOperator(t, "alice", "node", "ogmios")
	addr, stake := alice.wallet("apay")
	f.send("wallet", "send", "faucet", addr, "300000000000")
	alice.send("stake", "register", "apay", "apay")
	alice.do("drep", "keys", "generate", "rep")
	alice.send("drep", "register", "rep", "apay")
	alice.do(alice.g("drep", "status", "rep")...)
	alice.send("stake", "vote-delegate", "apay", "rep")
	if a, _ := rewards(t, stake); a.VoteDelegation.IsNone() {
		t.Errorf("%+v", a)
	}

	anchor := alice.anchors()
	create := func(kind string, more ...string) string { t.Helper(); return alice.action(anchor, kind, more...) }
	out := alice.answer([]string{"y"}, alice.g("action", "submit", "apay", create("info"), "--wait")...)
	alice.sent(out)
	info := actionRE.FindString(out)
	if info == "" {
		t.Fatal("no action id")
	}
	// The deposit of an action of this very epoch comes back to the account, so it
	// cannot be given up (SPO-Xchain-OUT-752).
	if out, err := alice.try(nil, alice.g("stake", "deregister", "apay", "apay", "--wait")...); err == nil || !strings.Contains(out, info) {
		t.Errorf("an account that an action of this epoch pays back to: %v", err)
	}
	alice.send("vote", "submit", "apay", alice.vote(anchor, "rep", info, "yes"))
	alice.do(alice.g("vote", "tally", info)...)
	acc, _ := rewards(t, stake)
	rep, _ := acc.VoteDelegation.Get()
	voted(t, info, governance.RoleDRep, rep, governance.Yes)
	alice.send("action", "submit", "apay", create("no-confidence"))
	alice.send("drep", "retire", "rep", "apay", "--single-source")
}

// Actions the constitution's guardrails script has to agree to: a withdrawal from
// the treasury and a change of a parameter. The script is evaluated by Ogmios.
func TestJourneyGuardrails(t *testing.T) {
	if os.Getenv("SPO_TEST_GUARDRAILS") == "" {
		t.Skip("SPO_TEST_GUARDRAILS is not set: it says that the network foresees 100000 slots (DEVNET_K=20000 tools/devnet.sh up DIR)")
	}
	f := faucet(t, "node")
	alice := newOperator(t, "alice", "node", "ogmios")
	addr, stake := alice.wallet("apay")
	f.send("wallet", "send", "faucet", addr, "300000000000")
	alice.send("stake", "register", "apay", "apay")
	anchor := alice.anchors()
	create := func(kind string, more ...string) string { t.Helper(); return alice.action(anchor, kind, more...) }

	putFile(t, filepath.Join(alice.dir, "guard.plutus"), readFile(t, filepath.Join(private(t), "guardrails.plutus")))
	guard := []string{"--guardrails-script", filepath.Join(alice.dir, "guard.plutus")}
	// A payment takes every output of the payer, so the collateral is made anew.
	f.send("wallet", "send", "faucet", addr, "8000000")
	alice.send(append([]string{"action", "submit", "apay", create("treasury-withdrawal", "--amount", "1000000", "--to", stake)}, guard...)...)
	f.send("wallet", "send", "faucet", addr, "8000000")
	alice.send(append([]string{"action", "submit", "apay", create("parameter-change", "--param", "key-reg-deposit-amt=3000000")}, guard...)...)
	for name, r := range map[string]reader{"node": theNode(t), "ogmios": theOgmios(t)} {
		got, err := r.GovActions(t.Context(), nil)
		as, ok := got.Get()
		kinds := map[governance.ActionKind]bool{}
		for _, a := range as {
			kinds[a.Kind] = true
		}
		// Ogmios lists them from the next epoch.
		if err != nil || !ok || name == "node" && !(kinds[governance.TreasuryWithdrawals] && kinds[governance.ParameterChange]) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The network splits; a transaction is in blocks of one half only; the halves meet
// and the longer chain wins. What was confirmed is not, or is elsewhere, and both
// adapters say so.
func TestRollback(t *testing.T) {
	state := private(t)
	f := faucet(t, "node")
	addr, _ := f.wallet("there")
	n, o := theNode(t), theOgmios(t)
	other := nodeAt(t, filepath.Join(state, "node2.sock"))
	if err := o.Follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	tip := func(socket string) uint64 {
		var v struct{ Block uint64 }
		if err := json.Unmarshal([]byte(script(t, "tip", socket)), &v); err != nil {
			t.Fatal(err)
		}
		return v.Block
	}
	for try := 0; ; try++ {
		script(t, "partition")
		id := f.send("wallet", "send", "faucet", addr, "3000000")[0]
		look := func(r reader) chain.Reading[chain.TxStatus] {
			t.Helper()
			st, err := r.TxStatus(t.Context(), chainport.TxStatusQuery{ID: id, Outputs: 1, Depth: 100})
			if err != nil {
				t.Fatal(err)
			}
			return st
		}
		a, b := look(n), look(o)
		x, ok1 := a.Get()
		y, ok2 := b.Get()
		if !ok1 || !ok2 || x.Confirmations == 0 || x.BlockHeight != y.BlockHeight {
			script(t, "heal")
			t.Fatalf("on the lone half\nnode   %+v %s\nogmios %+v %s", x, a.Why(), y, b.Why())
		}
		if st := look(other); !st.IsUnknown() {
			t.Errorf("the other half: %+v", st)
		}
		// Heal when the other half is longer, and node 1 has not gone too far to
		// come back (k is 10).
		until(t, "one half is longer", 5*time.Minute, func() bool {
			here, there := tip("node1.sock"), tip("node2.sock")
			return there > here || here > x.BlockHeight+6
		})
		script(t, "heal")
		until(t, "the halves are one", 3*time.Minute, func() bool { a, b := tip("node1.sock"), tip("node2.sock"); return a == b && a > x.BlockHeight+1 })
		// Which half won is cardano-cli's word, not that of what is tested: a block
		// may have come between the look at the tips and the healing.
		if len(cardanoCLI(t, "conway", "query", "utxo", "--output-json", "--tx-in", id.String()+"#0")) > 0 {
			if try == 7 {
				t.Skip("the half with the transaction won eight times")
			}
			t.Log("this half won: again")
			continue
		}
		a, b = look(n), look(o)
		x2, ok1 := a.Get()
		y2, ok2 := b.Get()
		t.Logf("before %+v\nafter, node   %+v %s\nafter, ogmios %+v %s", x, x2, a.Why(), y2, b.Why())
		// A node does not put the transactions of a block that was rolled back into
		// its mempool again: this one is gone, and neither says that it is there.
		if ok1 || ok2 {
			t.Errorf("a transaction that no block holds: node %+v, ogmios %+v", x2, y2)
		}
		// Its input is unspent, which proves it, where the inputs are known; and the
		// payment can be made again.
		again := f.send("wallet", "send", "faucet", addr, "3000000")[0]
		located(t, again, 2)
		return
	}
}
