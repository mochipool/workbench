package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	dgov "github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// chainMore is chainFor with the outputs, the DReps and the script evaluation that
// the requests of these journeys need.
type chainMore struct {
	*chainFor
	utxos  string // the rows of address_utxos
	guard  string // the constitution's script, when there is one
	ogmios func([]byte) (int, string)
}

func standInsMore(t *testing.T) *chainMore {
	t.Helper()
	k := &chainMore{chainFor: standIns(t)}
	http.DefaultTransport = k // standIns restores the old one
	return k
}

func (k *chainMore) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case req.URL.Host == "uptime.live" && k.guard != "":
		doc, err := os.ReadFile(lightParamsDoc)
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(doc, &m); err != nil {
			return nil, err
		}
		m["sposcriptsLightMode"].(map[string]any)["lastUpdate"] = time.Now().Format(time.RFC1123Z)
		m["constitution"].(map[string]any)["script"] = k.guard
		out, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		return k.respond(200, out, req), nil
	case req.URL.Host != koiosLoopback:
	case req.URL.Path == "/api/v1/address_utxos" && k.utxos != "":
		return k.respond(200, []byte(k.utxos), req), nil
	case req.URL.Path == "/api/v1/ogmios" && k.ogmios != nil:
		status, answer := k.ogmios(nil)
		return k.respond(status, []byte(answer), req), nil
	case req.URL.Path == "/api/v1/drep_info":
		var q struct {
			IDs []string `json:"_drep_ids"`
		}
		if body, _ := io.ReadAll(req.Body); json.Unmarshal(body, &q) != nil || len(q.IDs) != 1 {
			return k.respond(400, []byte(`"bad"`), req), nil
		}
		return k.respond(200, regexp.MustCompile(`drep1[a-z0-9]+`).ReplaceAll(recorded(k.t, "drep_info_unknown.json"), []byte(q.IDs[0])), req), nil
	}
	return k.chainFor.RoundTrip(req)
}

// lastView decodes the transaction that was submitted last.
func (k *chainMore) lastView(t *testing.T, n int) (party.TxView, []byte) {
	t.Helper()
	if len(k.submitted) != n {
		t.Fatalf("%d transactions were submitted, want %d", len(k.submitted), n)
	}
	tx := k.submitted[n-1]
	body, err := native.TxViewer{}.BodyOf(tx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := native.TxViewer{}.View(body)
	if err != nil {
		t.Fatal(err)
	}
	return v, tx
}

// signByFile carries one signature: out of the collection, to its signer, and back.
func signByFile(t *testing.T, from, by *operator, name, slot, key string) (shown string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "x.witness")
	from.do("tx", "witness", "export", name, slot, file)
	shown = by.answer([]string{"y"}, by.g("tx", "witness", "sign", file, "--key", key)...)
	mustHave(t, shown, "BEFORE YOU SIGN", "Signed.")
	mustHave(t, from.do(from.g("tx", "witness", "import", name, file)...), "Every slot is signed")
	return strings.Join(strings.Fields(shown[strings.Index(shown, "BEFORE YOU SIGN"):]), " ")
}

func sharedByFiles(t *testing.T, a, b *operator, extra ...string) (addr string) {
	t.Helper()
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	a.wallet("amember")
	b.wallet("bmember")
	b.wallet("third")
	a.do("wallet", "export-key", "amember", at("a.vkey"))
	b.do("wallet", "export-key", "bmember", at("b.vkey"))
	b.do("wallet", "export-key", "third", at("c.vkey"))
	re := regexp.MustCompile(`address  (addr_test1[a-z0-9]+)`)
	one := a.do(append([]string{"wallet", "shared", "new", "coop", "--required", "2", "--member", "amember", "--member", "bob=" + at("b.vkey"), "--member", "carol=" + at("c.vkey")}, extra...)...)
	two := b.do(append([]string{"wallet", "shared", "new", "ours", "--required", "2", "--member", "alice=" + at("a.vkey"), "--member", "bmember", "--member", "third"}, extra...)...)
	m, n := re.FindStringSubmatch(one), re.FindStringSubmatch(two)
	if m == nil || n == nil || m[1] != n[1] {
		t.Fatalf("two members have two addresses:\n%s\n%s", one, two)
	}
	return m[1]
}

// Two of three members send tokens out of the shared wallet, by files. The second one
// is shown the tokens and where they go; the rest returns to the wallet.
//
// spec: SPO-Xparty-OUT-601, SPO-Xparty-PRE-601
func TestJourneySharedWalletSendsTokens(t *testing.T) {
	k := standInsMore(t)
	alice, bob := newPeers(t, privateDERP(t), "alice")[0], newOperator(t, "bob", "offline")
	addr := sharedByFiles(t, alice, bob)
	k.funded = addr
	policy := strings.Repeat("ab", 28)
	k.utxos = `[{"tx_hash":"` + strings.Repeat("6b", 32) + `","tx_index":0,"value":"100000000","asset_list":[{"policy_id":"` + policy + `","asset_name":"474f4c44","quantity":"50"}],"datum_hash":null,"inline_datum":null,"reference_script":null}]`
	dest, _ := alice.wallet("shop")

	send := alice.g("wallet", "shared", "send", "coop", dest, "--asset", policy+"474f4c44=12", "--signer", "amember", "--signer", "bob")
	alice.refused("--collect NAME", append(send, "--yes")...)
	alice.refused("", append(alice.g("wallet", "shared", "send", "coop", dest, "--asset", policy+"474f4c44=51", "--signer", "amember", "--signer", "bob"), "--collect", "toomuch", "--yes")...)
	mustHave(t, alice.answer([]string{"y"}, append(send, "--collect", "gold")...), "1 of 2 signed", "spo tx witness export gold bob FILE")
	shown := signByFile(t, alice, bob, "gold", "bob", "bmember")
	mustHave(t, shown, "SHARED WALLET", "12 ", "goes to "+dest, "goes to your shared wallet ours", "the fee is")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "gold")...), "Submitted transaction ")
	v, _ := k.lastView(t, 1)
	if len(v.Outputs) != 2 || v.Outputs[0].Address != dest || len(v.Outputs[0].Assets) != 1 || v.Outputs[0].Assets[0].Quantity != 12 ||
		v.Outputs[1].Address != addr || len(v.Outputs[1].Assets) != 1 || v.Outputs[1].Assets[0].Quantity != 38 {
		t.Errorf("outputs %+v", v.Outputs)
	}
}

// A shared wallet with a stake part registers and delegates in one transaction that
// two of three members sign. Its slots cannot be given to a party.
//
// spec: SPO-Xparty-PRE-603, SPO-Xparty-OUT-602, SPO-Xparty-SEC-600
func TestJourneySharedStakeDelegation(t *testing.T) {
	k := standInsMore(t)
	alice, bob := newPeers(t, privateDERP(t), "alice")[0], newOperator(t, "bob", "offline")
	addr := sharedByFiles(t, alice, bob, "--stake")
	k.funded, k.newcomer = addr, true
	mustHave(t, alice.do("wallet", "shared", "show", "coop"), "stake    stake_test17")

	del := alice.g("wallet", "shared", "delegate", "coop", "--drep", "always-abstain", "--signer", "amember", "--signer", "bob")
	mustHave(t, alice.answer([]string{"y"}, append(del, "--collect", "stk")...), "1 of 2 signed")
	alice.refused("file", alice.g("tx", "witness", "assign", "stk", "bob", "bob")...)
	shown := signByFile(t, alice, bob, "stk", "bob", "bmember")
	mustHave(t, shown, "SHARED WALLET ours", "pays a deposit of 2.000000 ADA", "(your shared wallet ours)", "always-abstain", "goes to your shared wallet ours")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "stk")...), "Submitted transaction ")
	v, _ := k.lastView(t, 1)
	if len(v.Certificates) != 2 || !strings.HasPrefix(v.Certificates[0].Credential, "script:") || v.Certificates[0].Deposit == nil ||
		v.Certificates[1].DRep != "always-abstain" || v.Certificates[1].Credential != v.Certificates[0].Credential ||
		len(v.Outputs) != 1 || v.Outputs[0].Address != addr || v.Outputs[0].Lovelace+v.Fee != 998_000_000 {
		t.Errorf("%+v %+v fee %d", v.Certificates, v.Outputs, v.Fee)
	}

	// Rewards and the end of the registration are refused while there is none.
	alice.refused("not registered", alice.g("wallet", "shared", "claim-rewards", "coop", "--signer", "amember", "--signer", "bob", "--collect", "rew", "--yes")...)
}

// A DRep whose key is on another computer is registered with a collected signature.
// Its holder names the key by its role, sees the deposit, and cannot be made to use
// the key for a transaction that does not need it.
//
// spec: SPO-Xparty-PRE-600, SPO-Xparty-SEC-602, SPO-Xparty-IF-600
func TestJourneyDRepRegistrationCollected(t *testing.T) {
	k := standInsMore(t)
	alice, bob := newPeers(t, privateDERP(t), "alice")[0], newOperator(t, "bob", "offline")
	k.funded, _ = alice.wallet("apay")
	other, _ := bob.wallet("bpay")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	bob.do("drep", "keys", "generate", "rep")
	alice.refused("--collect", alice.g("drep", "register", "rep", "apay", "--yes")...)
	idRE := regexp.MustCompile(`DRep id\s+(drep1[a-z0-9]+)`)
	out := bob.do("drep", "export-key", "rep", at("rep.vkey"))
	in := alice.do("drep", "import-key", "rep", at("rep.vkey"))
	if a, b := idRE.FindStringSubmatch(out), idRE.FindStringSubmatch(in); a == nil || b == nil || a[1] != b[1] {
		t.Fatalf("the ids differ:\n%s\n%s", out, in)
	}
	alice.refused("already", "drep", "import-key", "rep", at("rep.vkey"))

	reg := alice.g("drep", "register", "rep", "apay")
	alice.refused("--collect", append(reg, "--yes")...)
	mustHave(t, alice.answer([]string{"y"}, append(reg, "--collect", "newrep")...), "1 of 2 signed", "rep.drep", "Nothing was sent")
	alice.refused("file", alice.g("tx", "witness", "assign", "newrep", "rep.drep", "bob")...)
	alice.do("tx", "witness", "export", "newrep", "rep.drep", at("r.witness"))
	bob.refused("", bob.g("tx", "witness", "sign", at("r.witness"), "--key", "rep")...)
	bob.refused("", bob.g("tx", "witness", "sign", at("r.witness"), "--key", "bpay")...)
	shown := signByFile(t, alice, bob, "newrep", "rep.drep", "rep.drep")
	mustHave(t, shown, "you sign with the DREP KEY", "pays a deposit of 500.000000 ADA", "the fee is")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "newrep")...), "Submitted transaction ")
	v, _ := k.lastView(t, 1)
	if len(v.Certificates) != 1 || v.Certificates[0].Kind != party.CertDRepRegistration {
		t.Errorf("%+v", v.Certificates)
	}

	// Alice pays somebody, and hands the payment over as if it needed the DRep key.
	mustHave(t, alice.answer([]string{"y"}, alice.g("wallet", "send", "apay", other, "5000000", "--collect", "plain")...), "signed")
	alice.do("tx", "witness", "export", "plain", "apay", at("p.witness"))
	raw, err := os.ReadFile(at("p.witness"))
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.ReplaceAll(string(raw), `"apay"`, `"rep.drep"`)
	if err := os.WriteFile(at("f.witness"), []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	bob.refused("", bob.g("tx", "witness", "sign", at("f.witness"), "--key", "rep.drep")...)
}

// A treasury withdrawal under a constitution with a guardrails script is proposed
// with a payer whose key is on another computer. The signer reads who gets the
// treasury's money, who gets the deposit back and what is at stake.
//
// spec: SPO-Xparty-PRE-600, SPO-Xparty-PRE-601, SPO-Xparty-SEC-601
func TestJourneyTreasuryWithdrawalCollected(t *testing.T) {
	script, err := txbuild.ParseScriptFile([]byte(guardScript))
	if err != nil {
		t.Fatal(err)
	}
	k := standInsMore(t)
	k.guard, k.ogmios = hex.EncodeToString(script.Hash[:]), ogmiosBudget(1_500_000, 900_000_000)
	k.utxos = utxoRows(utxoRow(0x6b, 0, 3_000_000_000_000), utxoRow(0x6c, 2, 6_000_000))
	alice, bob := newPeers(t, privateDERP(t), "alice")[0], newOperator(t, "bob", "offline")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	pay, _ := bob.wallet("purse")
	k.funded = pay
	bob.do("wallet", "export-key", "purse", at("purse.vkey"))
	alice.refused("not one of this key", "wallet", "import-key", "purse", at("purse.vkey"), "--address", destAddress)
	mustHave(t, alice.do("wallet", "import-key", "purse", at("purse.vkey"), "--address", pay), pay)

	stake := "stake_test1uqeezcegh25rcskmmn0gy5fzenczfj34n8qeefhmz6taeycqg9wts"
	_, sb, err := chain.Bech32Decode(stake)
	if err != nil {
		t.Fatal(err)
	}
	ah, err := dgov.ParseHash32(govAHash)
	if err != nil {
		t.Fatal(err)
	}
	act := dgov.Action{Kind: dgov.TreasuryWithdrawals, Deposit: 100_000_000_000, Return: chain.StakeAddress(stake), Anchor: dgov.Anchor{URL: govAnchor, Hash: ah},
		Withdrawals: []dgov.Withdrawal{{Account: chain.StakeAddress(stake), Amount: 77_000_000}}, Guardrails: &script.Hash}
	copy(act.ReturnKey.Hash[:], sb[1:])
	copy(act.Withdrawals[0].Key.Hash[:], sb[1:])
	built, err := native.Ledger{}.BuildActionFile(act)
	if err != nil {
		t.Fatal(err)
	}
	name := "ret_treasurywithdrawals_261116000000"
	putPublic(t, alice.dir, ports.NamedRef{Name: name, Kind: ports.GovActionFile}, built.Envelope)
	if err := os.WriteFile(at("guard.plutus"), []byte(guardScript), 0o600); err != nil {
		t.Fatal(err)
	}
	submit := alice.g("action", "submit", "purse", name, "--guardrails-script", at("guard.plutus"))
	alice.refused("--collect", append(submit, "--yes")...)
	mustHave(t, alice.answer([]string{"y"}, append(submit, "--collect", "treasury")...), "0 of 1 signed", "Nothing was sent")
	alice.refused("file", alice.g("tx", "witness", "assign", "treasury", "purse", "bob")...)
	shown := signByFile(t, alice, bob, "treasury", "purse", "purse")
	mustHave(t, shown, "proposal 1 of 1 asks for: TREASURY", "Its deposit of 100000.000000 ADA returns to "+stake+" (NO account of yours)",
		"takes 77.000000 ADA from the treasury to "+stake, "if the constitution's script fails on the chain")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "treasury")...), "Submitted transaction ")
	v, tx := k.lastView(t, 1)
	if len(v.Proposals) != 1 || v.ScriptDataHash == nil {
		t.Errorf("%+v", v)
	}
	if as, err := (native.TxViewer{}).ActionsOf(mustBody(t, tx)); err != nil || len(as) != 1 || as[0].Withdrawals[0].Amount != 77_000_000 {
		t.Errorf("%+v %v", as, err)
	}
}

func mustBody(t *testing.T, tx []byte) []byte {
	t.Helper()
	b, err := native.TxViewer{}.BodyOf(tx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Tokens under a policy whose key is on another computer are made with its collected
// signature, and the record of the asset follows when the transaction is sent.
//
// spec: SPO-Xparty-PRE-600, SPO-Xparty-SEC-602
func TestJourneyMintCollected(t *testing.T) {
	k := standInsMore(t)
	alice, bob := newPeers(t, privateDERP(t), "alice")[0], newOperator(t, "bob", "offline")
	k.funded, _ = alice.wallet("apay")
	key := filepath.Join(t.TempDir(), "p.vkey")
	idRE := regexp.MustCompile(`policy id\s+([0-9a-f]{56})`)
	bob.do("policy", "new", "shop")
	a := idRE.FindStringSubmatch(bob.do("policy", "export-key", "shop", key))
	b := idRE.FindStringSubmatch(alice.do("policy", "import-key", "shop", key))
	if a == nil || b == nil || a[1] != b[1] {
		t.Fatalf("policy ids %v and %v", a, b)
	}
	mint := alice.g("asset", "mint", "shop.GOLD", "5", "apay")
	alice.refused("--collect", append(mint, "--yes")...)
	mustHave(t, alice.answer([]string{"y"}, append(mint, "--collect", "coins")...), "1 of 2 signed", "shop.policy")
	shown := signByFile(t, alice, bob, "coins", "shop.policy", "shop.policy")
	mustHave(t, shown, "POLICY KEY", "it MINTS 5", "OF YOURS")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "coins")...), "Submitted transaction ")
	if v, _ := k.lastView(t, 1); len(v.Mint) != 1 || hex.EncodeToString(v.Mint[0].Policy[:]) != a[1] || v.Mint[0].Quantity != 5 {
		t.Errorf("%+v", v.Mint)
	}
}
