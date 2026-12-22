package native

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// The golden record of every Cardano byte string this adapter and the domain
// codecs produce (ADR 0019). It was recorded before the encodings moved to Blink
// Labs' types and before their modules were raised, so a change of either that
// alters one byte of a body, a hash, an address, a certificate, a script, a
// message or a key file fails here. It is rewritten with
//
//	go test ./internal/adapters/native -run TestGoldenEncodings -update-golden
//
// only when a difference is a bug of ours, and the commit says which.
var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden/encodings.txt")

const goldenPath = "testdata/golden/encodings.txt"

type golden struct {
	t     *testing.T
	lines []string
	seen  map[string]bool
}

func (g *golden) add(name, value string) {
	if g.seen[name] {
		g.t.Fatalf("the golden case %q is recorded twice", name)
	}
	g.seen[name] = true
	g.lines = append(g.lines, name+"\t"+strings.ReplaceAll(value, "\n", "\\n"))
}

func (g *golden) hex(name string, b []byte, err error) {
	if err != nil {
		g.t.Errorf("%s: %v", name, err)
		return
	}
	g.add(name, hex.EncodeToString(b))
}

func (g *golden) text(name, s string, err error) {
	if err != nil {
		g.t.Errorf("%s: %v", name, err)
		return
	}
	g.add(name, s)
}

// refused records that a case is refused; the message is not part of the record.
func (g *golden) refused(name string, err error) {
	if err == nil {
		g.t.Errorf("%s: accepted", name)
		return
	}
	g.add(name, "refused")
}

func gh(seed byte) (h [28]byte) {
	for i := range h {
		h[i] = seed + byte(i)
	}
	return h
}

func gh32(seed byte) (h [32]byte) {
	for i := range h {
		h[i] = seed ^ byte(i*7)
	}
	return h
}

func goldenAddr(t *testing.T, network uint8, pay byte, stk *byte) chain.Address {
	t.Helper()
	var s *chain.KeyHash
	if stk != nil {
		k := chain.KeyHash(gh(*stk))
		s = &k
	}
	a, err := Ledger{}.BuildAddress(network, chain.KeyHash(gh(pay)), s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// integers at every width of a CBOR head and at the ends of the ledger's types.
var goldenInts = []uint64{0, 1, 23, 24, 255, 256, 65535, 65536, 1<<32 - 1, 1 << 32, 45_000_000_000_000_000, 1<<63 - 1, 1 << 63, 1<<64 - 1}

// spec: SPO-Xledger-INV-941
func TestGoldenEncodings(t *testing.T) {
	g := &golden{t: t, seen: map[string]bool{}}
	goldenAddresses(t, g)
	goldenKeys(t, g)
	goldenOpCerts(t, g)
	goldenScripts(t, g)
	goldenCose(g)
	goldenStakeCerts(g)
	goldenPoolCerts(g)
	goldenVotes(g)
	goldenActions(g)
	goldenBodies(t, g)

	got := strings.Join(g.lines, "\n") + "\n"
	if *updateGolden {
		if err := os.MkdirAll("testdata/golden", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	wantLines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	for _, l := range wantLines {
		k, v, _ := strings.Cut(l, "\t")
		want[k] = v
	}
	for _, l := range g.lines {
		k, v, _ := strings.Cut(l, "\t")
		w, ok := want[k]
		switch {
		case !ok:
			t.Errorf("%s is not in the golden record", k)
		case w != v:
			t.Errorf("%s differs from the golden record\n  want %s\n  got  %s", k, w, v)
		}
		delete(want, k)
	}
	for k := range want {
		t.Errorf("%s is in the golden record and was not produced", k)
	}
}

func goldenAddresses(t *testing.T, g *golden) {
	s := byte(0x40)
	for _, net := range []uint8{0, 1} {
		g.text(fmt.Sprintf("address/enterprise/%d", net), string(goldenAddr(t, net, 1, nil)), nil)
		g.text(fmt.Sprintf("address/base/%d", net), string(goldenAddr(t, net, 1, &s)), nil)
		a, err := Ledger{}.BuildStakeAddress(net, chain.KeyHash(gh(s)))
		g.text(fmt.Sprintf("address/stake/%d", net), string(a), err)
	}
	h := gh(9)
	g.text("id/pool", chain.PoolID(h).Bech32(), nil)
	for _, script := range []bool{false, true} {
		g.text(fmt.Sprintf("id/drep-cip129/script=%t", script), chain.DRepCIP129(chain.DRepID{Script: script, Hash: h}), nil)
		d, err := governance.DRepIDsOf(governance.Credential{Script: script, Hash: h})
		g.text(fmt.Sprintf("id/drep/script=%t", script), fmt.Sprintf("%+v", d), err)
		for _, hot := range []bool{false, true} {
			c, err := governance.CommitteeIDsOf(governance.Credential{Script: script, Hash: h}, hot)
			g.text(fmt.Sprintf("id/committee/hot=%t/script=%t", hot, script), fmt.Sprintf("%+v", c), err)
		}
	}
	for _, ix := range []uint32{0, 1, 23, 24, 127, 128, 255} {
		id, err := governance.ActionID{TxID: gh32(3), Index: ix}.CIP129()
		g.text(fmt.Sprintf("id/gov-action/%d", ix), id, err)
	}
	for _, name := range []string{"", "a", "SPO", strings.Repeat("z", 32)} {
		g.text(fmt.Sprintf("id/asset/%x", name), chain.AssetFingerprint(chain.AssetID{Policy: h, Name: []byte(name)}), nil)
	}
	cal, err := cose.CalidusID(make([]byte, 32))
	g.text("id/calidus", cal, err)
}

func goldenKeys(t *testing.T, g *golden) {
	ctx := context.Background()
	m := secret.Take([]byte(testPhrase))
	defer m.Destroy()
	pair := func(name string, p keyport.KeyPair, err error) {
		if err != nil {
			t.Errorf("%s: %v", name, err)
			return
		}
		defer p.SKey.Destroy()
		g.text(name+"/vkey", string(p.VKey), nil)
		_ = p.SKey.Use(func(b []byte) error { // a public test phrase, recorded as a digest all the same
			g.text(name+"/skey-sha256", fmt.Sprintf("%x", sha256.Sum256(b)), nil)
			return nil
		})
	}
	k := SoftwareKeys{}
	for _, at := range [][2]uint32{{0, 0}, {1, 3}, {5, 250}} {
		n := fmt.Sprintf("key/%d-%d/", at[0], at[1])
		w, err := k.DeriveWallet(ctx, m, at[0], at[1])
		pair(n+"payment", w.Payment, err)
		pair(n+"stake", w.Stake, err)
		p, err := k.DeriveDRep(ctx, m, at[0], at[1])
		pair(n+"drep", p, err)
		p, err = k.DeriveCommitteeCold(ctx, m, at[0], at[1])
		pair(n+"cc-cold", p, err)
		p, err = k.DeriveCommitteeHot(ctx, m, at[0], at[1])
		pair(n+"cc-hot", p, err)
		p, err = k.DeriveCalidus(ctx, m, at[0], at[1])
		pair(n+"calidus", p, err)
		p, id, err := k.DeriveVoting(ctx, m, at[0], at[1])
		pair(n+"voting", p, err)
		g.text(n+"voting/id", id, err)
	}
}

func goldenOpCerts(t *testing.T, g *golden) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(100 + i)
	}
	skey := `{"type":"StakePoolSigningKey_ed25519","description":"x","cborHex":"5820` + hex.EncodeToString(seed) + `"}`
	s := VaultSigner{Vault: vaultWith(t, skey).Anchor()}
	kes := gh32(5)
	for _, n := range goldenInts {
		out, err := s.IssueOpCert(context.Background(), coldKey(t), signatureport.OpCertRequest{KesVKey: kes[:], Counter: n, KesPeriod: n / 2})
		g.text(fmt.Sprintf("opcert/%d", n), string(out), err)
		g.text(fmt.Sprintf("counter/%d", n), string(pool.IssueCounter{Next: n, ColdVKey: [32]byte(coldVKey())}.Envelope()), nil)
	}
}

// goldenScriptFiles are native scripts in cardano-cli's JSON form.
func goldenScriptFiles() map[string]string {
	key := func(b byte) string { return fmt.Sprintf(`{"type":"sig","keyHash":"%x"}`, gh(b)) }
	many := make([]string, 30)
	for i := range many {
		many[i] = key(byte(i))
	}
	deep := key(1)
	for i := 0; i < 20; i++ {
		deep = `{"type":"all","scripts":[` + deep + `]}`
	}
	return map[string]string{
		"sig":           key(1),
		"all":           `{"type":"all","scripts":[` + key(1) + `,` + key(2) + `]}`,
		"all-empty":     `{"type":"all","scripts":[]}`,
		"any":           `{"type":"any","scripts":[` + key(2) + `,` + key(1) + `]}`,
		"any-empty":     `{"type":"any","scripts":[]}`,
		"at-least-0":    `{"type":"atLeast","required":0,"scripts":[]}`,
		"at-least-2":    `{"type":"atLeast","required":2,"scripts":[` + key(1) + `,` + key(2) + `,` + key(3) + `]}`,
		"before":        `{"type":"before","slot":4294967296}`,
		"after":         `{"type":"after","slot":0}`,
		"before-policy": `{"type":"all","scripts":[{"type":"before","slot":123456789},` + key(7) + `]}`,
		"long":          `{"type":"any","scripts":[` + strings.Join(many, ",") + `]}`,
		"deep":          deep,
	}
}

func goldenScripts(t *testing.T, g *golden) {
	files := goldenScriptFiles()
	for _, name := range sortedKeys(files) {
		s, err := nativescript.FromJSON([]byte(files[name]))
		if err != nil {
			t.Errorf("script %s: %v", name, err)
			continue
		}
		g.hex("script/"+name, s.Encode(), nil)
		id, err := Ledger{}.PolicyID([]byte(files[name]))
		g.hex("script/"+name+"/hash", id[:], err)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func goldenCose(g *golden) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub := key.Public().(ed25519.PublicKey)
	h := cose.Blake2b224(pub)
	headers := map[string]byte{"stake": 0xe0, "payment": 0x61}
	for _, net := range slices.Sorted(maps.Keys(headers)) {
		hdr := headers[net]
		addr := append([]byte{hdr}, h[:]...)
		payloads := map[string][]byte{"empty": {}, "short": []byte("hi"), "long": []byte(strings.Repeat("x", 300))}
		for _, name := range slices.Sorted(maps.Keys(payloads)) {
			payload := payloads[name]
			for _, hashed := range []bool{false, true} {
				p := cose.PayloadFor(payload, hashed)
				prot := cose.ProtectedHeader(addr)
				tbs := cose.SigStructure(prot, p)
				s1 := cose.Sign1{Protected: prot, Hashed: hashed, Payload: p, Signature: ed25519.Sign(key, tbs)}
				n := fmt.Sprintf("cose/%s/%s/hashed=%t", net, name, hashed)
				g.hex(n+"/to-be-signed", tbs, nil)
				g.hex(n+"/sign1", s1.Encode(), nil)
			}
		}
	}
	g.hex("cose/key", cose.EncodeKey(pub), nil)
	for _, n := range goldenInts {
		r36 := cose.Cip36{Delegations: []cose.Delegation{{VotePub: gh32(1), Weight: 1}, {VotePub: gh32(2), Weight: 1 + n/2}}, StakePub: [32]byte(pub), Address: append([]byte{0x61}, h[:]...), Nonce: n}
		sh := r36.SigningHash()
		sig := ed25519.Sign(key, sh[:])
		g.hex(fmt.Sprintf("cip36/%d", n), r36.Metadata(sig), nil)
		g.text(fmt.Sprintf("cip36/%d/json", n), r36.MetadataJSON(sig), nil)
		r88 := cose.Cip88{PoolID: h, CalidusPub: gh32(4), Nonce: n}
		sig = ed25519.Sign(key, r88.ToBeSigned())
		g.hex(fmt.Sprintf("cip88/%d", n), r88.Metadata(pub, sig), nil)
		g.text(fmt.Sprintf("cip88/%d/json", n), r88.MetadataJSON(pub, sig), nil)
	}
}

func goldenAnchors() map[string]governance.Anchor {
	return map[string]governance.Anchor{
		"none":  {},
		"short": {URL: "https://a.io", Hash: gh32(1)},
		"long":  {URL: "https://example.com/" + strings.Repeat("p", 108), Hash: gh32(2)},
		"utf8":  {URL: "https://example.com/Übersicht?a=1&b=<2>", Hash: gh32(3)},
	}
}

func goldenStakeCerts(g *golden) {
	k := stake.KeyHash(gh(0x10))
	cert := func(name string, s stake.Spec) {
		c, err := Ledger{}.BuildCertificate(s)
		g.text("cert/"+name, string(c.Envelope), err)
	}
	for _, n := range goldenInts[1:] {
		cert(fmt.Sprintf("registration/%d", n), stake.Spec{Kind: stake.CertRegistration, Stake: k, Deposit: chain.Lovelace(n)})
		cert(fmt.Sprintf("deregistration/%d", n), stake.Spec{Kind: stake.CertDeregistration, Stake: k, Deposit: chain.Lovelace(n)})
		cert(fmt.Sprintf("drep-retirement/%d", n), stake.Spec{Kind: stake.CertDRepRetirement, Stake: k, Deposit: chain.Lovelace(n)})
		cert(fmt.Sprintf("drep-registration/%d", n), stake.Spec{Kind: stake.CertDRepRegistration, Stake: k, Deposit: chain.Lovelace(n)})
	}
	cert("delegation", stake.Spec{Kind: stake.CertPoolDelegation, Stake: k, Pool: chain.PoolID(gh(0x20))})
	for _, d := range []stake.DRep{{Kind: stake.DRepKey, Hash: gh(1)}, {Kind: stake.DRepScript, Hash: gh(2)}, {Kind: stake.DRepAbstain}, {Kind: stake.DRepNoConfidence}} {
		cert("vote-delegation/"+string(d.Kind), stake.Spec{Kind: stake.CertVoteDelegation, Stake: k, DRep: d})
	}
	// A shared wallet's stake part is a script hash.
	for _, n := range []uint64{1, 2_000_000} {
		cert(fmt.Sprintf("script/registration/%d", n), stake.Spec{Kind: stake.CertRegistration, Stake: k, Script: true, Deposit: chain.Lovelace(n)})
		cert(fmt.Sprintf("script/deregistration/%d", n), stake.Spec{Kind: stake.CertDeregistration, Stake: k, Script: true, Deposit: chain.Lovelace(n)})
	}
	cert("script/delegation", stake.Spec{Kind: stake.CertPoolDelegation, Stake: k, Script: true, Pool: chain.PoolID(gh(0x20))})
	for _, d := range []stake.DRep{{Kind: stake.DRepKey, Hash: gh(1)}, {Kind: stake.DRepScript, Hash: gh(2)}, {Kind: stake.DRepAbstain}, {Kind: stake.DRepNoConfidence}} {
		cert("script/vote-delegation/"+string(d.Kind), stake.Spec{Kind: stake.CertVoteDelegation, Stake: k, Script: true, DRep: d})
	}
	cert("committee-authorize", stake.Spec{Kind: stake.CertCommitteeAuthorize, Stake: k, Hot: stake.KeyHash(gh(0x30))})
	anchors := goldenAnchors()
	for _, n := range sortedKeys(anchors) {
		a := anchors[n]
		cert("drep-registration/anchor-"+n, stake.Spec{Kind: stake.CertDRepRegistration, Stake: k, Deposit: 500_000_000, Anchor: a})
		cert("drep-update/anchor-"+n, stake.Spec{Kind: stake.CertDRepUpdate, Stake: k, Anchor: a})
		cert("committee-resign/anchor-"+n, stake.Spec{Kind: stake.CertCommitteeResign, Stake: k, Anchor: a})
	}
}

func goldenPoolSpecs() map[string]pool.RegistrationSpec {
	base := func() pool.RegistrationSpec {
		return pool.RegistrationSpec{Operator: chain.PoolID(gh(1)), VrfKeyHash: gh32(2), Pledge: 100_000_000_000, Cost: 170_000_000,
			Margin: chain.Rational{Num: 3, Den: 100}, RewardAccount: stake.KeyHash(gh(3)), Owners: []stake.KeyHash{stake.KeyHash(gh(3))}}
	}
	out := map[string]pool.RegistrationSpec{"plain": base()}
	s := base()
	s.NetworkID = 1
	out["mainnet"] = s
	s = base()
	s.Owners = []stake.KeyHash{stake.KeyHash(gh(9)), stake.KeyHash(gh(3)), stake.KeyHash(gh(200)), stake.KeyHash(gh(9))}
	out["owners"] = s
	s = base()
	s.Owners = nil
	out["no-owners"] = s
	s = base()
	for i := 0; i < 30; i++ {
		s.Owners = append(s.Owners, stake.KeyHash(gh(byte(251*i))))
	}
	out["many-owners"] = s
	s = base()
	s.MetaURL, s.MetaHash = "https://example.com/pool.json", gh32(8)
	out["metadata"] = s
	s = base()
	s.MetaURL = "https://example.com/" + strings.Repeat("m", 44)
	out["metadata-64"] = s
	s = base()
	s.MetaHash = gh32(8)
	out["hash-without-url"] = s
	s = base()
	s.Relays = []pool.Relay{
		{Kind: pool.RelayIPv4, Host: "203.0.113.7", Port: 3001, HasPort: true}, {Kind: pool.RelayIPv4, Host: "198.51.100.200"},
		{Kind: pool.RelayIPv6, Host: "2001:db8::1", Port: 6000, HasPort: true}, {Kind: pool.RelayIPv6, Host: "2001:db8:1:2:3:4:5:6"},
		{Kind: pool.RelayDNS, Host: "relay.example.com", Port: 65535, HasPort: true}, {Kind: pool.RelayDNS, Host: "relay.example.com"},
		{Kind: pool.RelayDNS, Host: "zero.example.com", Port: 0, HasPort: true}, {Kind: pool.RelaySRV, Host: "_cardano._tcp.example.com"},
	}
	out["relays"] = s
	for _, m := range []chain.Rational{{Num: 0, Den: 1}, {Num: 1, Den: 1}, {Num: 1, Den: 3}, {Num: 999_999_999, Den: 1_000_000_000}, {Num: 1, Den: 1 << 63}, {Num: 1<<64 - 2, Den: 1<<64 - 1}} {
		s = base()
		s.Margin = m
		out[fmt.Sprintf("margin-%d-%d", m.Num, m.Den)] = s
	}
	for _, n := range goldenInts {
		s = base()
		s.Pledge, s.Cost = chain.Lovelace(n), chain.Lovelace(n)
		out[fmt.Sprintf("pledge-%d", n)] = s
	}
	return out
}

func goldenPoolCerts(g *golden) {
	specs := goldenPoolSpecs()
	for _, n := range sortedKeys(specs) {
		c, err := Ledger{}.BuildPoolRegistration(specs[n])
		g.text("pool/"+n, string(c.Envelope), err)
	}
	for _, e := range goldenInts {
		c, err := Ledger{}.BuildPoolRetirement(pool.RetirementSpec{Pool: chain.PoolID(gh(1)), Epoch: e})
		g.text(fmt.Sprintf("pool-retirement/%d", e), string(c.Envelope), err)
	}
	bad := specs["plain"]
	bad.Margin = chain.Rational{Num: 2, Den: 1}
	_, err := Ledger{}.BuildPoolRegistration(bad)
	g.refused("pool/margin-above-one", err)
}

func goldenVoters() []governance.Voter {
	return []governance.Voter{
		{Role: governance.RoleCommitteeHot, Cred: governance.Credential{Hash: gh(1)}},
		{Role: governance.RoleCommitteeHot, Cred: governance.Credential{Hash: gh(2), Script: true}},
		{Role: governance.RoleDRep, Cred: governance.Credential{Hash: gh(3)}},
		{Role: governance.RoleDRep, Cred: governance.Credential{Hash: gh(4), Script: true}},
		{Role: governance.RolePool, Cred: governance.Credential{Hash: gh(5)}},
	}
}

func goldenVotes(g *golden) {
	anchors := goldenAnchors()
	for i, v := range goldenVoters() {
		for _, d := range []governance.Decision{governance.No, governance.Yes, governance.Abstain} {
			for _, an := range sortedKeys(anchors) {
				f, err := Ledger{}.BuildVoteFile(governance.Vote{Voter: v, Action: governance.ActionID{TxID: gh32(7), Index: 0}, Decision: d, Anchor: anchors[an]}, "a <title> & more")
				g.text(fmt.Sprintf("vote/%d/%s/%s", i, d, an), string(f.Envelope), err)
				if i == 0 && d == governance.Yes {
					g.text("vote-cli/"+an, string(f.CLIEnvelope), err)
				}
			}
		}
	}
	for _, ix := range []uint32{1, 23, 24, 255, 256, 65535} {
		f, err := Ledger{}.BuildVoteFile(governance.Vote{Voter: goldenVoters()[4], Action: governance.ActionID{TxID: gh32(7), Index: ix}, Decision: governance.Yes}, "")
		g.hex(fmt.Sprintf("vote/index-%d", ix), f.CBOR, err)
	}
}

func goldenStake(network uint8, script bool, seed byte) chain.StakeAddress {
	h := gh(seed)
	hdr, hrp := byte(0xe0)|network, "stake_test"
	if script {
		hdr |= 0x10
	}
	if network == 1 {
		hrp = "stake"
	}
	s, err := chain.Bech32Encode(hrp, append([]byte{hdr}, h[:]...))
	if err != nil {
		panic(err)
	}
	return chain.StakeAddress(s)
}

func goldenParam(spec governance.ParamSpec, big bool) string {
	switch spec.Type {
	case governance.ParamRational:
		if big {
			return "999999/1000000"
		}
		return "0.51"
	case governance.ParamUnits:
		if big {
			return "(20000000000,62000000)"
		}
		return "(1,2)"
	case governance.ParamCostModels:
		if big {
			vals := make([]string, 30)
			for i := range vals {
				vals[i] = fmt.Sprint(int64(i*i*i*i) * 1_000_003)
			}
			return `{"PlutusV1":[1,2,3],"PlutusV2":[-1,-24,-25,-256,-257,-65537,-4294967297,4611686018427387904],"PlutusV3":[` + strings.Join(vals, ",") + `]}`
		}
		return `{"PlutusV3":[1,2,-3]}`
	}
	if big {
		if m, ok := governance.ParamMax(spec.Name); ok {
			return fmt.Sprint(m)
		}
		return "45000000000000000"
	}
	return "7"
}

func goldenActionCases() map[string]governance.Action {
	cred := func(seed byte, script bool) governance.Credential {
		return governance.Credential{Script: script, Hash: gh(seed)}
	}
	guard := gh(0x77)
	prev := func(ix uint32) *governance.ActionID { return &governance.ActionID{TxID: gh32(0x55), Index: ix} }
	base := func(k governance.ActionKind) governance.Action {
		return governance.Action{Kind: k, Deposit: 100_000_000_000, Return: goldenStake(0, false, 0x21), ReturnKey: cred(0x21, false),
			Anchor: governance.Anchor{URL: "https://example.com/a.json", Hash: gh32(9)}}
	}
	out := map[string]governance.Action{"info": base(governance.InfoAction)}
	a := base(governance.InfoAction)
	a.Return, a.ReturnKey = goldenStake(1, true, 0x22), cred(0x22, true)
	out["info-mainnet-script-return"] = a
	for _, n := range goldenInts[1:] {
		a = base(governance.InfoAction)
		a.Deposit = chain.Lovelace(n)
		out[fmt.Sprintf("info-deposit-%d", n)] = a
	}
	out["no-confidence"] = base(governance.NoConfidenceAction)
	a = base(governance.NoConfidenceAction)
	a.Prev = prev(0)
	out["no-confidence-prev"] = a
	a = base(governance.HardForkInitiation)
	a.Version, a.Prev = governance.Version{Major: 11}, prev(300)
	out["hard-fork"] = a
	a = base(governance.HardForkInitiation)
	a.Version = governance.Version{Major: 10, Minor: 24}
	out["hard-fork-first"] = a
	a = base(governance.NewConstitution)
	a.Constitution = governance.Anchor{URL: "https://example.com/c.txt", Hash: gh32(0x31)}
	out["constitution"] = a
	a.Guardrails, a.Prev = &guard, prev(65535)
	out["constitution-guardrails"] = a
	a = base(governance.TreasuryWithdrawals)
	a.Withdrawals = []governance.Withdrawal{{Account: goldenStake(0, false, 0x61), Key: cred(0x61, false), Amount: 1}}
	out["treasury"] = a
	a.Guardrails = &guard
	a.Withdrawals = []governance.Withdrawal{
		{Account: goldenStake(0, false, 0x61), Key: cred(0x61, false), Amount: 1 << 40},
		{Account: goldenStake(0, true, 0x90), Key: cred(0x90, true), Amount: 23},
		{Account: goldenStake(0, false, 0x02), Key: cred(0x02, false), Amount: 1 << 63},
		{Account: goldenStake(0, true, 0x01), Key: cred(0x01, true), Amount: 24},
	}
	out["treasury-many"] = a
	a = base(governance.UpdateCommittee)
	a.Threshold = chain.Rational{Num: 2, Den: 3}
	a.Add = []governance.CommitteeAdd{{Cold: cred(9, false), Epoch: 700}, {Cold: cred(200, true), Epoch: 1}, {Cold: cred(2, false), Epoch: 1 << 33}}
	a.Remove = []governance.Credential{cred(0x44, false), cred(0x99, true), cred(0x43, false)}
	out["committee"] = a
	a = base(governance.UpdateCommittee)
	a.Threshold, a.Prev = chain.Rational{Num: 1, Den: 1}, prev(1)
	a.Remove = []governance.Credential{cred(1, false)}
	out["committee-remove"] = a
	a = base(governance.UpdateCommittee)
	a.Threshold = chain.Rational{Num: 1, Den: 2}
	a.Add = []governance.CommitteeAdd{{Cold: cred(1, true), Epoch: 5}}
	out["committee-add"] = a

	groups := map[string][]governance.ParamSpec{}
	for _, s := range governance.ParamSpecs {
		key := s.Name
		if s.Group != "" {
			key = "group-" + strings.ReplaceAll(s.Group, " ", "-")
		}
		groups[key] = append(groups[key], s)
	}
	groups["everything"] = governance.ParamSpecs
	for name, specs := range groups {
		for _, big := range []bool{false, true} {
			a = base(governance.ParameterChange)
			if big {
				a.Prev, a.Guardrails = prev(2), &guard
			}
			for _, s := range specs {
				p, err := governance.NormalizeParam(s.Name, goldenParam(s, big))
				if err != nil {
					panic(fmt.Sprintf("%s: %v", s.Name, err))
				}
				a.Params = append(a.Params, p)
			}
			out[fmt.Sprintf("params-%s-big=%t", name, big)] = a
		}
	}
	return out
}

func goldenActions(g *golden) {
	cases := goldenActionCases()
	for _, n := range sortedKeys(cases) {
		f, err := Ledger{}.BuildActionFile(cases[n])
		g.text("action/"+n, string(f.Envelope), err)
	}
	// The reader takes a cost-model value to 2^62; the builder reads back what it
	// wrote, so a larger one is refused before a file exists.
	a := goldenActionCases()["info"]
	a.Kind = governance.ParameterChange
	p, err := governance.NormalizeParam("cost-models", `{"PlutusV2":[9223372036854775807]}`)
	if err == nil {
		a.Params = []governance.ParamChange{p}
		_, err = Ledger{}.BuildActionFile(a)
	}
	g.refused("action/cost-model-above-2^62", err)
}

func goldenBodies(t *testing.T, g *golden) {
	st := byte(0x40)
	addr := goldenAddr(t, 0, 1, &st)
	ent := goldenAddr(t, 0, 2, nil)
	in := func(b byte, ix uint32) chain.Utxo { return chain.Utxo{TxID: gh32(b), Index: ix, Lovelace: 100_000_000} }
	asset := func(p byte, name string, q uint64) chain.AssetAmount {
		return chain.AssetAmount{Asset: chain.AssetID{Policy: gh(p), Name: []byte(name)}, Quantity: q}
	}
	base := func() txbuild.BodySpec {
		return txbuild.BodySpec{Inputs: []chain.Utxo{in(1, 0)}, Outputs: []txbuild.Output{{Address: addr, Lovelace: 1_000_000}}, Fee: 200_000, TTL: 1000}
	}
	cases := map[string]txbuild.BodySpec{"plain": base()}
	put := func(name string, f func(*txbuild.BodySpec)) { s := base(); f(&s); cases[name] = s }
	put("no-ttl", func(s *txbuild.BodySpec) { s.TTL = 0 })
	put("inputs", func(s *txbuild.BodySpec) { s.Inputs = []chain.Utxo{in(9, 1), in(1, 65535), in(9, 0), in(1, 24)} })
	put("many-inputs", func(s *txbuild.BodySpec) {
		s.Inputs = nil
		for i := 0; i < 40; i++ {
			s.Inputs = append(s.Inputs, in(byte(i*37), uint32(i)))
		}
	})
	put("assets", func(s *txbuild.BodySpec) {
		s.Outputs = append(s.Outputs, txbuild.Output{Address: ent, Lovelace: 2_000_000, Assets: []chain.AssetAmount{
			asset(1, "", 1), asset(1, "B", 23), asset(1, "AA", 1<<63-1), asset(1, strings.Repeat("n", 32), 24), asset(2, "A", 1<<32)}})
	})
	put("mint", func(s *txbuild.BodySpec) {
		f := goldenScriptFiles()
		p, err := Ledger{}.PolicyID([]byte(f["sig"]))
		if err != nil {
			t.Fatal(err)
		}
		s.MintScripts = [][]byte{[]byte(f["sig"])}
		s.Mint = []txbuild.MintEntry{{Asset: chain.AssetID{Policy: p, Name: []byte("AA")}, Quantity: 1<<63 - 1}, {Asset: chain.AssetID{Policy: p, Name: []byte("B")}, Quantity: -1 << 62}}
	})
	put("spend-script", func(s *txbuild.BodySpec) {
		s.SpendScripts = [][]byte{[]byte(goldenScriptFiles()["at-least-2"]), []byte(goldenScriptFiles()["all"])}
	})
	put("withdrawal-zero", func(s *txbuild.BodySpec) {
		s.Withdrawals = []txbuild.Withdrawal{{Reward: goldenStake(0, false, 0x40), Credential: stake.KeyHash(gh(0x40)), Amount: 0}}
	})
	put("withdrawals", func(s *txbuild.BodySpec) {
		s.Withdrawals = []txbuild.Withdrawal{{Reward: goldenStake(0, false, 0x90), Credential: stake.KeyHash(gh(0x90)), Amount: 5},
			{Reward: goldenStake(0, false, 0x40), Credential: stake.KeyHash(gh(0x40)), Amount: 1 << 40}}
	})
	put("required-signers", func(s *txbuild.BodySpec) {
		s.RequiredSigners = []chain.KeyHash{chain.KeyHash(gh(9)), chain.KeyHash(gh(1)), chain.KeyHash(gh(9))}
	})
	put("message", func(s *txbuild.BodySpec) { s.Message = []string{"hello", "wörld", strings.Repeat("q", 64)} })
	put("metadata-json", func(s *txbuild.BodySpec) {
		s.MetadataFiles = []txbuild.MetadataFile{{Name: "m.json", Format: txbuild.MetadataJSON,
			Data: []byte(`{"1":{"b":1,"a":[1,-1,"0xabcd","text"],"2":-18446744073709551615},"18446744073709551615":"x"}`)}}
	})
	put("metadata-cbor", func(s *txbuild.BodySpec) {
		s.MetadataFiles = []txbuild.MetadataFile{{Name: "m.cbor", Format: txbuild.MetadataCBOR, Data: []byte{0xa1, 0x18, 0x2a, 0x9f, 0x01, 0x20, 0x41, 0xff, 0xff}}}
	})
	put("certificates", func(s *txbuild.BodySpec) {
		for _, c := range []stake.Spec{{Kind: stake.CertRegistration, Stake: stake.KeyHash(gh(0x40)), Deposit: 2_000_000},
			{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(gh(0x40)), Pool: chain.PoolID(gh(2))},
			{Kind: stake.CertDRepRegistration, Stake: stake.KeyHash(gh(0x41)), Deposit: 500_000_000}} {
			b, err := Ledger{}.BuildCertificate(c)
			if err != nil {
				t.Fatal(err)
			}
			s.Certificates = append(s.Certificates, b)
		}
	})
	put("votes", func(s *txbuild.BodySpec) {
		for i, v := range goldenVoters() {
			for _, ix := range []uint32{3, uint32(i)} {
				if ix == 3 && i == 3 {
					continue
				}
				f, err := Ledger{}.BuildVoteFile(governance.Vote{Voter: goldenVoters()[4-i], Action: governance.ActionID{TxID: gh32(byte(i)), Index: ix}, Decision: governance.Yes}, "")
				if err != nil {
					t.Fatal(err)
				}
				_ = v
				s.Votes = append(s.Votes, txbuild.VoteAttachment{Vote: f.Vote, CBOR: f.CBOR})
			}
		}
	})
	put("proposals", func(s *txbuild.BodySpec) {
		for _, n := range []string{"treasury-many", "info"} {
			f, err := Ledger{}.BuildActionFile(goldenActionCases()[n])
			if err != nil {
				t.Fatal(err)
			}
			s.Proposals = append(s.Proposals, txbuild.ProposalAttachment{Action: f.Action, CBOR: f.CBOR})
		}
	})
	put("plutus", func(s *txbuild.BodySpec) {
		f, err := Ledger{}.BuildActionFile(goldenActionCases()["treasury-many"])
		if err != nil {
			t.Fatal(err)
		}
		s.Proposals = []txbuild.ProposalAttachment{{Action: f.Action, CBOR: f.CBOR}}
		p := vectorAttachment(t)
		p.CollateralPercent, p.TotalCollateral = 150, 300_000
		p.CollateralReturn = &txbuild.Output{Address: ent, Lovelace: 4_700_000}
		h, err := ScriptDataHash(&p)
		g.hex("script-data-hash", h[:], err)
		s.Plutus = &p
	})
	put("many-of-each", func(s *txbuild.BodySpec) { // more than 23 entries: gouroboros alone writes them indefinite
		s.Outputs[0].Assets = nil
		for i := byte(0); i < 30; i++ {
			s.Outputs = append(s.Outputs, txbuild.Output{Address: ent, Lovelace: 1_000_000 + chain.Lovelace(i)})
			s.Outputs[0].Assets = append(s.Outputs[0].Assets, asset(i, "x", uint64(i)+1), asset(1, strings.Repeat("y", int(i)), 5))
			s.Withdrawals = append(s.Withdrawals, txbuild.Withdrawal{Reward: goldenStake(0, i%2 == 1, 7*i), Credential: stake.KeyHash(gh(7 * i)), Script: i%2 == 1, Amount: chain.Lovelace(i)})
			s.RequiredSigners = append(s.RequiredSigners, chain.KeyHash(gh(11*i)))
			c, err := Ledger{}.BuildCertificate(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(gh(i)), Script: i%2 == 1, Pool: chain.PoolID(gh(2))})
			if err != nil {
				t.Fatal(err)
			}
			s.Certificates = append(s.Certificates, c)
			v, err := Ledger{}.BuildVoteFile(governance.Vote{Voter: goldenVoters()[0], Action: governance.ActionID{TxID: gh32(3 * i), Index: 1}, Decision: governance.No}, "")
			if err != nil {
				t.Fatal(err)
			}
			s.Votes = append(s.Votes, txbuild.VoteAttachment{Vote: v.Vote, CBOR: v.CBOR})
			s.Message = append(s.Message, strings.Repeat("z", int(i)+1))
		}
	})
	put("many-mints", func(s *txbuild.BodySpec) {
		p, err := Ledger{}.PolicyID([]byte(goldenScriptFiles()["sig"]))
		if err != nil {
			t.Fatal(err)
		}
		s.MintScripts = [][]byte{[]byte(goldenScriptFiles()["sig"])}
		for i := 0; i < 30; i++ {
			s.Mint = append(s.Mint, txbuild.MintEntry{Asset: chain.AssetID{Policy: p, Name: []byte(strings.Repeat("m", i))}, Quantity: int64(i-15)*2 + 1})
		}
	})
	put("zeros", func(s *txbuild.BodySpec) { s.Fee, s.TTL, s.Outputs = 0, 0, nil })
	put("votes-proposals-certificates", func(s *txbuild.BodySpec) {
		s.Votes, s.Proposals, s.Certificates = cases["votes"].Votes, cases["proposals"].Proposals, cases["certificates"].Certificates
		s.Withdrawals, s.RequiredSigners, s.Message = cases["withdrawals"].Withdrawals, cases["required-signers"].RequiredSigners, cases["message"].Message
		s.Mint, s.MintScripts = cases["mint"].Mint, cases["mint"].MintScripts
	})
	put("plutus-with-the-rest", func(s *txbuild.BodySpec) {
		s.Votes, s.Certificates, s.Withdrawals = cases["votes"].Votes, cases["certificates"].Certificates, cases["withdrawals"].Withdrawals
		s.RequiredSigners, s.Message = cases["required-signers"].RequiredSigners, cases["message"].Message
		s.Proposals, s.Plutus = cases["plutus"].Proposals, cases["plutus"].Plutus
	})
	refused := map[string]func(*txbuild.BodySpec){
		"no-inputs":         func(s *txbuild.BodySpec) { s.Inputs = nil },
		"input-twice":       func(s *txbuild.BodySpec) { s.Inputs = []chain.Utxo{in(1, 0), in(1, 0)} },
		"input-index-65536": func(s *txbuild.BodySpec) { s.Inputs = []chain.Utxo{in(1, 65536)} },
		"withdrawn-twice": func(s *txbuild.BodySpec) {
			w := cases["withdrawals"].Withdrawals[0]
			s.Withdrawals = []txbuild.Withdrawal{w, w}
		},
		"withdrawal-address": func(s *txbuild.BodySpec) { s.Withdrawals = []txbuild.Withdrawal{{Reward: chain.StakeAddress(addr)}} },
		"output-address":     func(s *txbuild.BodySpec) { s.Outputs[0].Address = "addr_test1" },
		"empty-certificate":  func(s *txbuild.BodySpec) { s.Certificates = []stake.Certificate{{}} },
		"empty-proposal":     func(s *txbuild.BodySpec) { s.Proposals = []txbuild.ProposalAttachment{{}} },
		"empty-vote":         func(s *txbuild.BodySpec) { s.Votes = []txbuild.VoteAttachment{{}} },
		"vote-twice":         func(s *txbuild.BodySpec) { v := cases["votes"].Votes[0]; s.Votes = []txbuild.VoteAttachment{v, v} },
		"mint-sums-to-zero": func(s *txbuild.BodySpec) {
			m := cases["mint"].Mint[0]
			m.Quantity = 5
			n := m
			n.Quantity = -5
			s.Mint, s.MintScripts = []txbuild.MintEntry{m, n}, cases["mint"].MintScripts
		},
		"plutus-and-mint": func(s *txbuild.BodySpec) { s.Plutus, s.Mint = cases["plutus"].Plutus, cases["mint"].Mint },
		"plutus-and-spend-script": func(s *txbuild.BodySpec) {
			s.Plutus, s.SpendScripts = cases["plutus"].Plutus, cases["spend-script"].SpendScripts
		},
	}
	for _, name := range sortedKeys(refused) {
		s := base()
		refused[name](&s)
		_, err := Ledger{}.BuildBody(s)
		g.refused("body/refused/"+name, err)
	}
	params := testParams()
	seed := ed25519.NewKeyFromSeed(make([]byte, 32))
	record := func(name string, s txbuild.BodySpec, full bool) {
		b, err := Ledger{}.BuildBody(s)
		if err != nil {
			t.Errorf("body %s: %v", name, err)
			return
		}
		w := txbuild.Witness{VKey: [32]byte(seed.Public().(ed25519.PublicKey)), Signature: [64]byte(ed25519.Sign(seed, b.ID[:]))}
		w2 := txbuild.Witness{VKey: gh32(0xaa), Signature: [64]byte{1, 2, 3}}
		signed, err := Ledger{}.Assemble(b, []txbuild.Witness{w, w2})
		if err != nil {
			t.Errorf("assemble %s: %v", name, err)
			return
		}
		fee, err := Ledger{}.EstimateFee(params, b, 2)
		if err != nil {
			t.Errorf("fee %s: %v", name, err)
		}
		cbor, stx := fmt.Sprintf("%x", b.CBOR), fmt.Sprintf("%x", signed.CBOR)
		if !full {
			cbor, stx = fmt.Sprintf("sha256:%x", sha256.Sum256(b.CBOR)), fmt.Sprintf("sha256:%x", sha256.Sum256(signed.CBOR))
		}
		g.text("body/"+name, cbor, nil)
		g.text("body/"+name+"/id", b.ID.String(), nil)
		g.text("body/"+name+"/signed", stx, nil)
		g.text("body/"+name+"/fee", fmt.Sprint(fee), nil)
		for i, o := range s.Outputs {
			m, err := Ledger{}.MinOutput(params, o)
			g.text(fmt.Sprintf("body/%s/min-output-%d", name, i), fmt.Sprint(m), err)
		}
	}
	for _, n := range sortedKeys(cases) {
		record(n, cases[n], true)
	}
	// A seeded sweep: the generator is part of the record.
	r := rand.New(rand.NewPCG(80, 19))
	for i := 0; i < 120; i++ {
		s := base()
		s.Fee, s.TTL = chain.Lovelace(r.Uint64N(5_000_000)), r.Uint64N(1<<40)+1
		s.Inputs = nil
		for j := 0; j <= r.IntN(12); j++ {
			s.Inputs = append(s.Inputs, in(byte(j*17+i), r.Uint32N(65536)))
		}
		s.Outputs = nil
		for j := 0; j <= r.IntN(4); j++ {
			o := txbuild.Output{Address: []chain.Address{addr, ent}[r.IntN(2)], Lovelace: chain.Lovelace(r.Uint64N(45_000_000_000_000_000))}
			for p := byte(0); p < byte(r.IntN(3)); p++ {
				for n := 0; n <= r.IntN(6); n++ {
					o.Assets = append(o.Assets, asset(p, strings.Repeat("a", n), r.Uint64N(1<<62)+1))
				}
			}
			s.Outputs = append(s.Outputs, o)
		}
		if r.IntN(3) == 0 {
			s.Message = []string{strings.Repeat("m", r.IntN(65))}
		}
		if r.IntN(3) == 0 {
			s.Withdrawals = []txbuild.Withdrawal{{Reward: goldenStake(0, false, 0x40), Credential: stake.KeyHash(gh(0x40)), Amount: chain.Lovelace(r.Uint64N(1 << 50))}}
		}
		record(fmt.Sprintf("sweep-%03d", i), s, false)
	}
}
