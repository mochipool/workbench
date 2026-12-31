//go:build linux || darwin

package main

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// confirmation runs a command up to its question, answers No and returns what
// the operator saw.
func confirmation(t *testing.T, dir string, args ...string) string {
	t.Helper()
	term := &fakeTerm{lines: []string{"n"}, rows: 200}
	out, err := withPassTerm(t, dir, testPass, term, args...)
	if err == nil || !strings.Contains(err.Error(), "nothing was signed") {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	if len(term.asked) == 0 || !strings.Contains(term.asked[len(term.asked)-1], "[y/N]") {
		t.Fatalf("%v was not asked: %v\n%s", args, term.asked, out)
	}
	return out
}

// spec: SPO-Xtokens-OUT-503, SPO-Xtokens-SEC-500, SPO-Xtokens-SEC-501, SPO-Xtokens-INV-502
// The confirmation of a mint, a burn and two payments of a token, with the
// registry on, off, without an entry, down and failing.
func TestConfirmationsShowWhatTheRegistrySaysOfATokenAsItsClaim(t *testing.T) {
	// the Koios stand-in for its hosts, the real transport for the registry
	// stand-ins on the loopback
	k := &koiosStandIn{t: t}
	real := http.DefaultTransport
	k.install(t)
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == koiosLoopback || r.URL.Host == "uptime.live" {
			return k.RoundTrip(r)
		}
		return real.RoundTrip(r)
	})
	dir := copyWorkspace(t)
	importWallet(t, dir)
	genesis := writeGenesis(t)
	srv := newRegistryServer(t)
	step := func(args ...string) string {
		t.Helper()
		out, err := withPass(t, dir, testPass, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	step("policy", "new", "p")
	step("asset", "meta", "generate", "p.tok")
	out := step("asset", "meta", "generate", "p.tok", "--set", "metaName=Ada\u202e coin", "--set", "metaDescription=A token",
		"--set", "metaTicker=ADA", "--set", "metaDecimals=3")
	m := regexp.MustCompile(`subject\s+([0-9a-f]{58,})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no subject:\n%s", out)
	}
	subject := m[1]
	entry, found := storeFile(t, dir, ports.NamedRef{Name: subject, Kind: ports.TokenRegistration})
	if !found {
		t.Fatal("no entry")
	}
	srv.set(subject, entry)
	policy, name := subject[:56], hex.EncodeToString([]byte("tok"))
	token := policy + "." + name
	k.assets = `{"policy_id":"` + policy + `","asset_name":"` + name + `","quantity":"5000"}`

	registry := func(url string) {
		t.Helper()
		toml := "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n[registry]\nurl = \"" + url + "\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(toml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mint := []string{"asset", "mint", "p.tok", "1500", walletName, "--shelley-genesis", genesis}
	burn := []string{"asset", "burn", "p.tok", "250", walletName, "--shelley-genesis", genesis}
	send := []string{"wallet", "send-assets", walletName, destAddress, "p.tok=4000", "--shelley-genesis", genesis}
	all := []string{"wallet", "send", walletName, destAddress, "ALL", "--shelley-genesis", genesis}
	send[4] = subject + "=4000"

	registry(srv.URL + "/metadata")
	for _, c := range []struct {
		args []string
		want []string
	}{
		{mint, []string{"mints        +1500 " + token, `says the registry: !! NOT ADA`, `1.500 "ADA" (3 decimals)`, `"Ada coin" (hidden characters removed)`, "+ 6500 " + token, "6.500"}},
		{burn, []string{"burns        -250 " + token, `-0.250 "ADA"`, "+ 4750 " + token}},
		{send, []string{"+ 4000 " + token, `4.000 "ADA"`, "+ 1000 " + token, `1.000 "ADA"`}},
		{all, []string{"+ 5000 " + token, `5.000 "ADA"`}},
	} {
		out := confirmation(t, dir, c.args...)
		mustHave(t, out, c.want...)
		mustHave(t, out, "is the unverified claim of "+strings.TrimPrefix(srv.URL, "http://"))
		if strings.ContainsRune(out, '\u202e') {
			t.Errorf("a bidi character reached the terminal:\n%s", out)
		}
	}

	raw := func(why string) {
		t.Helper()
		for _, args := range [][]string{mint, burn, send, all} {
			out := confirmation(t, dir, args...)
			mustHave(t, out, token, "amounts are raw units", why)
			if strings.Contains(out, "says the registry:") || strings.Contains(out, `"ADA"`) {
				t.Errorf("%s: the registry's word is shown:\n%s", why, out)
			}
		}
	}
	asked := len(srv.asked)
	registry("off")
	raw("switched off")
	if len(srv.asked) != asked {
		t.Errorf("a registry that is off was asked: %v", srv.asked[asked:])
	}
	registry("http://127.0.0.1:2/metadata")
	raw("could not be asked")
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer broken.Close()
	registry(broken.URL + "/metadata")
	raw("answered HTTP 500")

	// An entry the registry does not have, and one that is not signed.
	other := newRegistryServer(t)
	registry(other.URL + "/metadata")
	mustHave(t, confirmation(t, dir, mint...), "has no entry for it: raw units only")
	other.set(subject, []byte(strings.Replace(string(entry), `"value": 3`, `"value": 6`, 1)))
	mustHave(t, confirmation(t, dir, mint...), "does not verify, and is not used")

	// --yes prints the same summary and does not ask.
	registry(srv.URL + "/metadata")
	out = step(append(mint, "--yes", "--no-wait")...)
	mustHave(t, out, "mints        +1500 "+token, `1.500 "ADA"`)

	// A queued mint: offline execute lists its tokens before it asks.
	q := copyWorkspace(t)
	_, addr := importWallet(t, q)
	writeTransferFile(t, filepath.Join(q, cli.TransferFileName), addr)
	for _, args := range [][]string{{"policy", "new", "p"}, {"asset", "mint", "p.tok", "9", walletName, "--yes", "--shelley-genesis", genesis}} {
		if o, err := withPass(t, q, testPass, args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, o)
		}
	}
	lightToml(t, q)
	k.assets = "" // the snapshot in the transfer file holds no token
	term := &fakeTerm{lines: []string{"n"}, rows: 200}
	out, _ = withPassTerm(t, q, testPass, term, "offline", "execute")
	if len(term.asked) == 0 {
		t.Fatalf("not asked:\n%s", out)
	}
	mustHave(t, out, "Tokens in this transaction", "mint     9 ", "amounts are raw units", "no working token-registry server")
}

// spec: SPO-Xtokens-OUT-504
// The review of a peer's request, and the question of its approval, show what
// the registry says of the tokens beside their raw units.
func TestPeerReviewShowsWhatTheRegistrySaysOfAToken(t *testing.T) {
	srv, subject := signedCoinEntry(t)

	k := standIns(t)
	k.registry = strings.TrimPrefix(srv.URL, "http://")
	k.assets = `{"policy_id":"` + subject[:56] + `","asset_name":"` + subject[56:] + `","quantity":"5000"}`
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	coSign(t, k, alice, bob)
	toml := filepath.Join(bob.dir, "config.toml")
	b, err := os.ReadFile(toml)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toml, append(b, []byte("\n[registry]\nurl = \""+srv.URL+"/metadata\"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	as, bs := alice.start("session"), bob.start("session")
	bs.waitFor(t, "is pending. Read it with: spo party review")
	id := reviewIDRE.FindStringSubmatch(bob.do("inbox"))[1]
	want := []string{"Tokens in this transaction", "5000 " + subject[:56] + "." + subject[56:], `says the registry: 5.000 "COIN" (3 decimals)`, "is the unverified claim of " + k.registry}
	mustHave(t, bob.do(bob.g("party", "review", id)...), want...)
	approve := bob.answer([]string{"y"}, bob.g("party", "approve", id)...)
	mustHave(t, approve, append(want, "Signed.")...)
	as.waitFor(t, "The collection is complete")
	bs.stop(t)
	as.stop(t)
}

// spec: SPO-Xtokens-OUT-505
// spo address shows the registry's word beside the raw units, and raw units
// alone when the registry is off or does not answer.
func TestAddressShowsWhatTheRegistrySaysOfAToken(t *testing.T) {
	srv, subject := signedCoinEntry(t)
	k := &koiosStandIn{t: t}
	real := http.DefaultTransport
	k.install(t)
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == koiosLoopback || r.URL.Host == "uptime.live" {
			return k.RoundTrip(r)
		}
		return real.RoundTrip(r)
	})
	k.assets = `{"policy_id":"` + subject[:56] + `","asset_name":"` + subject[56:] + `","quantity":"5000"}`
	dir := copyWorkspace(t)
	_, addr := importWallet(t, dir)
	run := func(url string) string {
		t.Helper()
		toml := "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n[registry]\nurl = \"" + url + "\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(toml), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := withPass(t, dir, testPass, "address", addr)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	token := subject[:56] + "." + subject[56:]
	mustHave(t, run(srv.URL+"/metadata"), "+ 5000 "+token, "    5000 "+token, `says the registry: 5.000 "COIN" (3 decimals)`, "is the unverified claim of "+strings.TrimPrefix(srv.URL, "http://"))
	asked := len(srv.asked)
	for _, c := range []struct{ url, why string }{{"off", "switched off"}, {"http://127.0.0.1:2/metadata", "could not be asked"}} {
		out := run(c.url)
		mustHave(t, out, "5000 "+token, "amounts are raw units", c.why)
		if strings.Contains(out, "says the registry:") {
			t.Errorf("%s: the registry's word is shown:\n%s", c.why, out)
		}
	}
	if len(srv.asked) != asked {
		t.Errorf("a registry that was not named was asked: %v", srv.asked[asked:])
	}
}

// signedCoinEntry is a registry stand-in that holds one signed entry (ticker
// COIN, 3 decimals), made in a workspace of its own, and the entry's subject.
func signedCoinEntry(t *testing.T) (*registryServer, string) {
	t.Helper()
	srv := newRegistryServer(t)
	w := copyWorkspace(t)
	step := func(args ...string) string {
		t.Helper()
		out, err := withPass(t, w, testPass, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	step("policy", "new", "p")
	step("asset", "meta", "generate", "p.tok")
	out := step("asset", "meta", "generate", "p.tok", "--set", "metaName=Coin", "--set", "metaDescription=A token",
		"--set", "metaTicker=COIN", "--set", "metaDecimals=3")
	m := regexp.MustCompile(`subject\s+([0-9a-f]{58,})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no subject:\n%s", out)
	}
	subject := m[1]
	entry, found := storeFile(t, w, ports.NamedRef{Name: subject, Kind: ports.TokenRegistration})
	if !found {
		t.Fatal("no entry")
	}
	srv.set(subject, entry)
	return srv, subject
}
