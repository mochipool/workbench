package main

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/test/tickerstand"
)

// The ticker list through `spo pool register`: off by default, then on with a
// free ticker, a reserved one that is declined and then acknowledged, and a
// service that fails while the registration goes through.
//
// spec: SPO-Xhosts-IF-540, SPO-Xhosts-IF-542, SPO-Xhosts-OUT-540, SPO-Xhosts-INV-541, SPO-05c-EXT-001
func TestPoolRegistrationAsksTheTickerList(t *testing.T) {
	stand := tickerstand.Start()
	defer stand.Close()
	web := http.DefaultTransport
	k := standIns(t)
	standURL, err := url.Parse(stand.URL())
	if err != nil {
		t.Fatal(err)
	}
	standHost := standURL.Host
	chainOnly := http.DefaultTransport
	http.DefaultTransport = roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == standHost {
			return web.RoundTrip(req)
		}
		return chainOnly.RoundTrip(req)
	})

	alice := newOperator(t, "alice", "light")
	alice.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	pay, _ := alice.wallet("apay")
	k.funded = pay
	alice.ownPool()
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.describe("apay")
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	alice.publish() // the metadata document, for the hash check
	register := alice.g("pool", "register", "quartz", "apay", "--first-registration")
	// run answers the questions of one registration and returns what was shown,
	// followed by the questions.
	run := func(lines ...string) (string, error) {
		t.Helper()
		f, fd := fdIn(t, testPass+"\n")
		defer f.Close()
		term := &fakeTerm{lines: lines, rows: 40}
		out, err := exec(t, term, append([]string{"-C", alice.dir, "--passphrase-fd", fd}, register...)...)
		return out + strings.Join(term.asked, "\n"), err
	}
	review := func(lines ...string) string {
		t.Helper()
		out, err := run(lines...)
		if err == nil || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("not declined: %v\n%s", err, out)
		}
		return out
	}

	mustHave(t, review("n"), "NOT CHECKED  the ticker was not checked against a protection list: none is configured", "[tickers] section of config.toml")
	if len(stand.Asked()) != 0 {
		t.Fatalf("asked without a setting: %v", stand.Asked())
	}

	alice.setting("\n[tickers]\nurl = \"" + stand.URL() + "\"\n")
	mustHave(t, review("n"), "ticker list  ticker QRTZ is free (the list at "+standHost+")")
	mustHave(t, alice.do("capabilities"), stand.URL(), "ticker protection list, asked before a pool registration ([tickers] url)")

	holder := chain.PoolID{7}.Bech32()
	stand.Reserve("QRTZ", holder)
	out := review("n")
	mustHave(t, out, "WARNING      ticker QRTZ is registered to pool "+holder, "Go on with it all the same?")
	if strings.Contains(out, "Build this transaction") {
		t.Errorf("the transaction was asked about after the ticker was refused:\n%s", out)
	}
	mustHave(t, review("y", "n"), "Go on with it all the same?", "Build this transaction")

	stand.Answer(http.StatusServiceUnavailable, "\x1b[2Jdown")
	out, err = run("y", "y")
	if err != nil {
		t.Fatalf("a failed service blocked the registration: %v\n%s", err, out)
	}
	mustHave(t, out, "NOT CHECKED  the ticker was not checked against a protection list: the service did not answer", "answered HTTP 503", "Submitted transaction ")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "Go on with it all the same?") {
		t.Errorf("a failed service:\n%q", out)
	}
	if a := stand.Asked(); len(a) < 4 || slices.ContainsFunc(a, func(q string) bool { return q != "ticker=QRTZ" }) {
		t.Errorf("sent %q", a)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
