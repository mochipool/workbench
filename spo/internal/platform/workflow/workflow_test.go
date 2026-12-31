package workflow

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// An operator is offered at most five contexts, each with workflows whose ids are
// their own.
//
// spec: SPO-Xmail-IF-740
func TestTheCatalogueIsShort(t *testing.T) {
	if n := len(Contexts); n == 0 || n > 5 {
		t.Fatalf("%d contexts", n)
	}
	seen := map[string]bool{}
	for _, c := range Contexts {
		if n := len(c.Workflows); n == 0 || n > 6 {
			t.Errorf("%s has %d workflows", c.Title, n)
		}
		for _, w := range c.Workflows {
			if seen[w.ID] || Find(w.ID) != w || len(w.Steps) == 0 {
				t.Errorf("%s: the id is taken, not found, or it has no step", w.ID)
			}
			seen[w.ID] = true
		}
	}
	if Find(RenewKeys) == nil || Find("nothing") != nil {
		t.Error("Find")
	}
}

func path(c uidesk.Command) string { return strings.Join(c.Path, " ") }

// The steps come in their order, each only when its constraints and those of the
// workflow hold, and a step that was passed stays passed.
//
// spec: SPO-Xmail-IF-741, SPO-Xmail-IF-742
func TestTheEngineHoldsTheConstraints(t *testing.T) {
	r := Start(Find(RenewKeys), nil)
	held := map[string][]string{}
	f := Facts{Held: held}
	if r.Missing() == nil {
		t.Fatal("nothing is asked")
	}
	if _, err := r.Command(f); err == nil {
		t.Error("a step ran before its questions were answered")
	}
	if err := r.Answer(r.Missing(), Values{"pool": " "}); err == nil {
		t.Error("an empty answer was taken")
	}
	if err := r.Answer(r.Missing(), Values{"pool": "../p"}); err == nil {
		t.Error("a path was taken for a name")
	}
	if err := r.Answer(r.Missing(), Values{"pool": "p"}); err != nil {
		t.Fatal(err)
	}
	var why *Reason
	if err := r.Next(f); !errors.As(err, &why) || !why.Answers || !strings.Contains(err.Error(), "no pool") {
		t.Fatalf("the workflow's own constraint: %v", err)
	}
	held["p"] = []string{Pool}
	if _, err := r.Command(f); err == nil || !strings.Contains(err.Error(), "cold key") {
		t.Fatalf("without the cold key: %v", err)
	}
	held["p"] = []string{Pool, ColdKey, Certificate}
	c, err := r.Command(f)
	if err != nil || path(c) != "pool kes generate" || !slices.Equal(c.Args, []string{"p"}) {
		t.Fatalf("%v %v", c, err)
	}
	r.Succeeded()
	// the task's constraint: no key waits, whatever the workflow thinks was done
	if _, err := r.Command(f); err == nil || !strings.Contains(err.Error(), "waits for a certificate") {
		t.Fatalf("a certificate without a new key: %v", err)
	}
	held["p"] = append(held["p"], KESWaiting)
	if c, err = r.Command(f); err != nil || path(c) != "pool opcert issue" {
		t.Fatalf("an old certificate stood for the new one: %v %v", c, err)
	}
	// a refusal is lifted only by what the task accepts, and only for this step
	if o := r.Offers(errors.New("pass --yes")); o != nil {
		t.Errorf("offered %v", o)
	}
	r.Take([]Accept{{Flag: "--force"}})
	r.Take(r.Offers(errors.New("one source: pass --single-source")))
	if c, _ = r.Command(f); !slices.Equal(c.Flags, []string{"--single-source"}) {
		t.Errorf("flags %q", c.Flags)
	}
	if r.Skip() == nil {
		t.Error("the certificate was skipped")
	}
	r.Succeeded()
	held["p"] = []string{Pool, ColdKey, Certificate, VRFKey} // nothing waits any more
	if err := r.Next(f); err != nil || r.At() != 2 {
		t.Errorf("it went back: at %d, %v", r.At(), err)
	}
	if err := r.Skip(); err != nil || !r.Finished() || r.How(2) != WasPassed {
		t.Errorf("the last step: %v", err)
	}
}

// A registration that was left goes on where it stopped, by what the workspace holds;
// a pool that is registered is refused by the workflow.
//
// spec: SPO-Xmail-IF-742
func TestARegistrationGoesOnWhereItStopped(t *testing.T) {
	held := map[string][]string{"w": {Wallet, StakeKey}, "p": {Pool, ColdKey, VRFKey, Certificate}}
	r := Start(Find("register"), Values{"pool": "p", "wallet": "w"})
	f := Facts{Held: held}
	if err := r.Next(f); err != nil || r.Task() != fundWallet || r.How(0) != WasBefore {
		t.Fatalf("at %v, %v", r.Task(), err)
	}
	for range 2 {
		if err := r.Skip(); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Next(f); err != nil || r.Task() != writeSettings || len(r.Missing()) != len(writeSettings.Asks) {
		t.Fatalf("at %v, %v", r.Task(), err)
	}
	held["p"] = append(held["p"], Registered)
	if err := r.Next(f); err == nil || !strings.Contains(err.Error(), "registered already") {
		t.Errorf("a registered pool: %v", err)
	}
	// a wallet without a stake key is not half made into an owner
	r = Start(Find("register"), Values{"pool": "q", "wallet": "half"})
	if err := r.Next(Facts{Held: map[string][]string{"half": {Wallet}}}); err == nil || !strings.Contains(err.Error(), "no stake key") {
		t.Errorf("half a wallet: %v", err)
	}
}

func TestAnswersBecomeWhatTheCommandsTake(t *testing.T) {
	for _, tc := range []struct{ got, want string }{
		{lovelace("170"), "170000000"}, {lovelace("0.000001"), "1"}, {lovelace("1.5"), "1500000"}, {lovelace("1.0000001"), ""}, {lovelace("-1"), ""},
		{share("5"), "0.05"}, {share("2.5%"), "0.025"}, {share("0.25"), "0.0025"}, {share("100"), "1.00"}, {share("0"), "0.00"},
		{amount("ALL"), "ALL"}, {amount("2"), "2000000"},
		{strings.Join(relays("relay.example.com:3001, 192.0.2.7:3002,[2001:db8::1]:3003"), " "), "DNS:relay.example.com:3001 IP:192.0.2.7:3002 IP6:2001:db8::1:3003"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
	for _, bad := range []struct {
		check func(string) error
		in    string
	}{
		{checkAda, "x"}, {checkAda, "1."}, {checkAda, "99999999999"}, {checkAmount, "0"}, {checkPercent, "101"}, {checkPercent, "1.234"},
		{checkRelays, "relay.example.com"}, {checkRelays, "host:99999"}, {checkRelays, "a b:3001"}, {checkTicker, "AB"}, {checkTicker, "ABCDEF"},
		{checkURL(64), "example.com"}, {checkURL(20), "https://example.com/a/long/one"}, {checkRoles, "boss"}, {checkWhole, "1.5"},
	} {
		if bad.check(bad.in) == nil {
			t.Errorf("%q was taken", bad.in)
		}
	}
}
