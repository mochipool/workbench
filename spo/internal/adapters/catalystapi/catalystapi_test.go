package catalystapi

import (
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"

	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var (
	key1  = strings.Repeat("11", 32)
	voter = `{"voter_info":{"voting_power":1234567890,"voting_group":"direct","delegator_addresses":["0x` + key1 + `"],"delegations_count":1},` +
		`"as_at":"2026-01-02T03:04:05Z","last_updated":"2026-01-03T00:00:00.5+00:00","final":true}`
	stake = `{"reward_address":"addr_test1reward","raw_power":42,"total_power":42,` +
		`"delegations":[{"voting_key":"0x` + key1 + `","weight":3,"value":42,"group":"direct"}],"last_updated":"2026-01-03T00:00:00Z","final":false}`
)

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c, err := New(Config{BaseURL: s.URL + "/api/v1/", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func body(b string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(b)) }
}

// The two requests are upstream's, and the fields it reads are read.
//
// spec: SPO-09a-EXT-006, SPO-09a-OUT-008
func TestReadsWhatTheServiceReports(t *testing.T) {
	var asked []string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		if strings.Contains(r.URL.Path, "/voter/") {
			body(voter)(w, r)
			return
		}
		body(stake)(w, r)
	})
	var k [32]byte
	for i := range k {
		k[i] = 0x11
	}
	v, err := c.CatalystVoter(context.Background(), k)
	if err != nil || v.VotingPower != 1234567890 || v.Group != "direct" || !v.Final || len(v.Delegators) != 1 || v.Delegators[0] != k || v.AsAt.IsZero() || v.LastUpdated.IsZero() {
		t.Fatalf("%+v %v", v, err)
	}
	s, err := c.CatalystStake(context.Background(), k)
	if err != nil || s.RawPower != 42 || s.RewardAddress != "addr_test1reward" || s.Final || !s.AsAt.IsZero() ||
		len(s.Delegations) != 1 || s.Delegations[0].VotingKey != k || s.Delegations[0].Weight != 3 || !s.Delegations[0].HasValue {
		t.Fatalf("%+v %v", s, err)
	}
	want := []string{"GET /api/v1/registration/voter/0x" + key1 + "?with_delegators=true", "GET /api/v1/registration/delegations/0x" + key1}
	if len(asked) != 2 || asked[0] != want[0] || asked[1] != want[1] {
		t.Errorf("asked %v", asked)
	}
}

// What the service sends is hostile input.
//
// spec: SPO-Xcatalyst-SEC-564, SPO-Xcatalyst-SEC-565, SPO-Xcatalyst-EXT-570
func TestRefusesAHostileAnswer(t *testing.T) {
	ok := func(old, new string) string {
		if !strings.Contains(voter, old) {
			t.Fatalf("%s is not in the fixture", old)
		}
		return strings.Replace(voter, old, new, 1)
	}
	var k [32]byte
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want error
	}{
		"not JSON":        {body("<html>"), catalystport.ErrCatalystAnswer},
		"trailing data":   {body(voter + "{}"), catalystport.ErrCatalystAnswer},
		"a key twice":     {body(ok(`"final":true`, `"final":true,"final":false`)), catalystport.ErrCatalystAnswer},
		"no voter_info":   {body(`{"last_updated":"2026-01-03T00:00:00Z","final":true}`), catalystport.ErrCatalystNoData},
		"null voter_info": {body(`{"voter_info":null}`), catalystport.ErrCatalystNoData},
		"another case":    {body(ok(`"voting_power"`, `"Voting_Power"`)), catalystport.ErrCatalystAnswer},
		"negative power":  {body(ok(`1234567890`, `-1`)), catalystport.ErrCatalystAnswer},
		"power as text":   {body(ok(`1234567890`, `"1234567890"`)), catalystport.ErrCatalystAnswer},
		"power overflows": {body(ok(`1234567890`, `99999999999999999999`)), catalystport.ErrCatalystAnswer},
		"an escape":       {body(ok(`"direct"`, `"\u001b[2J"`)), catalystport.ErrCatalystAnswer},
		"a bidi override": {body(ok(`"direct"`, `"\u202e"`)), catalystport.ErrCatalystAnswer},
		"a short key":     {body(ok(key1, "11")), catalystport.ErrCatalystAnswer},
		"not a time":      {body(ok(`2026-01-03T00:00:00.5+00:00`, "soon")), catalystport.ErrCatalystAnswer},
		"too large":       {body(voter + strings.Repeat(" ", MaxBody)), catalystport.ErrCatalystAnswer},
		"status 500":      {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, catalystport.ErrCatalystAnswer},
		"status 404":      {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, catalystport.ErrCatalystNoData},
	} {
		got, err := serve(t, tc.h).CatalystVoter(context.Background(), k)
		if !errors.Is(err, tc.want) || got.VotingPower != 0 || got.Delegators != nil {
			t.Errorf("%s: %+v %v, want %v", name, got, err, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		b    string
		want error
	}{
		"no reward address": {`{"raw_power":1}`, catalystport.ErrCatalystNoData},
		"an escape":         {strings.Replace(stake, "addr_test1reward", `\u001b]0;x\u0007`, 1), catalystport.ErrCatalystAnswer},
		"no raw power":      {strings.Replace(stake, `"raw_power":42,`, "", 1), catalystport.ErrCatalystAnswer},
		"no weight":         {strings.Replace(stake, `"weight":3,`, "", 1), catalystport.ErrCatalystAnswer},
	} {
		if _, err := serve(t, body(tc.b)).CatalystStake(context.Background(), k); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// A redirect is not followed, to another host or to the same one.
//
// spec: SPO-Xcatalyst-SEC-564
func TestFollowsNoRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the other host was asked") }))
	defer other.Close()
	c := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) })
	if _, err := c.CatalystVoter(context.Background(), [32]byte{}); !errors.Is(err, catalystport.ErrCatalystAnswer) {
		t.Errorf("%v", err)
	}
}

// A service that does not answer is asked five times, then given up on.
//
// spec: SPO-09a-EXT-006
func TestAsksFiveTimesWhenNotHeard(t *testing.T) {
	n := 0
	c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		n++
		panic(http.ErrAbortHandler)
	})
	_, err := c.CatalystVoter(context.Background(), [32]byte{})
	// net/http itself may repeat a request on a connection it reused.
	if err == nil || n < Attempts {
		t.Errorf("%d requests: %v", n, err)
	}
}

func TestTheURLMustBeAPlainHTTPSRoot(t *testing.T) {
	for _, u := range []string{"", "http://example.com/api", "ftp://x/y", "https://u:p@host/api", "https://host/api?x=1", "https://host/api#f", "http://x.localhost/api"} {
		if _, err := New(Config{BaseURL: u}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}
