package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
)

const catalystLoopback = "127.0.0.1:9"

// Register, then ask the Catalyst service: by the registration, by the stake
// account and by the voting key; "off" and offline mode ask nothing.
//
// spec: SPO-09a-IF-005, SPO-09a-IN-003, SPO-09a-PRE-011, SPO-09a-PRE-012, SPO-Xcatalyst-IF-560, SPO-Xcatalyst-IF-561, SPO-Xcatalyst-INV-562, SPO-Xcatalyst-OUT-563, SPO-Xcatalyst-OUT-566
func TestCatalystStatusAgainstAStandIn(t *testing.T) {
	web := installWeb(t)
	dir := copyWorkspace(t)
	var all strings.Builder
	light := "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n"
	writeToml(t, dir, light)

	stepOn(t, dir, &all, "catalyst", "key", "new", "v")
	stepOn(t, dir, &all, "wallet", "new", "s", "--stake")
	out := stepOn(t, dir, &all, "catalyst", "register", "s", "s.payment", "--vote-key", "v", "--nonce", "123")
	r := regexp.MustCompile(`stored as\s+(s_\d{12}\.vote-registration\.cbor)`).FindStringSubmatch(out)
	if r == nil {
		t.Fatalf("no stored record named:\n%s", out)
	}

	// preview has no service of upstream's (SPO-09a-PRE-012)
	if out, err := withPass(t, dir, testPass, "catalyst", "status", "v"); err == nil || !strings.Contains(err.Error(), "[catalyst]") {
		t.Errorf("%v\n%s", err, out)
	}

	writeToml(t, dir, light+"[catalyst]\nurl = \"http://"+catalystLoopback+"/api/v1\"\n")
	vote := hex.EncodeToString(vkeyOf(t, dir, ports.NamedRef{Name: "v", Kind: ports.VotingVKey})[:32])
	stake := hex.EncodeToString(vkeyOf(t, dir, ports.NamedRef{Name: "s", Kind: ports.StakingVKey}))
	when := `"as_at":"2026-01-02T03:04:05Z","last_updated":"2026-01-03T00:00:00Z","final":true`
	web.handlers[catalystLoopback] = func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/api/v1/registration/voter/0x" + vote:
			return 200, `{"voter_info":{"voting_power":1234000000,"delegator_addresses":["0x` + stake + `"]},` + when + `}`
		case "/api/v1/registration/delegations/0x" + stake:
			return 200, `{"reward_address":"addr_test1reward","raw_power":999000000,"delegations":[{"voting_key":"0x` + vote + `","weight":1}],` + when + `}`
		}
		return 404, ""
	}

	out = stepOn(t, dir, &all, "catalyst", "status", "--registration", r[1])
	mustHave(t, out, `Asking the Catalyst service at "127.0.0.1:9"`, "which [catalyst] url names", "Reported by the Catalyst service", "spo verifies none of it",
		"Registration "+r[1]+", nonce 123", "stake_test1", "snapshot of 2026-01-02T03:04:05Z", "final", "stake counted    999.000000 ADA",
		"The service holds the voting keys and weights of this registration.", "voting power  1234.000000 ADA")
	out = stepOn(t, dir, &all, "catalyst", "status", "--stake", "s")
	mustHave(t, out, "delegated to     cvote_vk1", "voting power  1234.000000 ADA")
	out = stepOn(t, dir, &all, "catalyst", "status", "v")
	mustHave(t, out, "voting power  1234.000000 ADA", "delegators    1", "delegator  stake_test1", "stake counted    999.000000 ADA")
	out = stepOn(t, dir, &all, "capabilities")
	mustHave(t, out, "http://"+catalystLoopback+"/api/v1", "[catalyst] url")

	before := len(web.calls())
	if before != 6 {
		t.Errorf("requests: %v", web.calls())
	}
	for name, toml := range map[string]string{
		"switched off": light + "[catalyst]\nurl = \"off\"\n",
		"offline mode": strings.Replace(light, "\"light\"", "\"offline\"", 1) + "[catalyst]\nurl = \"http://" + catalystLoopback + "/api/v1\"\n",
	} {
		writeToml(t, dir, toml)
		if out, err := withPass(t, dir, testPass, "catalyst", "status", "v"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		env := wireDir(t, dir, new(bytes.Buffer))
		if env.Catalyst != nil {
			_, _ = env.Catalyst.CatalystVoter(context.Background(), [32]byte{})
			t.Errorf("%s: a reader is wired", name)
		}
	}
	if len(web.calls()) != before {
		t.Errorf("requests: %v", web.calls()[before:])
	}
}
