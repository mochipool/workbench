//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
)

// parametersCopy writes the recorded hosted document with lastUpdate set to at.
func parametersCopy(t *testing.T, at time.Time, magic string) string {
	t.Helper()
	doc, err := os.ReadFile(lightParamsDoc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatal(err)
	}
	meta := m["sposcriptsLightMode"].(map[string]any)
	meta["lastUpdate"] = at.Format(time.RFC1123Z)
	if magic != "" {
		meta["magic"] = magic
	}
	out, _ := json.Marshal(m)
	p := filepath.Join(t.TempDir(), "parameters.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// With the hosted parameters host down, `offline new` says what is missing and
// the ways out, writes nothing, and works from a copy the operator fetched,
// which is checked as the fetched document is.
//
// spec: SPO-Xparams-INV-001, SPO-Xparams-OUT-001, SPO-Xparams-IF-001
func TestOfflineNewWhenTheParametersHostIsDown(t *testing.T) {
	k := &koiosStandIn{t: t, lightDown: true}
	k.install(t)
	dir := copyWorkspace(t)
	toml := "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	transfer := filepath.Join(dir, cli.TransferFileName)

	_, err := withPass(t, dir, testPass, "offline", "new")
	if err == nil {
		t.Fatal("a file was made without parameters")
	}
	for _, want := range []string{"uptime.live/data/cardano/parms/preview-parameters.json", "HTTP 503", "--parameters", "curl -o", "Nothing was written", "spo provider set node", "Ogmios"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if _, serr := os.Stat(transfer); serr == nil {
		t.Fatal("a transfer file was written")
	}

	for name, c := range map[string]struct{ path, want string }{
		"stale":         {parametersCopy(t, time.Now().Add(-7*time.Hour), ""), "older than"},
		"other network": {parametersCopy(t, time.Now(), "1"), "network magic"},
		"not JSON":      {parametersCopy(t, time.Now(), "") + ".none", "--parameters"},
	} {
		if _, err := withPass(t, dir, testPass, "offline", "new", "--parameters", c.path); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, serr := os.Stat(transfer); serr == nil {
		t.Fatal("a refused document made a transfer file")
	}

	out, err := withPass(t, dir, testPass, "offline", "new", "--parameters", parametersCopy(t, time.Now(), ""))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Created "+transfer, "era conway", "parameters file ")
}

// Ogmios names no era and gives no document the offline machine can read: the
// refusal says so and names the file as the way out.
//
// spec: SPO-Xparams-INV-002, SPO-Xparams-OUT-002
func TestOfflineNewWithOgmiosAloneSaysWhatIsMissing(t *testing.T) {
	r := newOgmiosOnlyRig(t)
	_, err := withPass(t, r, testPass, "offline", "new")
	if err == nil || !strings.Contains(err.Error(), "--parameters") {
		t.Fatalf("%v", err)
	}
	if _, serr := os.Stat(filepath.Join(r, cli.TransferFileName)); serr == nil {
		t.Fatal("a transfer file was written")
	}
}

// newOgmiosOnlyRig is a light-mode workspace whose one provider is a loopback
// Ogmios stand-in that answers the protocol parameters.
func newOgmiosOnlyRig(t *testing.T) string {
	t.Helper()
	pp, err := os.ReadFile("../../internal/adapters/ogmios/testdata/protocol_parameters.json")
	if err != nil {
		t.Fatal(err)
	}
	var env struct{ Result json.RawMessage }
	if err := json.Unmarshal(pp, &env); err != nil || len(env.Result) == 0 {
		env.Result = pp
	}
	r := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[ogmios]\nurl = \"http://"+ogmiosLoopback+"\"\n")
	og := ogAccount(t, r.stand.stake, "0")
	r.stand.og = func(method string) (string, bool) {
		if method == "queryLedgerState/protocolParameters" {
			return string(env.Result), true
		}
		return og(method)
	}
	return r.dir
}
