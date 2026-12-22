package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
)

// carry copies the transfer file from one computer to the other, as a stick does.
func carry(t *testing.T, from, to *operator) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(from.dir, cli.TransferFileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(to.dir, cli.TransferFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// tamper changes the attached files of a transfer file by hand.
func tamper(t *testing.T, o *operator, fn func(files map[string]string)) {
	t.Helper()
	path := filepath.Join(o.dir, cli.TransferFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	var entries map[string]map[string]string
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc["files"], &entries); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for k, e := range entries {
		b, _ := base64.StdEncoding.DecodeString(e["base64"])
		files[k] = string(b)
	}
	fn(files)
	entries = map[string]map[string]string{}
	for k, c := range files {
		entries[k] = map[string]string{"date": "d", "size": "1", "base64": base64.StdEncoding.EncodeToString([]byte(c))}
	}
	doc["files"], _ = json.Marshal(entries)
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

var requestRE = regexp.MustCompile(`(?m)^(?:Added|Already there:) (\S+\.witness), which asks for the signature of (\S+)\.$`)

// One file carries everything between the online computer and the ones without a
// network: the cold key and a co-owner sign a registration in it, a stake key on a
// hardware wallet signs a delegation in it, and each witness goes back into the
// transaction it was made for. What does not belong there is refused, and stays.
//
// spec: SPO-Xparty-IF-580, SPO-Xparty-IF-581, SPO-Xparty-SEC-581, SPO-Xparty-SEC-582, SPO-Xparty-INV-583
func TestJourneyWitnessesInTheTransferFile(t *testing.T) {
	k := standIns(t)
	alice, cold, hw := newOperator(t, "alice", "light"), newOperator(t, "cold", "offline"), newOperator(t, "hw", "offline")
	alice.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	k.funded, _ = alice.wallet("apay")
	cold.wallet("opay")
	dev := newDevice(t, "Ledger", "8.0.8")
	device := func(lines []string, args ...string) string {
		t.Helper()
		out, err := execHW(t, dev, hw.dir, lines, args...)
		if err != nil {
			t.Fatalf("hw: spo %v: %v\n%s", args, err, out)
		}
		return out
	}
	device(nil, "wallet", "new", "hpay", "--stake", "--hardware")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }

	id := poolIDRE.FindString(cold.do("pool", "keys", "generate", "quartz"))
	cold.do("pool", "export-key", "quartz", at("quartz.vkey"))
	alice.do("pool", "import-key", "quartz", at("quartz.vkey"))
	alice.do("pool", "vrf", "generate", "quartz")
	alice.answer([]string{addressGroups(t, cold.do("stake", "export-key", "opay", at("opay.vkey")))}, "stake", "import-key", "opay", at("opay.vkey"))
	alice.answer([]string{addressGroups(t, device(nil, "stake", "export-key", "hpay", at("hpay.vkey")))}, "stake", "import-key", "hpay", at("hpay.vkey"))

	// ---- the registration: the cold key and the co-owner sign in the file
	alice.do("stake", "delegation-cert", "quartz", "apay")
	alice.do("stake", "delegation-cert", "quartz", "opay")
	alice.describe("apay", "opay:external")
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	alice.publish()
	alice.refused("no witness collection", alice.g("offline", "witness", "add", "quartz")...)
	alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay", "--allow-pending", "--first-registration", "--valid-for", "5d")...)
	alice.refused("there is no offline transfer file", alice.g("offline", "witness", "add", "quartz")...)
	alice.do("offline", "new")
	out := alice.do(alice.g("offline", "witness", "add", "quartz")...)
	mustHave(t, out, "There: spo offline witness sign --key quartz.node", "There: spo offline witness sign --key opay", "It holds no secret")
	req := map[string]string{}
	for _, m := range requestRE.FindAllStringSubmatch(out, -1) {
		req[m[2]] = m[1]
	}
	if len(req) != 2 || req["quartz.node"] == "" || req["opay.staking"] == "" {
		t.Fatalf("requests %v\n%s", req, out)
	}
	mustHave(t, alice.do(alice.g("offline", "witness", "add", "quartz", "quartz.node")...), "Already there: "+req["quartz.node"])
	mustHave(t, alice.do("offline", "info"), "Attached files (2)", "spo offline witness list")
	mustHave(t, alice.do(alice.g("offline", "witness", "import")...), "No signed request")

	carry(t, alice, cold)
	mustHave(t, cold.do(cold.g("offline", "witness", "list")...), "open     \""+req["quartz.node"], "the COLD KEY of a pool", "pool-registration", "a stake key")
	cold.refused("holds several open signing requests", cold.g("offline", "witness", "sign", "--key", "quartz.node")...)
	cold.refused("signs only when you name it", cold.g("offline", "witness", "sign", req["quartz.node"], "--key", "quartz")...)
	cold.refused("no such signing request", cold.g("offline", "witness", "sign", "other", "--key", "quartz.node")...)
	before, _ := os.ReadFile(filepath.Join(cold.dir, cli.TransferFileName))
	if out, err := cold.try([]string{"n"}, cold.g("offline", "witness", "sign", req["quartz.node"], "--key", "quartz.node")...); err == nil {
		t.Fatalf("signed after a no:\n%s", out)
	}
	if after, _ := os.ReadFile(filepath.Join(cold.dir, cli.TransferFileName)); string(after) != string(before) {
		t.Error("a declined request changed the transfer file")
	}
	mustHave(t, cold.answer([]string{"y"}, cold.g("offline", "witness", "sign", req["quartz.node"], "--key", "quartz.node")...),
		"BEFORE YOU SIGN", "you sign with the COLD KEY of the pool", "the rewards of all owners go to", "certificate  pool-registration", "Signed.")
	cold.answer([]string{"y"}, cold.g("offline", "witness", "sign", "--key", "opay")...) // the only one that is open
	cold.refused("no such signing request that is open", cold.g("offline", "witness", "sign", "--key", "opay")...)
	mustHave(t, cold.do(cold.g("offline", "witness", "list")...), "signed   \""+req["quartz.node"], "signed   \""+req["opay.staking"])

	// what comes back is hostile until it is verified
	carry(t, cold, alice)
	tamper(t, alice, func(f map[string]string) {
		f["copy.witness"] = f[req["quartz.node"]] // twice: which one is meant?
		var w struct {
			Signed struct {
				CborHex string `json:"cborHex"`
			} `json:"signedWitness"`
		}
		if err := json.Unmarshal([]byte(f[req["opay.staking"]]), &w); err != nil {
			t.Fatal(err)
		}
		last := w.Signed.CborHex[len(w.Signed.CborHex)-2:]
		flip := map[bool]string{true: "01", false: "00"}[last == "00"]
		f[req["opay.staking"]] = strings.Replace(f[req["opay.staking"]], w.Signed.CborHex, w.Signed.CborHex[:len(w.Signed.CborHex)-2]+flip, 1)
	})
	out, err := alice.try(nil, alice.g("offline", "witness", "import")...)
	if err == nil {
		t.Fatalf("hostile witnesses were taken:\n%s", out)
	}
	mustHave(t, out, `REFUSED  "copy.witness": two attached files are for the same signature`, `REFUSED  "`+req["opay.staking"], "does not verify")
	mustHave(t, alice.do(alice.g("pool", "witness", "info", "quartz")...), "open       quartz.node", "open       opay.staking")

	carry(t, cold, alice)
	out = alice.do(alice.g("offline", "witness", "import")...)
	mustHave(t, out, `Imported the signature of "quartz.node" for quartz`, `Imported the signature of "opay.staking"`, "Every slot of quartz is signed. Send it: spo pool register quartz apay")
	mustHave(t, alice.do("offline", "info"), "Attached files (0)", "imported witness file")
	carry(t, cold, alice) // the same file again changes nothing
	mustHave(t, alice.do(alice.g("offline", "witness", "import", "quartz")...), "was in already")
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...), "Submitted transaction ")
	if len(k.submitted) != 1 {
		t.Fatalf("%d transactions were submitted", len(k.submitted))
	}
	carry(t, cold, alice) // and one for a registration that is over is refused
	if out, err := alice.try(nil, alice.g("offline", "witness", "import")...); err == nil || !strings.Contains(out, "there is no witness collection there that it says it is for") {
		t.Errorf("a witness for nothing: %v\n%s", err, out)
	}

	// ---- a delegation: the stake key is on a hardware wallet
	alice.do("offline", "clear", "files", "--yes")
	move := alice.g("stake", "delegate", "hpay", id, "--payer", "apay", "--allow-unverified", "--single-source", "--collect", "move")
	mustHave(t, alice.answer([]string{"y"}, move...), "spo offline witness add move")
	mustHave(t, alice.do(alice.g("offline", "witness", "add", "move")...), "There: spo offline witness sign --key hpay")
	carry(t, alice, hw)
	out = device([]string{"y"}, hw.g("offline", "witness", "sign", "--key", "hpay")...)
	mustHave(t, out, "BEFORE YOU SIGN", "Signed.")
	if dev.count("transaction", "witness") != 1 {
		t.Errorf("device calls %v", dev.calls())
	}
	// a witness for the transaction that was there before is not taken for this one: it
	// is built again with a message, so the body is another one in the same slot too
	alice.do(alice.g("tx", "witness", "clear", "move", "--yes")...)
	alice.answer([]string{"y"}, append(move, "--message", "again")...)
	carry(t, hw, alice)
	if out, err := alice.try(nil, alice.g("offline", "witness", "import")...); err == nil || !strings.Contains(out, "it signs transaction") {
		t.Errorf("a witness for another body: %v\n%s", err, out)
	}
	alice.do("offline", "clear", "files", "--yes")
	alice.do(alice.g("offline", "witness", "add", "move")...)
	carry(t, alice, hw)
	device([]string{"y"}, hw.g("offline", "witness", "sign", "--key", "hpay")...)
	carry(t, hw, alice)
	mustHave(t, alice.do(alice.g("offline", "witness", "import", "move")...), "Send it: spo tx witness send move")
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "move")...), "Submitted transaction ")
	if len(k.submitted) != 2 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}

// Whoever signs a request of the transfer file on a computer with a provider reads
// whose money is spent; without one it is said that nobody was asked.
//
// spec: SPO-Xparty-SEC-862, SPO-Xparty-IF-580
func TestOfflineWitnessSignSaysWhoseMoneyIsSpent(t *testing.T) {
	const spends, notResolved = "it spends 1000.000000 ADA at ", "whose money it spends was NOT resolved in full"
	for _, c := range []struct{ name, mode, want, none string }{
		{"online", "light", spends, notResolved},
		{"offline", "offline", notResolved + " (no chain provider of your own was asked)", spends},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := standIns(t)
			koios := func(o *operator) {
				o.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
			}
			alice, bob := newOperator(t, "alice", "light"), newOperator(t, "bob", c.mode)
			koios(alice)
			if c.mode == "light" {
				koios(bob)
			}
			k.funded, _ = alice.wallet("apay")
			bob.wallet("bpay")
			key := filepath.Join(t.TempDir(), "bpay.vkey")
			alice.answer([]string{addressGroups(t, bob.do("stake", "export-key", "bpay", key))}, "stake", "import-key", "bpay", key)
			id := poolIDRE.FindString(alice.do("pool", "keys", "generate", "quartz"))
			alice.answer([]string{"y"}, alice.g("stake", "delegate", "bpay", id, "--payer", "apay", "--allow-unverified", "--single-source", "--collect", "move")...)
			alice.do("offline", "new")
			alice.do(alice.g("offline", "witness", "add", "move")...)
			carry(t, alice, bob)
			out := bob.answer([]string{"y"}, bob.g("offline", "witness", "sign", "--key", "bpay")...)
			// an address and a long line are broken over rows
			flat := func(s string) string { return strings.Join(strings.Fields(s), "") }
			mustHave(t, out, "BEFORE YOU SIGN", "Signed.")
			mustHave(t, flat(out), flat(c.want))
			if strings.Contains(flat(out), flat(c.none)) {
				t.Errorf("%q is said:\n%s", c.none, out)
			}
			if c.mode == "light" {
				mustHave(t, flat(out), flat(spends+k.funded+": no payment key or shared wallet of this workspace (as koios preview says)"))
			}
		})
	}
}
