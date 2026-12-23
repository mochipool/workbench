package config

import (
	"os"
	"strings"
	"testing"
)

// og is a minimal [ogmios] section.
const og = "[ogmios]\nurl = \"https://ogmios.example/\"\n"

const head = "network = \"preview\"\nmode = \"light\"\n"

func TestSecondProviderRoundTripAndOrder(t *testing.T) {
	text := head + "[koios]\n[ogmios]\nurl = \"https://demeter.example/v6\"\ntoken_record = \"og-preview\"\n[provider]\norder = \"ogmios, koios\"\n"
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Providers(), ","); got != "ogmios,koios" {
		t.Fatalf("order %s", got)
	}
	if c.TokenRecord(KindOgmios) != "og-preview" || c.TokenRecord(KindKoios) != "koios" {
		t.Fatal("token record")
	}
	out, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(out)
	if err != nil || again.Ogmios == nil || again.Ogmios.URL != "https://demeter.example/v6" ||
		strings.Join(again.Providers(), ",") != "ogmios,koios" || again.TokenRecord(KindOgmios) != "og-preview" {
		t.Fatalf("%+v %v", again, err)
	}
}

func TestExistingConfigsKeepTheirMeaning(t *testing.T) {
	c, err := Parse([]byte(head + "[koios]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Providers(), ",") != "koios" || c.Ogmios != nil || c.OgmiosURL() != "" {
		t.Fatalf("%+v", c)
	}
	// Default order when both are configured and no order is named.
	c, _ = Parse([]byte(head + og + "[koios]\n"))
	if strings.Join(c.Providers(), ",") != "koios,ogmios" {
		t.Fatal(c.Providers())
	}
	// A subset named first; the rest follow.
	c, _ = Parse([]byte(head + og + "[koios]\n[provider]\norder = \"ogmios\"\n"))
	if strings.Join(c.Providers(), ",") != "ogmios,koios" {
		t.Fatal(c.Providers())
	}
}

func TestOgmiosOnlyLightWorkspace(t *testing.T) {
	c, err := Parse([]byte(head + og))
	if err != nil {
		t.Fatal(err)
	}
	if c.OgmiosURL() != "https://ogmios.example/" || c.TokenRecord(KindOgmios) != "ogmios" || !IsWebKind(KindOgmios) {
		t.Fatalf("%+v", c.Ogmios)
	}
}

// A file that still names the removed provider is refused with what to do, and
// LoadMigrating, for the command that does it, leaves out what is left of it.
func TestRemovedProviderIsRefusedWithTheReplacement(t *testing.T) {
	const net = "network = \"preview\"\n"
	for name, text := range map[string]string{
		"section":    head + "[koios]\n[blockfrost]\nurl = \"https://b.example\"\ntoken_record = \"old\"\n[provider]\norder = \"blockfrost,koios\"\nsame_host_ok = true\n",
		"only":       head + "[blockfrost]\n",
		"order only": net + "mode = \"light\"\n[koios]\n[provider]\norder = \"koios,blockfrost\"\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(Path(dir), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if err == nil || !strings.Contains(err.Error(), "Blockfrost support was removed") || !strings.Contains(err.Error(), "spo provider set demeter") {
			t.Fatalf("%s: %v", name, err)
		}
		c, err := LoadMigrating(dir)
		if err != nil || !c.RemovedProvider || c.Ogmios != nil {
			t.Fatalf("%s: %+v %v", name, c, err)
		}
		c.Ogmios = &Ogmios{URL: "https://ogmios.example/"}
		if err := Save(dir, c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		again, err := Load(dir)
		if err != nil || again.RemovedProvider || strings.Contains(strings.Join(again.Providers(), ","), "blockfrost") || again.Mode != ModeLight {
			t.Fatalf("%s: %+v %v", name, again, err)
		}
	}
	// What is left can be no valid file: it is not written.
	dir := t.TempDir()
	os.WriteFile(Path(dir), []byte(head+"[blockfrost]\n"), 0o600)
	c, err := LoadMigrating(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, c); err == nil {
		t.Error("light mode without a provider was saved")
	}
	// Nothing else is tolerated.
	os.WriteFile(Path(dir), []byte(head+"[blockfrots]\n"), 0o600)
	if _, err := LoadMigrating(dir); err == nil {
		t.Error("an unknown section was accepted")
	}
}

func TestProviderSchemaIsStrict(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"unknown key":         {head + "[koios]\n[ogmios]\napi_key = \"x\"\n", `unknown key "api_key" in [ogmios]`},
		"unknown key order":   {head + "[koios]\n[provider]\nprefer = \"koios\"\n", `unknown key "prefer" in [provider]`},
		"same provider twice": {head + "[koios]\n[provider]\norder = \"koios,koios\"\n", "twice"},
		"unconfigured":        {head + "[koios]\n[provider]\norder = \"ogmios,koios\"\n", "no [ogmios] section"},
		"unknown kind":        {head + "[koios]\n[provider]\norder = \"koios,dolos\"\n", "not one of"},
		"no url":              {head + "[ogmios]\n", "[ogmios] needs a url"},
		"key in the host":     {head + "[ogmios]\nurl = \"https://dmtr_ogmios1secret.example\"\n", "Demeter API key in its host name"},
		"bad record":          {head + "[koios]\n" + og + "token_record = \"Has Space\"\n", "token_record"},
		"record not string":   {head + "[koios]\n[ogmios]\ntoken_record = 3\n", "must be a string"},
		"no provider":         {head, "[koios], [ogmios] or [node]"},
	} {
		if _, err := Parse([]byte(c.text)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// spec: SPO-Cconf-MODE-001
func TestNodeSectionRoundTripsAndIsStrict(t *testing.T) {
	c, err := Parse([]byte("network = \"preview\"\nmode = \"online\"\n[node]\naddress = \"/run/cardano/node.socket\"\ntimeout_seconds = 12\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Node == nil || c.Node.Address != "/run/cardano/node.socket" || c.Node.TimeoutSeconds != 12 || !c.Configured(KindNode) {
		t.Fatalf("%+v", c.Node)
	}
	out, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(out)
	if err != nil || again.Node == nil || *again.Node != *c.Node {
		t.Fatalf("%v %v", again.Node, err)
	}
	// The node is asked first by default; naming an order changes that.
	both, err := Parse([]byte(head + "[koios]\n[node]\naddress = \"tcp://127.0.0.1:3001\"\n"))
	if err != nil || strings.Join(both.Providers(), ",") != "node,koios" {
		t.Fatalf("%v %v", both.Providers(), err)
	}
	both, err = Parse([]byte(head + "[koios]\n[node]\naddress = \"x\"\n[provider]\norder = \"koios,node\"\n"))
	if err != nil || strings.Join(both.Providers(), ",") != "koios,node" {
		t.Fatalf("%v %v", both.Providers(), err)
	}
	for name, text := range map[string]string{
		"unknown key":     "[node]\naddress = \"x\"\nsocket = \"y\"\n",
		"no address":      "[node]\ntimeout_seconds = 5\n",
		"empty address":   "[node]\naddress = \" \"\n",
		"timeout zero":    "[node]\naddress = \"x\"\ntimeout_seconds = 0\n",
		"timeout big":     "[node]\naddress = \"x\"\ntimeout_seconds = 601\n",
		"timeout string":  "[node]\naddress = \"x\"\ntimeout_seconds = \"5\"\n",
		"order, no node":  "[koios]\n[provider]\norder = \"node,koios\"\n",
		"node twice":      "[node]\naddress = \"x\"\n[provider]\norder = \"node,node\"\n",
		"address not str": "[node]\naddress = 5\n",
	} {
		if _, err := Parse([]byte("network = \"preview\"\nmode = \"online\"\n" + text)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A workspace in online mode with no node section stays valid.
	if _, err := Parse([]byte("network = \"preview\"\nmode = \"online\"\n")); err != nil {
		t.Errorf("an existing online configuration became invalid: %v", err)
	}
}

// F5 and F10: same_host_ok round-trips, and a control or bidirectional
// character in a provider URL or the node address is refused at validation.
func TestSameHostOKAndActiveCharactersInProviderText(t *testing.T) {
	c, err := Parse([]byte(head + "[koios]\n" + og + "[provider]\norder = \"koios, ogmios\"\nsame_host_ok = true\n"))
	if err != nil || !c.SameHostOK {
		t.Fatalf("%+v %v", c, err)
	}
	out, _ := Marshal(c)
	if again, err := Parse(out); err != nil || !again.SameHostOK {
		t.Fatalf("%s %v", out, err)
	}
	if c, _ := Parse([]byte(head + "[koios]\n")); c.SameHostOK {
		t.Fatal("same_host_ok is not the default")
	}
	if _, err := Parse([]byte(head + "[koios]\n[provider]\nsame_host_ok = \"yes\"\n")); err == nil {
		t.Fatal("a string for same_host_ok")
	}
	for _, bad := range []string{"\x1b[2J", "\u009b", "\x7f", "a‮b", "a⁦b", "a\tb", "a b"} {
		for _, text := range []string{
			head + "[koios]\nurl = \"https://k.example/" + bad + "\"\n",
			head + "[ogmios]\nurl = \"https://o.example/" + bad + "\"\n",
		} {
			if _, err := Parse([]byte(text)); err == nil {
				t.Errorf("accepted %q in %q", bad, text)
			}
		}
		if err := (Config{Network: "preview", Mode: ModeOnline, Node: &Node{Address: "/run/" + bad}}).Validate(); err == nil {
			t.Errorf("node address accepted %q", bad)
		}
	}
}
