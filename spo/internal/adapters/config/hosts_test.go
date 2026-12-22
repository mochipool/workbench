package config

import (
	"strings"
	"testing"
)

// Every host a workspace contacts by default can be named otherwise or switched
// off, and the file keeps the setting.
//
// spec: SPO-Xhosts-IF-001, SPO-Xhosts-IF-002
func TestHostSettings(t *testing.T) {
	const head = "network = \"preview\"\nmode = \"light\"\n[koios]\n"
	p, _ := PresetFor("preview")
	for _, c := range []struct{ text, params, handles, gateway string }{
		{"", p.LightParametersURL, p.HandleURL, DefaultIPFSGateway},
		{"parameters_url = \"provider\"\n[handles]\nurl = \"off\"\n[ipfs]\ngateway = \"off\"\n", "", "", ""},
		{"parameters_url = \"https://p.example/x.json\"\n[handles]\nurl = \"https://h.example\"\n[ipfs]\ngateway = \"http://127.0.0.1:8080/ipfs/\"\n",
			"https://p.example/x.json", "https://h.example", "http://127.0.0.1:8080/ipfs/"},
	} {
		cfg, err := Parse([]byte(head + c.text))
		if err != nil {
			t.Fatalf("%q: %v", c.text, err)
		}
		for range 2 { // as read, and as written and read again
			if cfg.ParametersURL() != c.params || cfg.HandleURL() != c.handles || cfg.IPFSGateway() != c.gateway {
				t.Errorf("%q: %q %q %q", c.text, cfg.ParametersURL(), cfg.HandleURL(), cfg.IPFSGateway())
			}
			b, err := Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if cfg, err = Parse(b); err != nil {
				t.Fatalf("%v\n%s", err, b)
			}
		}
	}
	for text, want := range map[string]string{
		"parameters_url = \"http://p.example/x\"\n":              "must be https",
		"parameters_url = \"http://p.localhost/x\"\n":            "must be https",
		"[ipfs]\ngateway = \"http://0.0.0.0/ipfs\"\n":            "must be https",
		"parameters_url = \"https://u:p@p.example/x\"\n":         "user name or password",
		"parameters_url = \"off\"\n":                             `or "provider"`,
		"parameters_url = 1\n":                                   "must be a string",
		"[ipfs]\ngateway = \"provider\"\n":                       `or "off"`,
		"[ipfs]\ngateway = \"https://gw.example/ipfs/?a=b\"\n":   "no query",
		"[ipfs]\ngateway = \"https://gw.example/\\u202eipfs\"\n": "",
		"[ipfs]\nurl = \"https://gw.example/\"\n":                `unknown key "url" in [ipfs]`,
	} {
		if _, err := Parse([]byte(head + text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}
