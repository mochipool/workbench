package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bytes of config.toml after each command that edits its provider settings, and what
// the operator is told. The file is written anew each time in its fixed order: the
// comments of the operator do not survive, every setting does, and a key this program
// does not know stops the command.
func TestWhatTheProviderCommandsWrite(t *testing.T) {
	const (
		short = "# mine\nnetwork = \"preview\"\nmode = \"offline\"\n"
		full  = `# settings of the pool
mode = "light"   # for now
network = "preview"

[vault]
address = "https://vault.example:8200"
key = "spo"
auth = "token"

[tailcat]
port = 4000

[ipfs]
gateway = "https://gw.example/ipfs/"

# the order matters
[provider]
same_host_ok = true
order = "koios,ogmios"

[ogmios]
token_record = "mine"
url = "https://old.example"

[koios]
parameters_url = "provider"
url = "https://koios.example/api/v1"

[node]
timeout_seconds = 7
address = "/run/node.socket"

[hardware]
wait_seconds = 20

[party]
inbox = "in"
outbox = "out"

[tui]
idle_lock = 5

[mail]
hold_padding = false
`
		removed = "network = \"preview\"\nmode = \"light\"\n[blockfrost]\nurl = \"https://b.example\"\n[koios]\n[provider]\norder = \"blockfrost,koios\"\nsame_host_ok = true\n"
	)
	link := func(t *testing.T, p string) {
		if err := os.Rename(p, p+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p+".real", p); err != nil {
			t.Fatal(err)
		}
	}
	var all strings.Builder
	for _, c := range []struct {
		name, toml string
		args       []string
		lines      []string
		before     func(t *testing.T, path string)
	}{
		{"koios, its own endpoint", short, []string{"set", "koios", "--yes"}, nil, nil},
		{"koios, another endpoint, asked", short, []string{"set", "koios", "--url", "https://k.example/api/v1/"}, []string{"y"}, nil},
		{"koios, refused", short, []string{"set", "koios"}, []string{"n"}, nil},
		{"koios, nobody to ask", short, []string{"set", "koios"}, nil, nil},
		{"koios, in a full file", full, []string{"set", "koios", "--url", "https://k.example", "--yes"}, nil, nil},
		{"koios, a bad endpoint", full, []string{"set", "koios", "--url", "ftp://k.example", "--yes"}, nil, nil},
		{"koios, plain http", full, []string{"set", "koios", "--url", "http://k.example", "--yes"}, nil, nil},
		{"koios, a word too many", full, []string{"set", "koios", "x"}, nil, nil},
		{"demeter", short, []string{"set", "demeter", "--url", "https://d.example/", "--yes"}, nil, nil},
		{"demeter, no endpoint", short, []string{"set", "demeter", "--yes"}, nil, nil},
		{"ogmios, in a full file", full, []string{"set", "ogmios", "--url", "http://127.0.0.1:1337", "--yes"}, nil, nil},
		{"node", short, []string{"set", "node", "/run/n.socket"}, nil, nil},
		{"node, in a full file", full, []string{"set", "node", "tcp://10.0.0.1:3001", "--timeout-seconds", "60"}, nil, nil},
		{"node, no address", short, []string{"set", "node"}, nil, nil},
		{"node, a bad address", short, []string{"set", "node", "http://x"}, nil, nil},
		{"node, a bad time", short, []string{"set", "node", "/run/n.socket", "--timeout-seconds", "601"}, nil, nil},
		{"unknown", short, []string{"set", "other"}, nil, nil},
		{"blockfrost", short, []string{"set", "blockfrost"}, nil, nil},
		{"order", full, []string{"order", "node", "demeter", "koios"}, nil, nil},
		{"order, twice the same", full, []string{"order", "ogmios", "demeter"}, nil, nil},
		{"order, one that is not configured", short, []string{"order", "koios"}, nil, nil},
		{"order, an unknown one", full, []string{"order", "other"}, nil, nil},
		{"a removed provider: set koios", removed, []string{"set", "koios", "--yes"}, nil, nil},
		{"a removed provider: set node", removed, []string{"set", "node", "/run/n.socket"}, nil, nil},
		{"a removed provider: order", removed, []string{"order", "koios"}, nil, nil},
		{"an unknown key: set", short + "x = \"1\"\n", []string{"set", "koios", "--yes"}, nil, nil},
		{"an unknown key: order", full + "x = \"1\"\n", []string{"order", "koios"}, nil, nil},
		{"no file: set", "", []string{"set", "koios", "--yes"}, nil, nil},
		{"no file: order", "", []string{"order", "koios"}, nil, nil},
		{"a link: set", full, []string{"set", "koios", "--yes"}, nil, link},
		{"a link: node", full, []string{"set", "node", "/run/n.socket"}, nil, link},
		{"a link: order", full, []string{"order", "koios"}, nil, link},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.toml")
		if c.toml != "" {
			if err := os.WriteFile(path, []byte(c.toml), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if c.before != nil {
			c.before(t, path)
		}
		out, err := exec(t, &fakeTerm{lines: c.lines}, append([]string{"-C", dir, "provider"}, c.args...)...)
		e := "none"
		if err != nil {
			e = err.Error()
		}
		after := "no file\n"
		if b, err := os.ReadFile(path); err == nil {
			after = string(b)
		}
		if after == c.toml {
			after = "as it was\n"
		}
		var names []string
		es, _ := os.ReadDir(dir)
		for _, f := range es {
			names = append(names, f.Name()+" "+f.Type().String())
		}
		fmt.Fprint(&all, strings.ReplaceAll(fmt.Sprintf("== %s: provider %s\n%serror: %s\nfiles: %s\n-- config.toml\n%s\n",
			c.name, strings.Join(c.args, " "), out, e, strings.Join(names, ", "), after), dir, "WS"))
	}
	golden(t, "provider-settings.golden", all.String())
}
