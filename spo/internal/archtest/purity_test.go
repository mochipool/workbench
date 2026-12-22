package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// innerThirdParty is every import outside the standard library and this module
// that the domain, the ports and the use cases have. All of them are pure
// functions over bytes that the Go project publishes; none gives a type to a
// signature. A type of any other library in a signature needs its import, so
// this list is also the rule that no such type is in one.
var innerThirdParty = map[string][]string{
	"golang.org/x/crypto/blake2b": {"domain/catalyst", "domain/chain", "domain/cose", "domain/governance", "domain/identity", "domain/layout",
		"domain/nativescript", "domain/party", "domain/poll", "domain/pool", "domain/signing", "domain/tokenmeta", "domain/txbuild", "domain/walletproof/walletprooftest"},
	"golang.org/x/crypto/chacha20poly1305": {"domain/catalyst"},
}

// innerStdBan are standard packages that reach out of the process, or that make
// a result differ between two runs.
var innerStdBan = map[string][]string{
	"domain": {"os", "os/exec", "os/signal", "os/user", "io/fs", "io/ioutil", "net", "net/http", "net/url", "syscall", "database/sql", "crypto/rand", "math/rand", "math/rand/v2", "log", "log/slog", "context", "unsafe", "plugin", "reflect"},
	"app":    {"os", "os/exec", "os/signal", "os/user", "io/fs", "io/ioutil", "net", "net/http", "net/url", "syscall", "database/sql", "crypto/rand", "math/rand", "math/rand/v2", "log", "log/slog", "unsafe", "plugin"},
}

// innerStdDebt are the exceptions today.
var innerStdDebt = map[string]string{
	"domain/tokenmeta context":  "D8: Build hands a context to the signing function of its caller",
	"app/workstate crypto/rand": "D8: the claim id is random and has no port",
}

func purityViolations(pkgs []pkg) (out []string) {
	for _, p := range pkgs {
		l := layer(p.ImportPath)
		if l != "domain" && l != "app" && l != "ports" {
			continue
		}
		rel := strings.TrimPrefix(p.ImportPath, module+"/internal/")
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, module+"/") {
				continue
			}
			if strings.Contains(strings.SplitN(imp, "/", 2)[0], ".") {
				if !slices.Contains(innerThirdParty[imp], rel) {
					out = append(out, rel+" imports "+imp+", a third-party package")
				}
				continue
			}
			if _, debt := innerStdDebt[rel+" "+imp]; !debt && slices.Contains(innerStdBan[l], imp) {
				out = append(out, rel+" imports "+imp+": reach it through a port")
			}
		}
	}
	return out
}

// ADR 0002: the domain, the ports and the use cases have no I/O, no randomness
// and no type of a library.
func TestTheInnerLayersArePure(t *testing.T) {
	for _, v := range purityViolations(load(t)) {
		t.Error(v)
	}
	for from, imp := range map[string]string{
		"domain/pool": "os", "domain/party": "crypto/rand", "app/wallet": "net/http", "app/mail": "github.com/fxamacker/cbor/v2",
		"ports": "github.com/blinklabs-io/gouroboros/ledger", "domain/mail": "golang.org/x/crypto/blake2b",
		"app/peerlink": "google.golang.org/grpc", "ports/peerport": "google.golang.org/protobuf/proto", "domain/peerlink": "google.golang.org/grpc/status",
	} {
		if v := purityViolations([]pkg{{module + "/internal/" + from, []string{imp}}}); len(v) != 1 {
			t.Errorf("the rule does not bite on %s importing %s", from, imp)
		}
	}
}

// eachFile parses the non-test Go files under the directories, given relative to
// the module, whatever their build tags.
func eachFile(t *testing.T, dirs []string, f func(rel string, file *ast.File, fset *token.FileSet)) {
	t.Helper()
	root := filepath.Join("..", "..")
	n := 0
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			n++
			f(filepath.ToSlash(rel), file, fset)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n == 0 {
		t.Fatalf("no file was read under %v", dirs)
	}
}

// clockDebt is how often a use case reads the wall clock or makes a timer itself
// instead of asking ports.Clock (debt D8). Some of the timers are right (a lease
// is judged on the monotonic clock of the process), but none can be tested
// without waiting. The numbers may only go down.
var clockDebt = map[string]int{
	"internal/app/airgap": 1, "internal/app/backupsink": 2, "internal/app/layoutexport": 1,
	"internal/app/nodekeys": 1, "internal/app/session": 13, "internal/app/workstate": 28,
}

var clockNames = []string{"Now", "Since", "Until", "NewTicker", "NewTimer", "After", "AfterFunc", "Sleep", "Tick"}

func clockUses(file *ast.File) (n int) {
	timeName := ""
	for _, imp := range file.Imports {
		if imp.Path.Value == `"time"` {
			timeName = "time"
			if imp.Name != nil {
				timeName = imp.Name.Name
			}
		}
	}
	if timeName == "" {
		return 0
	}
	ast.Inspect(file, func(x ast.Node) bool {
		if s, ok := x.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Name == timeName && slices.Contains(clockNames, s.Sel.Name) {
				n++
			}
		}
		return true
	})
	return n
}

func ratchet(t *testing.T, what string, got, most map[string]int) {
	t.Helper()
	for k, n := range got {
		switch m := most[k]; {
		case n > m:
			t.Errorf("%s: %d %s, at most %d are allowed: see docs/development/architecture-audit.md", k, n, what, m)
		case n < m:
			t.Logf("%s: %d %s, the list says %d: lower it", k, n, what, m)
		}
	}
	for k, m := range most {
		if _, ok := got[k]; !ok {
			t.Logf("%s: no %s, the list says %d: remove it", k, what, m)
		}
	}
}

func TestUseCasesAskThePortForTheTime(t *testing.T) {
	got := map[string]int{}
	eachFile(t, []string{"internal/domain", "internal/app"}, func(rel string, f *ast.File, _ *token.FileSet) {
		if n := clockUses(f); n > 0 {
			got[path.Dir(rel)] += n
		}
	})
	ratchet(t, "uses of the wall clock", got, clockDebt)
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nimport \"time\"\nvar f = time.Now\nvar d = time.Second\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if clockUses(f) != 1 {
		t.Error("the check does not bite")
	}
}

// cliTransactions is how often a command of the CLI writes to the store itself
// (debt D4). A command parses, asks, calls a use case and prints; a transaction
// is a use case. The numbers may only go down.
var cliTransactions = map[string]int{}

// slotPorts are the ports that change how a workspace opens. Only the use cases of
// Custody ask a store for one: a command that did would leave out the order in which the
// credentials are presented.
var slotPorts = []string{"SlotAdmin", "BackendSlotAdmin", "RecoveryAdmin", "ColdRecoverer", "RecoveryDiscarder"}

// slotPortUses are the type assertions to one of them, and the calls of a rekey.
func slotPortUses(file *ast.File) (out []string) {
	name := func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.SelectorExpr:
			return e.Sel.Name
		}
		return ""
	}
	ast.Inspect(file, func(x ast.Node) bool {
		switch x := x.(type) {
		case *ast.TypeAssertExpr:
			if slices.Contains(slotPorts, name(x.Type)) {
				out = append(out, name(x.Type))
			}
		case *ast.CallExpr:
			if n := name(x.Fun); n == "ChangePassphraseRekey" || n == "RekeyKeepPassphrase" {
				out = append(out, n)
			}
		}
		return true
	})
	return out
}

func TestTheCLIChangesSlotsThroughCustody(t *testing.T) {
	eachFile(t, []string{"internal/adapters/cli"}, func(rel string, f *ast.File, _ *token.FileSet) {
		for _, n := range slotPortUses(f) {
			t.Errorf("%s uses %s: call a use case of internal/app/custody", rel, n)
		}
	})
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f() { _, _ = s.(SlotAdmin); _ = s.(p.RecoveryAdmin); s.RekeyKeepPassphrase(c, b); _ = s.(ColdFactors) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if n := slotPortUses(f); len(n) != 3 {
		t.Errorf("the check does not bite: %v", n)
	}
}

// storeWrites counts the calls x.Update(ctx, func(...) error {...}).
func storeWrites(file *ast.File) (n int) {
	ast.Inspect(file, func(x ast.Node) bool {
		if c, ok := x.(*ast.CallExpr); ok && len(c.Args) == 2 {
			s, isSel := c.Fun.(*ast.SelectorExpr)
			_, isFunc := c.Args[1].(*ast.FuncLit)
			if isSel && isFunc && s.Sel.Name == "Update" {
				n++
			}
		}
		return true
	})
	return n
}

func TestTheCLIOpensNoNewTransaction(t *testing.T) {
	got := map[string]int{}
	eachFile(t, []string{"internal/adapters/cli"}, func(rel string, f *ast.File, _ *token.FileSet) {
		if n := storeWrites(f); n > 0 {
			got[path.Base(rel)] += n
		}
	})
	ratchet(t, "store transactions in a command", got, cliTransactions)
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f() { s.Store.Update(ctx, func(w W) error { return nil }) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if storeWrites(f) != 1 {
		t.Error("the check does not bite")
	}
}

// The driving adapters speak to a terminal. What they must not have: a client of
// a network service, a database, an encoder of the ledger or of an envelope, and
// key material made in place.
func TestTheDrivingAdaptersHoldNoTechnology(t *testing.T) {
	ban := []string{"net/http", "database/sql", "crypto/ed25519", "crypto/aes", "crypto/cipher", "github.com/fxamacker/cbor", "filippo.io/age", "golang.org/x/crypto"}
	bad := func(pkgs []pkg) (out []string) {
		for _, p := range pkgs {
			if layer(p.ImportPath) != "ui" {
				continue
			}
			for _, imp := range p.Imports {
				for _, b := range ban {
					if imp == b || strings.HasPrefix(imp, b+"/") {
						out = append(out, p.ImportPath+" imports "+imp)
					}
				}
			}
		}
		return out
	}
	for _, v := range bad(load(t)) {
		t.Error(v)
	}
	if len(bad([]pkg{{module + "/internal/adapters/cli", []string{"golang.org/x/crypto/blake2b"}}})) != 1 {
		t.Error("the rule does not bite")
	}
}

// builtInHost is a host compiled in as a default: the one file that names it and
// the setting of spo.toml that replaces it.
type builtInHost struct{ file, setting string }

// builtInHosts is every host whose name is compiled into this module's code. The
// owner's rule is that no server is a point every operator depends on, so a new
// host here is a decision: it needs a setting that replaces it and a row in
// docs/reference/hosts.md, which this test compares with the list.
var builtInHosts = map[string]builtInHost{
	"api.koios.rest":                 {presetsFile, "[koios] url"},
	"preprod.koios.rest":             {presetsFile, "[koios] url"},
	"preview.koios.rest":             {presetsFile, "[koios] url"},
	"api.projectcatalyst.io":         {presetsFile, "[catalyst] url"},
	"api.testnet.projectcatalyst.io": {presetsFile, "[catalyst] url"},
	"api.handle.me":                  {presetsFile, "[handles] url"},
	"preprod.api.handle.me":          {presetsFile, "[handles] url"},
	"preview.api.handle.me":          {presetsFile, "[handles] url"},
	"uptime.live":                    {presetsFile, "[koios] parameters_url"},
	"ipfs.io":                        {"internal/adapters/config/config.go", "[ipfs] gateway"},
	"tokens.cardano.org":             {"internal/adapters/tokenregistry/tokenregistry.go", "[registry] url"},
	// named, never contacted: no preset uses it
	"metadata.cardano-testnet.iohkdev.io": {"internal/adapters/tokenregistry/tokenregistry.go", "[registry] url"},
}

// namedNeverContacted are hosts inside identifiers: the names of RDF types, and the
// links to the CIP contexts whose copies are in the binary. The package that names
// one may not import anything that can dial, which TestEveryBuiltInHostIsKnown checks.
var namedNeverContacted = map[string]string{
	"www.w3.org":                "internal/adapters/cip100",
	"raw.githubusercontent.com": "internal/adapters/cip100",
	"github.com":                "internal/adapters/cip100",
}

const presetsFile = "internal/adapters/config/presets.go"

// hostSuffixes are the domains a host is put together with, and the files that do.
var hostSuffixes = map[string][]string{
	".amazonaws.com":    {"internal/platform/stsweb/stsweb.go", "internal/adapters/cli/unlock.go"},
	".amazonaws.com.cn": {"internal/platform/stsweb/stsweb.go"},
}

// libraryHosts are named by a library, not by this module's code; the test beside
// the composition root (TestTheTunnelsDefaultHostIsOnThePage) reads the library's value.
var libraryHosts = map[string]string{"tailcat.dev": "[tailcat] derp_map_url"}

var suffixText = regexp.MustCompile(`^\.[a-z0-9-]+\.[a-z]{2,}(\.[a-z]{2,})?$`)

// hostsIn are the hosts of the string literals that are a whole http(s) URL, and
// the literals that are the end of a host name (".example.com").
func hostsIn(file *ast.File) (out []string) {
	ast.Inspect(file, func(x ast.Node) bool {
		if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
			s, _ := strconv.Unquote(l.Value)
			if suffixText.MatchString(s) && slices.ContainsFunc([]string{".com", ".net", ".org", ".io", ".dev", ".cn", ".live", ".rest", ".me"}, func(e string) bool { return strings.HasSuffix(s, e) }) {
				out = append(out, s)
				return true
			}
			if strings.ContainsAny(s, " \n") || (!strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://")) {
				return true
			}
			if u, err := url.Parse(s); err == nil && strings.Contains(strings.Trim(u.Hostname(), "."), ".") {
				out = append(out, u.Hostname())
			}
		}
		return true
	})
	return out
}

// spec: SPO-Xhosts-IF-001, SPO-Xhosts-IF-002
func TestEveryBuiltInHostIsKnown(t *testing.T) {
	seen := map[string]bool{}
	eachFile(t, []string{"internal", "cmd"}, func(rel string, f *ast.File, _ *token.FileSet) {
		for _, h := range hostsIn(f) {
			seen[h] = true
			if dir := namedNeverContacted[h]; dir != "" && dir == path.Dir(rel) {
				for _, i := range f.Imports {
					if p, _ := strconv.Unquote(i.Path.Value); p == "net" || strings.HasPrefix(p, "net/") || p == "os/exec" || p == "syscall" {
						t.Errorf("%s names the host %s as one that is never contacted, and imports %s", rel, h, p)
					}
				}
				continue
			}
			if builtInHosts[h].file != rel && !slices.Contains(hostSuffixes[h], rel) {
				t.Errorf("%s names the host %s, which is not in builtInHosts for this file", rel, h)
			}
		}
	})
	want := map[string]string{} // as the page writes it, and its setting
	for h, b := range builtInHosts {
		want[h] = b.setting
		if !seen[h] {
			t.Errorf("%s is no longer named: remove it from builtInHosts", h)
		}
	}
	for h := range namedNeverContacted {
		if !seen[h] {
			t.Errorf("%s is no longer named: remove it from namedNeverContacted", h)
		}
	}
	for h := range hostSuffixes {
		want["*"+h] = "[kms] private_endpoint"
		if !seen[h] {
			t.Logf("%s is no longer named: remove it from hostSuffixes", h)
		}
	}
	for h, s := range libraryHosts {
		want[h] = s
	}
	comparePage(t, want)
	compareNamedHosts(t)
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nconst a, b, c, d = \"https://relay.example.com/x\", \"https://\", \".example.com\", \".spo.toml\"\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if h := hostsIn(f); len(h) != 2 {
		t.Errorf("the check does not bite: %v", h)
	}
}

// compareNamedHosts holds the table "Hosts you name" to the settings that the
// composition root says name a host (the Setting of a HostUse, "[section] key"):
// each is on the page, and in spo-toml.md.
func compareNamedHosts(t *testing.T) {
	t.Helper()
	page, err := os.ReadFile("../../../docs/reference/hosts.md")
	if err != nil {
		t.Skipf("the documentation is not beside the module: %v", err)
	}
	toml, err := os.ReadFile("../../../docs/reference/spo-toml.md")
	if err != nil {
		t.Fatal(err)
	}
	setting := regexp.MustCompile(`^\[[a-z]+\] [a-z_]+$`)
	found := map[string]bool{}
	files, _ := filepath.Glob("../../cmd/spo/*.go")
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(x ast.Node) bool {
			if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
				if s, _ := strconv.Unquote(l.Value); setting.MatchString(s) {
					found[s] = true
				}
			}
			return true
		})
	}
	for _, must := range []string{"[tailcat] relay", "[ogmios] url", "[store] location"} {
		if !found[must] {
			t.Errorf("the check does not see the setting %s", must)
		}
	}
	for s := range found {
		for name, text := range map[string][]byte{"hosts.md": page, "spo-toml.md": toml} {
			if !strings.Contains(string(text), "`"+s+"`") {
				t.Errorf("the setting %s names a host and is not in docs/reference/%s", s, name)
			}
		}
	}
}

// comparePage holds the table "Built-in hosts" of docs/reference/hosts.md equal to
// the hosts of the code, each with its setting in the row, and each setting
// documented in spo-toml.md.
func comparePage(t *testing.T, want map[string]string) {
	t.Helper()
	page, err := os.ReadFile("../../../docs/reference/hosts.md")
	if err != nil {
		t.Skipf("the documentation is not beside the module: %v", err)
	}
	toml, err := os.ReadFile("../../../docs/reference/spo-toml.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(page), "\n## Built-in hosts\n")
	table, _, _ = strings.Cut(table, "\n## ")
	code := regexp.MustCompile("`([^`]+)`")
	have := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 6 {
			continue
		}
		for _, m := range code.FindAllStringSubmatch(cells[1], -1) {
			h := m[1]
			have[h] = true
			s, known := want[h]
			switch {
			case !known:
				t.Errorf("hosts.md lists %s, which the code does not name", h)
			case !strings.Contains(line, "`"+s+"`"):
				t.Errorf("hosts.md does not say that %s replaces %s", s, h)
			}
		}
	}
	for h, s := range want {
		if !have[h] {
			t.Errorf("%s has no row in the table of docs/reference/hosts.md", h)
		}
		if !strings.Contains(string(toml), "`"+s+"`") {
			t.Errorf("the setting %s is not documented in docs/reference/spo-toml.md", s)
		}
	}
}
