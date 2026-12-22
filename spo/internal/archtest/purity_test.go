package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"path"
	"path/filepath"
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
		"domain/nativescript", "domain/party", "domain/poll", "domain/pool", "domain/tokenmeta", "domain/txbuild", "domain/walletproof/walletprooftest",
		"app/multisig"}, // app/multisig is debt D9: the hash is a rule of the domain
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
	"internal/app/airgap": 1, "internal/app/backupsink": 2, "internal/app/checkpointkey": 1, "internal/app/layoutexport": 1,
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
var cliTransactions = map[string]int{
	"assetmeta.go": 1, "checkpoint.go": 2, "mail_box.go": 2, "party.go": 2, "party_link.go": 2, "party_net.go": 1,
	"party_review.go": 1, "pooldescriptor.go": 2, "provider.go": 2, "rename.go": 2, "store_purge.go": 1,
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

// builtInHosts is every host whose name is compiled into this module's code, with the
// file that names it. The owner's rule is that no server is a point every operator
// depends on, so a new host here is a decision and goes into the table of
// docs/development/architecture-audit.md. One host is not visible to this test:
// tailcat's default DERP map, which the library names itself.
var builtInHosts = map[string]string{
	"api.koios.rest":                      "internal/adapters/config/presets.go",
	"preprod.koios.rest":                  "internal/adapters/config/presets.go",
	"preview.koios.rest":                  "internal/adapters/config/presets.go",
	"api.handle.me":                       "internal/adapters/config/presets.go",
	"preprod.api.handle.me":               "internal/adapters/config/presets.go",
	"preview.api.handle.me":               "internal/adapters/config/presets.go",
	"uptime.live":                         "internal/adapters/config/presets.go", // debt D7: no setting replaces it
	"tokens.cardano.org":                  "internal/adapters/tokenregistry/tokenregistry.go",
	"metadata.cardano-testnet.iohkdev.io": "internal/adapters/tokenregistry/tokenregistry.go", // named, never contacted: no preset uses it
	"ipfs.io":                             "internal/domain/governance/anchor.go",             // debt D7: in the domain, and no setting replaces it
}

// hostsIn are the hosts of the string literals that are a whole http(s) URL.
func hostsIn(file *ast.File) (out []string) {
	ast.Inspect(file, func(x ast.Node) bool {
		if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
			s, _ := strconv.Unquote(l.Value)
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

func TestEveryBuiltInHostIsKnown(t *testing.T) {
	seen := map[string]bool{}
	eachFile(t, []string{"internal", "cmd"}, func(rel string, f *ast.File, _ *token.FileSet) {
		for _, h := range hostsIn(f) {
			seen[h] = true
			if builtInHosts[h] != rel {
				t.Errorf("%s names the host %s, which is not in builtInHosts for this file", rel, h)
			}
		}
	})
	for h := range builtInHosts {
		if !seen[h] {
			t.Logf("%s is no longer named: remove it from builtInHosts", h)
		}
	}
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nconst a, b = \"https://relay.example.com/x\", \"https://\"\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if h := hostsIn(f); len(h) != 1 {
		t.Errorf("the check does not bite: %v", h)
	}
}
