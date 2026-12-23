package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// mailImports is what the mail between parties may import of this module (ADR
// 0016 decision 3). It reaches a peer through the port of the link only, so that
// nothing in it can name a tunnel, a key or an adapter; and the session loop may
// not import a signing port's user.
//
// spec: SPO-Xmail-SEC-002
var mailImports = map[string][]string{
	"/internal/domain/mail":    {"/internal/domain/party"},
	"/internal/app/mail":       {"/internal/domain/mail", "/internal/domain/party", "/internal/ports", "/internal/ports/envelopeport", "/internal/ports/mailport", "/internal/ports/partylog", "/internal/ports/partyport"},
	"/internal/ports/mailport": {"/internal/domain/mail", "/internal/ports"},
	"/internal/app/holding":    {"/internal/app/mail", "/internal/domain/mail", "/internal/domain/party", "/internal/ports", "/internal/ports/envelopeport", "/internal/ports/partylog", "/internal/ports/partyport"},
	"/internal/app/session":    {"/internal/app/mail", "/internal/domain/mail", "/internal/domain/party", "/internal/ports", "/internal/ports/envelopeport", "/internal/ports/peerport"},
}

func mailViolations(pkgs []pkg) (out []string, found int) {
	for _, p := range pkgs {
		allow, ok := mailImports[strings.TrimPrefix(p.ImportPath, module)]
		if !ok {
			continue
		}
		found++
		for _, imp := range p.Imports {
			own, inModule := strings.CutPrefix(imp, module)
			std := !strings.Contains(strings.SplitN(imp, "/", 2)[0], ".")
			if (inModule && !slices.Contains(allow, own)) || (!inModule && !std) || imp == "net" || strings.HasPrefix(imp, "net/") || imp == "os/exec" {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		}
	}
	return out, found
}

func TestMailImports(t *testing.T) {
	v, found := mailViolations(load(t))
	if found != len(mailImports) {
		t.Errorf("%d of %d packages of the mail were found", found, len(mailImports))
	}
	for _, x := range v {
		t.Error(x)
	}
	for _, bad := range []string{module + "/internal/adapters/peerlink", module + "/internal/adapters/tailcat", "github.com/tailscale/tailcat", "tailscale.com/tsnet", module + "/internal/platform/secret", "net"} {
		if v, _ := mailViolations([]pkg{{ImportPath: module + "/internal/app/session", Imports: []string{bad}}}); len(v) != 1 {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
}

// holdOnly are the names that move an envelope through a holder, with the files
// that may use them. One place checks the grants, the list of types and the cold-key
// rule (app/holding); nothing goes around it.
//
// spec: SPO-Xmail-SEC-006, SPO-Xmail-SEC-007
var holdOnly = map[string][]string{
	"HoldCarry":    {"internal/app/holding/holding.go", "internal/domain/party/hold.go", "internal/adapters/envelope/body.go"},
	"HoldHandover": {"internal/app/holding/holding.go", "internal/domain/party/hold.go", "internal/adapters/envelope/body.go"},
	"HoldPadded":   {"internal/app/holding/holding.go", "internal/domain/party/hold.go", "internal/adapters/envelope/body.go"},
	"PutHeld":      {"internal/app/holding/holding.go", "internal/app/mail/hold.go"},
	"HeldEnvelope": {"internal/app/holding/holding.go", "internal/app/mail/hold.go"},
	"MailHeldItem": {"internal/app/mail/hold.go", "internal/ports/partykinds.go", "internal/ports/workspace.go", "internal/adapters/upstreamdir/layout.go", "internal/adapters/upstreamdir/list.go"},
}

// outboxOnly are the names that make an outbox of items or name its record, with the
// files that may use them: its repository. Everything else goes through the root, so no
// other package can say of an envelope that it was delivered.
//
// spec: SPO-Xmail-INV-003
var outboxOnly = map[string][]string{
	"RestoreOutbox":  {"internal/domain/mail/outbox.go", "internal/adapters/mailstore/mailstore.go"},
	"MultisigOutbox": {"internal/adapters/mailstore/mailstore.go", "internal/ports/partykinds.go", "internal/ports/workspace.go", "internal/adapters/upstreamdir/layout.go", "internal/adapters/upstreamdir/list.go"},
}

func holdViolations(path string, f *ast.File) (out []string) {
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			files, watched := holdOnly[id.Name]
			if !watched {
				files, watched = outboxOnly[id.Name]
			}
			if watched && !slices.Contains(files, path) {
				out = append(out, path+" uses "+id.Name)
			}
		}
		return true
	})
	return out
}

func TestHeldMailGoesThroughOnePlace(t *testing.T) {
	root := filepath.Join("..", "..")
	fset, seen := token.NewFileSet(), 0
	for _, dir := range []string{"internal", "cmd"} {
		if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			seen++
			for _, v := range holdViolations(filepath.ToSlash(rel), f) {
				t.Error(v)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Errorf("only %d files were read", seen)
	}
	f, err := parser.ParseFile(fset, "x.go", "package x\nvar _, _ = party.HoldCarry{}, mail.RestoreOutbox(nil)\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if v := holdViolations("internal/app/session/x.go", f); len(v) != 2 {
		t.Errorf("the rule does not bite: %v", v)
	}
}
