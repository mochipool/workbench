package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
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

// meaning are the words that say what an envelope is about. The mail between parties
// does not know: an item of the outbox has a Subject that it cannot read, and three
// flags that say how it goes.
var meaning = regexp.MustCompile(`(?i)collection|slot|cold|rotat`)

// meaningViolations are the fields of the mail's domain that name what an envelope is
// about, in Go or in the stored form, and the places where it fills or reads such a
// field of the audit log.
//
// spec: SPO-Xmail-INV-871
func meaningViolations(path string, f *ast.File) (out []string) {
	bad := func(name string) {
		if meaning.MatchString(name) {
			out = append(out, path+" has the field "+name)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.StructType:
			for _, field := range n.Fields.List {
				for _, name := range field.Names {
					bad(name.Name)
				}
				if len(field.Names) == 0 { // embedded: its name is its type's
					ast.Inspect(field.Type, func(n ast.Node) bool {
						if id, ok := n.(*ast.Ident); ok {
							bad(id.Name)
						}
						return true
					})
				}
				if field.Tag != nil {
					bad(field.Tag.Value)
				}
			}
		case *ast.SelectorExpr:
			if n.Sel.Name == "Collection" || n.Sel.Name == "Slot" {
				bad(n.Sel.Name)
			}
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok && (id.Name == "Collection" || id.Name == "Slot") {
				bad(id.Name)
			}
		}
		return true
	})
	return out
}

func TestTheMailDoesNotNameWhatAnEnvelopeIsAbout(t *testing.T) {
	items := 0
	for _, f := range parseNonTest(t, filepath.Join("..", "domain", "mail")) {
		for _, v := range meaningViolations("internal/domain/mail", f) {
			t.Error(v)
		}
		if f.Scope.Lookup("OutItem") != nil {
			items++
		}
	}
	if items != 1 {
		t.Errorf("the outbox item was found %d times", items)
	}
	for _, bad := range []string{
		"type OutItem struct { Collection string }", "type OutItem struct { ID, Slot string }", "type OutItem struct { ColdKey bool }", "type OutItem struct { Rotation bool }",
		"type OutItem struct { About string `json:\"slot\"` }", "type OutItem struct { signing.Collection }",
		"var _ = party.Event{Slot: 1}", "func f(e party.Event) { e.Collection = \"\" }",
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+bad+"\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(meaningViolations("x.go", f)) == 0 {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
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
