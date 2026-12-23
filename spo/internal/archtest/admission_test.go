package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const tailcatLib = "github.com/tailscale/tailcat"

// serverProblems judges one file: how it makes tailcat servers. A server may
// only be written as a literal that sets AllowClient to the Contains of an
// admit.List (never nil, never empty); any other use of the type, and any later
// change of the hook, is a problem. It returns the number of good literals.
func serverProblems(fset *token.FileSet, f *ast.File) (good int, problems []string) {
	var lib string
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == tailcatLib {
			lib = "tailcat"
			if im.Name != nil {
				lib = im.Name.Name
			}
		}
	}
	bad := func(n ast.Node, what string) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+what)
	}
	isServer := func(e ast.Expr) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != "Server" {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && lib != "" && x.Name == lib
	}
	if lib == "." {
		bad(f, "the tunnel library is dot-imported")
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for _, l := range v.Lhs {
				if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "AllowClient" {
					bad(v, "AllowClient is assigned")
				}
			}
		case *ast.CompositeLit:
			if !isServer(v.Type) {
				return true
			}
			hook := false
			for _, el := range v.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "AllowClient" {
					s, ok := kv.Value.(*ast.SelectorExpr)
					hook = ok && s.Sel.Name == "Contains"
				}
			}
			if hook {
				good++
			} else {
				bad(v, "a tailcat.Server without an AllowClient that is a list's Contains: it could admit everyone")
			}
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "new" && len(v.Args) == 1 && isServer(v.Args[0]) {
				bad(v, "new(tailcat.Server) has no admission hook")
			}
		case *ast.ValueSpec:
			if v.Type != nil && isServer(v.Type) {
				bad(v, "a zero tailcat.Server has no admission hook")
			}
		}
		return true
	})
	return good, problems
}

// Every tailcat server of the program is made with an admission hook: with
// none, tailcat admits everyone.
//
// spec: SPO-Xpeerlink-SEC-203
func TestEveryTailcatServerHasAnAdmissionHook(t *testing.T) {
	var files []string
	total := 0
	for _, root := range []string{"../../cmd", "../../internal", "../../test"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			good, problems := serverProblems(fset, f)
			for _, m := range problems {
				t.Error(m)
			}
			if good > 0 {
				total += good
				files = append(files, filepath.ToSlash(strings.TrimPrefix(p, "../../")))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"internal/adapters/tailcat/server.go", "internal/adapters/tailcat/stream/listener.go"}
	if !slices.Equal(files, want) || total != len(want) {
		t.Errorf("tailcat servers are made %d times in %v; each new place needs an admit.List and a test that runs it", total, files)
	}
}

// The rule bites on the shapes it is meant to refuse.
func TestTheAdmissionRuleRefusesAServerWithoutAHook(t *testing.T) {
	for _, src := range []string{
		`var s = &tc.Server{Key: k}`,
		`var s = tc.Server{AllowClient: nil}`,
		`var s = &tc.Server{AllowClient: everyone}`,
		`var s = new(tc.Server)`,
		`var s tc.Server`,
		`func f() { s.AllowClient = nil }`,
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", "package x\nimport tc \""+tailcatLib+"\"\n"+src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, problems := serverProblems(fset, f); len(problems) == 0 {
			t.Errorf("%s is accepted", src)
		}
	}
}
