package archtest

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const derpServerLib = "tailscale.com/derp/derpserver"

// derpProblems judges one file: a DERP server is made by derpserver.New alone, in
// a function that sets the admission URL and turns fail-open off, and no file makes
// one a mesh peer or lets it fail open. It returns the number of servers made.
func derpProblems(fset *token.FileSet, f *ast.File) (made int, problems []string) {
	lib := ""
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == derpServerLib {
			lib = "derpserver"
			if im.Name != nil {
				lib = im.Name.Name
			}
		}
	}
	if lib == "" {
		return 0, nil
	}
	bad := func(n ast.Node, what string) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+what)
	}
	if lib == "." {
		bad(f, "the DERP server is dot-imported")
	}
	isLib := func(e ast.Expr, name string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != name {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && x.Name == lib
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CompositeLit:
			if isLib(v.Type, "Server") {
				bad(v, "a DERP server literal admits everybody")
			}
		case *ast.ValueSpec:
			if v.Type != nil && isLib(v.Type, "Server") {
				bad(v, "a zero DERP server admits everybody")
			}
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "new" && len(v.Args) == 1 && isLib(v.Args[0], "Server") {
				bad(v, "a zero DERP server admits everybody")
			}
		case *ast.SelectorExpr:
			switch v.Sel.Name {
			case "SetMeshKey", "SetVerifyClient":
				bad(v, v.Sel.Name+": a mesh peer passes the gate, and there is no tailscaled to ask")
			}
		}
		return true
	})
	news := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && isLib(e, "New") {
			news++
		}
		return true
	})
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		here, url, closed := 0, false, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if isLib(c.Fun, "New") {
				here++
			}
			if s, ok := c.Fun.(*ast.SelectorExpr); ok && len(c.Args) == 1 {
				arg, _ := c.Args[0].(*ast.Ident)
				switch s.Sel.Name {
				case "SetVerifyClientURL":
					lit, isLit := c.Args[0].(*ast.BasicLit)
					url = !isLit || lit.Value != `""`
				case "SetVerifyClientURLFailOpen":
					if closed = arg != nil && arg.Name == "false"; !closed {
						bad(c, "the gate of the DERP server fails open")
					}
				}
			}
			return true
		})
		if here > 0 {
			made += here
			news -= here
			if !url || !closed {
				bad(fn, "a DERP server is made without a gate that fails closed")
			}
		}
	}
	if news > 0 {
		bad(f, "derpserver.New is used outside of a function that sets its gate")
	}
	return made, problems
}

// The program makes a DERP server in one place, with an admission gate that fails
// closed: without one it is an open relay.
//
// spec: SPO-Xrelay-SEC-001
func TestTheDERPServerHasAGate(t *testing.T) {
	made := 0
	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			n, problems := derpProblems(fset, f)
			made += n
			for _, m := range problems {
				t.Error(m)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if made != 1 {
		t.Errorf("DERP servers are made in %d places, not in one", made)
	}
}

func TestTheDERPServerRuleBites(t *testing.T) {
	const gate = `s := d.New(k, l); s.SetVerifyClientURL(u); s.SetVerifyClientURLFailOpen(false)`
	for src, bad := range map[string]bool{
		`func f() { ` + gate + ` }`:                                                                    false,
		`func f() { s := d.New(k, l) }`:                                                                true,
		`func f() { s := d.New(k, l); s.SetVerifyClientURL(u) }`:                                       true,
		`func f() { ` + gate + `; s.SetVerifyClientURLFailOpen(yes) }`:                                 true,
		`func f() { s := d.New(k, l); s.SetVerifyClientURL(""); s.SetVerifyClientURLFailOpen(false) }`: true,
		`func f() { ` + gate + `; s.SetMeshKey(m) }`:                                                   true,
		`var s = d.New(k, l)`:                                                                          true,
		`var make = d.New`:                                                                             true,
		`var s d.Server`:                                                                               true,
		`var s = &d.Server{}`:                                                                          true,
		`var s = new(d.Server)`:                                                                        true,
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", "package x\nimport d \""+derpServerLib+"\"\n"+src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, problems := derpProblems(fset, f); (len(problems) > 0) != bad {
			t.Errorf("%s: %v", src, problems)
		}
	}
}

// The relay passes sealed packets, and its closure holds nothing that could open an
// envelope or a workspace.
//
// spec: SPO-Xrelay-SEC-004
func TestTheRelayReachesNoHardBannedPackage(t *testing.T) {
	roots := []string{module + "/internal/adapters/tailcat/relay", module + "/internal/adapters/relayfile"}
	out, err := exec.Command("go", append([]string{"list", "-deps", "-test=false", "-json=ImportPath,Imports"}, roots...)...).Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var pkgs []depPkg
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var p depPkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	for _, v := range hardBanViolations(graphOf(pkgs), roots) {
		t.Error(v)
	}
}
