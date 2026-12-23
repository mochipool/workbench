package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Every test package of cmd/spo and test/ guards its process against the
// network (test/netguard): a test that reaches a live host fails, instead of
// passing or failing with the weather.
func TestEveryEndToEndTestPackageIsGuardedAgainstTheNetwork(t *testing.T) {
	root := moduleDir(t)
	guarded := map[string]bool{}
	for _, top := range []string{"cmd/spo", "test"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return err
			}
			dir := filepath.Dir(path)
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			guarded[dir] = guarded[dir] || guardsTheNetwork(f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(guarded) < 5 {
		t.Fatalf("only %d test packages found", len(guarded))
	}
	for dir, ok := range guarded {
		if !ok {
			t.Errorf("%s: its tests need a TestMain that runs netguard.Run(m)", dir)
		}
	}
}

// guardsTheNetwork reports that the file has a TestMain that calls
// netguard.Run or netguard.Install (bare in netguard's own package).
func guardsTheNetwork(f *ast.File) bool {
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "TestMain" || fn.Body == nil {
			continue
		}
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch x := c.Fun.(type) {
			case *ast.SelectorExpr:
				if p, ok := x.X.(*ast.Ident); ok && p.Name == "netguard" && (x.Sel.Name == "Run" || x.Sel.Name == "Install") {
					found = true
				}
			case *ast.Ident:
				found = found || f.Name.Name == "netguard" && x.Name == "Install"
			}
			return true
		})
		return found
	}
	return false
}
