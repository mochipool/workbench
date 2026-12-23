package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ADR 0016 decision 6 (issue #39): where a workspace's state is kept is known to
// the composition root alone. The state adapter, the lease and the bucket
// client are imported by cmd/spo and by each other; the aggregate is pure; the
// use case reaches the place through ports.
//
// spec: SPO-Xstate-INV-006
func TestOnlyTheWiringKnowsWhereTheStateIs(t *testing.T) {
	in := func(s string) string { return module + "/internal/" + s }
	confined := map[string][]string{
		in("adapters/objstate"):    {module + "/cmd/spo"},
		in("adapters/location"):    {module + "/cmd/spo"},
		in("adapters/objlease"):    {module + "/cmd/spo", in("adapters/objstate")},
		in("adapters/objstore/s3"): {module + "/cmd/spo"},
		in("adapters/objstore/s3client"): {in("adapters/objstore/s3"), in("adapters/objstate"), in("adapters/objlease"),
			module + "/test/s3real"}, // the opt-in tests' helper; no production package imports test/
	}
	exact := map[string][]string{
		in("domain/wsstate"):  {"errors", "fmt", "math", "strconv", "strings"},
		in("ports/stateport"): {"context", "errors", "io", "time", in("domain/wsstate"), in("ports/leaseport")},
		in("app/workstate"): {"bytes", "context", "crypto/sha256", "encoding/hex", "errors", "fmt", "io", "sync", "time",
			in("domain/checkpoint"), in("domain/wsstate"), in("ports"), in("ports/leaseport"), in("ports/scratchport"), in("ports/stateport")},
	}
	seen := map[string]bool{}
	for _, p := range load(t) {
		if list, ok := exact[p.ImportPath]; ok {
			seen[p.ImportPath] = true
			for _, v := range allowListViolations(p.Imports, list) {
				t.Errorf("%s %s", p.ImportPath, v)
			}
		}
		for _, imp := range p.Imports {
			if list, ok := confined[imp]; ok && !slices.Contains(list, p.ImportPath) {
				t.Errorf("%s imports %s; only %v may", p.ImportPath, imp, list)
			}
		}
	}
	if len(seen) != len(exact) {
		t.Fatalf("found only %v", seen)
	}
}

// No string of the domain, the ports or the use cases names a kind of location
// or the variable or setting that gives one. (The backup sink's names are older
// and its own: a sink is given per command and holds no state.)
//
// spec: SPO-Xstate-INV-006
func TestNoInnerLayerNamesALocation(t *testing.T) {
	words := []string{"s3://", "SPO_STORE", "AWS_"}
	bad := func(src any, name string) (out []string) {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
				s, _ := strconv.Unquote(l.Value)
				for _, w := range words {
					if strings.Contains(s, w) {
						out = append(out, fs.Position(l.Pos()).String()+": "+w)
					}
				}
			}
			return true
		})
		return out
	}
	files := 0
	for _, dir := range []string{"../domain", "../ports", "../app/workstate"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			files++
			for _, v := range bad(nil, p) {
				t.Error(v)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 50 {
		t.Fatalf("only %d files were looked at", files)
	}
	if len(bad("package x\nconst a = \"s3://b\"\n", "x.go")) != 1 {
		t.Error("the check does not bite")
	}
}
