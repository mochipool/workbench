package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// test/cheapkdf weakens the key derivation of the binary that imports it, down
// to the accepted minimum. Only a _test.go file may import it, so no build of a
// program contains it, and no other file that is not a test reaches into a
// package with go:linkname, which would be the same thing by another door.
//
// spec: SPO-Xunlock-INV-006
func TestOnlyTestsUseCheapKeyDerivation(t *testing.T) {
	const cheapPkg = module + "/test/cheapkdf"
	const own = "test/cheapkdf/cheapkdf.go"
	root := moduleDir(t)
	fset := token.NewFileSet()
	sawOwn := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || strings.HasPrefix(n, ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(src), "\n//go:linkname ") {
			if rel == own {
				sawOwn = true
			} else {
				t.Errorf("%s uses go:linkname: only %s may", rel, own)
			}
		}
		f, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			return nil
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == cheapPkg {
				t.Errorf("%s imports %s: only tests may", rel, cheapPkg)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawOwn {
		t.Errorf("the scan did not see the go:linkname of %s", own)
	}
}
