package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// test/cheapkdf and test/cheapkdf/floor take the cost out of the key derivation
// of the binary that imports them, below what the released program accepts. Only
// a _test.go file may import them (and the first the second), so no build of a
// program contains them, and no other file that is not a test reaches into a
// package with go:linkname, which would be the same thing by another door.
//
// spec: SPO-Xunlock-INV-006, SPO-Xunlock-INV-980
func TestOnlyTestsUseCheapKeyDerivation(t *testing.T) {
	const cheapPkg = module + "/test/cheapkdf"
	const floorPkg = cheapPkg + "/floor"
	const own, ownFloor = "test/cheapkdf/cheapkdf.go", "test/cheapkdf/floor/floor.go"
	root := moduleDir(t)
	fset := token.NewFileSet()
	saw := map[string]bool{}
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
			if rel == own || rel == ownFloor {
				saw[rel] = true
			} else {
				t.Errorf("%s uses go:linkname: only %s and %s may", rel, own, ownFloor)
			}
		}
		f, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			return nil
		}
		for _, imp := range f.Imports {
			switch got := strings.Trim(imp.Path.Value, `"`); {
			case got == cheapPkg, got == floorPkg && rel != own:
				t.Errorf("%s imports %s: only tests may", rel, got)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{own, ownFloor} {
		if !saw[f] {
			t.Errorf("the scan did not see the go:linkname of %s", f)
		}
	}
}

// The same from the other side, by the go tool: with no tags, with the tags of the
// release and with the plain layout, no program links a package that weakens the key
// derivation, nor any other package of the test tree that could.
//
// spec: SPO-Xunlock-INV-980
func TestNoProgramLinksTheCheapKeyDerivation(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is absent")
	}
	for _, tags := range []string{"", releaseTags(t), "plainlayout"} {
		out, err := exec.Command("go", "list", "-deps", "-test=false", "-tags", tags, module+"/cmd/...").Output()
		if err != nil {
			t.Fatalf("go list failed, so the rule cannot be checked: %v", err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, module+"/internal/platform/seal") {
			t.Fatalf("tags %.20q: the list does not reach the seal package, so it proves nothing", tags)
		}
		for _, d := range deps {
			if strings.HasPrefix(d, module+"/test/cheapkdf") {
				t.Errorf("tags %.20q: a program links %s", tags, d)
			}
		}
	}
}
