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
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if reachesWithoutGo(path) {
			t.Errorf("%s is not Go: assembly and objects can write to any variable of another package", rel)
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if usesLinkname(string(src)) {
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

// usesLinkname says that a line of a Go file is a go:linkname directive; the compiler
// takes one on the first line too, before the package clause.
func usesLinkname(src string) bool {
	return strings.Contains("\n"+src, "\n//go:linkname ")
}

// reachesWithoutGo says that the go tool links a file of this name that is not Go.
func reachesWithoutGo(path string) bool {
	return slices.Contains([]string{".s", ".S", ".sx", ".syso", ".c", ".cc", ".cpp", ".cxx", ".m", ".f", ".F", ".for", ".f90", ".swig", ".swigcxx"}, filepath.Ext(path))
}

// Both doors that the first form of the scan left open, each of which lowered the
// floor of a built program (review round six, X7).
//
// spec: SPO-Xunlock-INV-980
func TestReviewTheScanForOtherDoorsToTheFloor(t *testing.T) {
	const directive = "//go:linkname f example.org/seal.kdfFloor\n"
	for src, want := range map[string]bool{
		directive + "package evil\n":                     true,
		"package evil\n\n" + directive + "var f int\n":   true,
		"package good\n\n// it uses //go:linkname f g\n": false,
	} {
		if got := usesLinkname(src); got != want {
			t.Errorf("%q: %v", src, got)
		}
	}
	for path, want := range map[string]bool{"a/evil_amd64.s": true, "a/evil.syso": true, "a/good.go": false, "a/good.sql": false} {
		if got := reachesWithoutGo(path); got != want {
			t.Errorf("%s: %v", path, got)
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
			// a package in testdata can be imported, and the scan above does not read it
			if tags == "plainlayout" && d == module+"/test/plainstore" {
				continue // the store of that test-only build
			}
			if strings.HasPrefix(d, module+"/test/") || strings.HasPrefix(d, module+"/") && strings.Contains(d+"/", "/testdata/") {
				t.Errorf("tags %.20q: a program links %s", tags, d)
			}
		}
	}
}
