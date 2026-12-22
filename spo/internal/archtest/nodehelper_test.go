package archtest

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The node-delivery exception (ADR 0011 decisions 1 and 2, amendment "One
// binary"). The one writer of a signing key in clear, adapters/nodefiles, belongs
// to the block producer's start-up helper, the package cmd/spo/nodekeys, which
// cannot open a workspace. The binary links both, so what a second program gave
// is held here by three rules about packages: nothing but the helper imports the
// writer; nothing but main imports the helper, and main calls it before anything
// else; the helper imports nothing that opens a workspace.

const (
	nodefilesPkg = module + "/internal/adapters/nodefiles"
	helperPkg    = module + "/cmd/spo/nodekeys"
)

// closureOf lists the import paths a build of the packages contains, with the tags given.
func closureOf(t *testing.T, tags string, pkgs ...string) map[string]bool {
	t.Helper()
	return closureOn(t, "", tags, pkgs...)
}

// closureOn is closureOf for a build for the operating system goos (this one's
// when it is empty).
func closureOn(t *testing.T, goos, tags string, pkgs ...string) map[string]bool {
	t.Helper()
	args := []string{"list", "-deps", "-test=false", "-json=ImportPath"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	cmd := exec.Command("go", append(args, pkgs...)...)
	if goos != "" {
		cmd.Env = append(os.Environ(), "GOOS="+goos)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed, so the rule cannot be checked (this is a failure, not a skip): %v", err)
	}
	set := map[string]bool{}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var p depPkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		set[p.ImportPath] = true
	}
	return set
}

func nonTestGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// writerImportViolation reports a non-test file that may not import imp: the
// writer is for the helper's package, and the helper is for main.go of cmd/spo.
func writerImportViolation(rel, imp string) string {
	switch {
	case imp == nodefilesPkg && !(strings.HasPrefix(rel, "cmd/spo/nodekeys/") && strings.Count(rel, "/") == 3):
		return rel + " imports " + imp + ": the writer of a key in clear is for the start-up helper, which cannot open a workspace"
	case (imp == helperPkg || strings.HasPrefix(imp, helperPkg+"/")) && rel != "cmd/spo/main.go":
		return rel + " imports " + imp + ": only cmd/spo/main.go may, to give it the process"
	}
	return ""
}

// The writer is imported by the helper's package alone, and that package by the
// main file alone, over every non-test file whatever its build constraints. So the
// command tree, with every package it is made of, holds no writer: checked again
// from the closure of everything cmd/spo imports beside the helper, in the release
// and the plainlayout build. No file reaches past the imports with go:linkname.
//
// spec: SPO-Xcustody-INV-620
func TestOnlyTheStartUpHelperImportsThePlaintextWriter(t *testing.T) {
	for rel, imp := range map[string]string{
		"internal/adapters/cli/a.go": nodefilesPkg, "cmd/spo/main.go": nodefilesPkg, "cmd/spo/party.go": helperPkg,
		"cmd/spo/nodekeys/sub/a.go": nodefilesPkg, "internal/adapters/tui/a.go": helperPkg, "cmd/other/main.go": helperPkg,
	} {
		if writerImportViolation(rel, imp) == "" {
			t.Errorf("the bite check: %s importing %s passes", rel, imp)
		}
	}
	root := moduleDir(t)
	fset := token.NewFileSet()
	writer, helper := 0, 0
	for _, path := range nonTestGoFiles(t, root) {
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			continue
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if v := writerImportViolation(rel, p); v != "" {
				t.Error(v)
			}
			switch p {
			case nodefilesPkg:
				writer++
			case helperPkg:
				helper++
			}
		}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				// spo/test/ is in no release build (objstore_test.go)
				if strings.HasPrefix(c.Text, "//go:linkname") && !strings.HasPrefix(rel, "test/") {
					t.Errorf("%s: go:linkname reaches a function without importing its package, which the rules here cannot see", fset.Position(c.Pos()))
				}
			}
		}
	}
	if writer == 0 || helper != 1 {
		t.Errorf("the writer has %d importers and the helper %d: the check above proves nothing", writer, helper)
	}
	for _, tags := range []string{"", "plainlayout"} {
		var rest []string
		for _, imp := range directImports(t, tags, cmdPkg) {
			if strings.HasPrefix(imp, module+"/") && imp != helperPkg {
				rest = append(rest, imp)
			}
		}
		got := closureOf(t, tags, rest...)
		if !got[module+"/internal/adapters/cli"] || !got[module+"/internal/adapters/tui"] || !got[module+"/internal/adapters/sqlitestore"] {
			t.Errorf("tags %q: the closure of the command tree lacks its own packages", tags)
		}
		for _, p := range []string{nodefilesPkg, helperPkg} {
			if got[p] {
				t.Errorf("the command tree (tags %q) contains %s", tags, p)
			}
		}
	}
	if !closureOf(t, "", helperPkg)[nodefilesPkg] {
		t.Error("the start-up helper no longer contains the writer: the check above proves nothing")
	}
}

func directImports(t *testing.T, tags, pkg string) []string {
	t.Helper()
	out, err := exec.Command("go", "list", "-tags", tags, "-f", `{{join .Imports "\n"}}`, pkg).Output()
	if err != nil {
		t.Fatalf("go list failed, so the rule cannot be checked (this is a failure, not a skip): %v", err)
	}
	return strings.Fields(string(out))
}

// dispatchViolations checks the files of package main of cmd/spo: func main is
// exactly "if code, mine := nodekeys.Main(os.Args[1:]); mine { os.Exit(code) }"
// and then the command tree, nothing else names the helper's package, and the
// files start nothing of their own before main that reads the arguments.
func dispatchViolations(files map[string]string) (out []string) {
	const want = `{
	if code, mine := nodekeys.Main(os.Args[1:]); mine {
		os.Exit(code)
	}
	os.Exit(run())
}`
	uses, mains := 0, 0
	for name, src := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			return []string{err.Error()}
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == helperPkg && imp.Name != nil {
				out = append(out, name+" renames the import of the helper")
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "nodekeys" {
					uses++
				}
			}
			return true
		})
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "main" {
				continue
			}
			mains++
			var b strings.Builder
			if err := printer.Fprint(&b, fset, fn.Body); err != nil {
				return []string{err.Error()}
			}
			if b.String() != want {
				out = append(out, name+": func main is not the pinned one, which gives the process to the helper first:\n"+b.String())
			}
		}
	}
	if mains != 1 {
		out = append(out, fmt.Sprintf("%d func main, want 1", mains))
	}
	if uses != 1 {
		out = append(out, fmt.Sprintf("the helper's package is named %d times, want once, in func main", uses))
	}
	return out
}

// The helper is run by the first statement of main, before the process has done
// anything, and by nothing else. It offers one function, and takes the arguments
// only through it.
//
// spec: SPO-Xcustody-INV-621
func TestMainGivesTheProcessToTheHelperFirst(t *testing.T) {
	root := moduleDir(t)
	files := map[string]string{}
	paths, _ := filepath.Glob(filepath.Join(root, "cmd/spo/*.go"))
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") || filepath.Base(p) == "unsupported.go" { // the stub of other platforms is the whole program there
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(p)] = string(b)
	}
	for _, v := range dispatchViolations(files) {
		t.Error(v)
	}
	main := files["main.go"]
	const first = "\tif code, mine := nodekeys.Main(os.Args[1:]); mine {"
	for what, bad := range map[string]string{
		"a statement before it": strings.Replace(main, first, "\tloadConfig()\n"+first, 1),
		"a second use":          main + "\nfunc other() { nodekeys.Main(nil) }\n",
		"a use as a value":      main + "\nvar other = nodekeys.Main\n",
	} {
		if v := dispatchViolations(map[string]string{"main.go": bad}); len(v) != 1 {
			t.Errorf("the bite check: %s gives %v", what, v)
		}
	}

	var exported []string
	for _, path := range nonTestGoFiles(t, filepath.Join(root, "cmd/spo/nodekeys")) {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() || d.Name.Name == "init" {
					exported = append(exported, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							exported = append(exported, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() || d.Tok == token.VAR {
								exported = append(exported, n.Name)
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(exported)
	if got := strings.Join(exported, " "); got != "Command Main" {
		t.Errorf("the helper's package offers %q, want the word and one function", got)
	}
}

// The start-up helper cannot open a workspace: of this module its import closure
// holds the domain (but for the parts that know a workspace) and the few packages
// named here, not even the ports of the workspace's records. No store, no slot or key-wrapping code, no factor
// source, no configuration, no use case, no command tree, and no HTTP client and no
// way to start a program either.
//
// spec: SPO-Xcustody-INV-007
func TestStartUpHelperCannotOpenAWorkspace(t *testing.T) {
	const domain = module + "/internal/domain/"
	allowed := map[string]bool{
		helperPkg: true, nodefilesPkg: true,
		module + "/internal/adapters/nodeage":        true,
		module + "/internal/adapters/native/hotkeys": true, // never adapters/native itself
		module + "/internal/platform/secret":         true,
		module + "/internal/ports/nodeport":          true,
	}
	forbiddenDomain := []string{"unlock", "wsstate", "layout", "checkpoint"}
	forbiddenOther := []string{"modernc.org/sqlite", "golang.org/x/crypto/argon2", "net/http", "os/exec", "plugin",
		"github.com/spf13/cobra", "github.com/tailscale/tailcat", "tailscale.com"}
	violation := func(p string) bool {
		for _, f := range forbiddenOther {
			if p == f || strings.HasPrefix(p, f+"/") {
				return true
			}
		}
		if d, ok := strings.CutPrefix(p, domain); ok {
			top, _, _ := strings.Cut(d, "/")
			return slices.Contains(forbiddenDomain, top)
		}
		return strings.HasPrefix(p, module+"/") && !allowed[p]
	}
	for _, p := range []string{
		module + "/internal/adapters/sqlitestore", module + "/internal/platform/seal", module + "/internal/adapters/native",
		module + "/internal/adapters/cli", module + "/internal/adapters/config", module + "/internal/adapters/objstate",
		module + "/internal/app/nodekeys", module + "/internal/domain/unlock", module + "/internal/ports", module + "/internal/ports/labels", module + "/internal/ports/keyport", "modernc.org/sqlite/lib",
	} {
		if !violation(p) {
			t.Errorf("the bite check: %s passes", p)
		}
	}
	// The helper writes keys on Linux only (elsewhere it refuses), so the build
	// for Linux is the one that is listed, on every machine the test runs on;
	// this machine's own build is held to the same rule.
	got := closureOn(t, "linux", "", helperPkg)
	for _, set := range []map[string]bool{got, closureOf(t, "", helperPkg)} {
		for p := range set {
			if violation(p) {
				t.Errorf("the start-up helper contains %s: it must not be able to open a workspace", p)
			}
		}
	}
	for p := range allowed {
		if !got[p] {
			t.Errorf("the start-up helper no longer contains %s: take it off the list, or the check above proves nothing", p)
		}
	}
	if len(got) < 20 {
		t.Errorf("the helper's closure looks wrong (%d packages)", len(got))
	}
}

// No package of this module that the helper contains reads the environment or the
// standard input, but the helper's own, which takes one variable and drops the rest.
//
// spec: SPO-Xcustody-SEC-622
func TestStartUpHelperReadsOneVariable(t *testing.T) {
	root := moduleDir(t)
	var reads []string
	for p := range closureOf(t, "", helperPkg) {
		rel, ok := strings.CutPrefix(p, module+"/")
		if !ok {
			continue
		}
		paths, _ := filepath.Glob(filepath.Join(root, rel, "*.go"))
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "Getenv", "LookupEnv", "Environ", "ExpandEnv", "Stdin":
					reads = append(reads, rel+" "+sel.Sel.Name)
				}
				return true
			})
		}
	}
	if len(reads) != 1 || reads[0] != "cmd/spo/nodekeys Getenv" {
		t.Errorf("the helper reads its surroundings in %q, want one Getenv in its own package", reads)
	}
}

// The table of kinds is pinned: the three envelope types and file names, and no
// other entry. A change here is a change of what the plaintext writer accepts
// and needs the review that ADR 0011 requires.
//
// spec: SPO-Xcustody-INV-008
func TestHotKindTableIsPinned(t *testing.T) {
	root := moduleDir(t)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, "internal/domain/pool/hot.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "hotSpecs" || len(vs.Values) != 1 {
			return true
		}
		cl, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, e := range cl.Elts {
			kv := e.(*ast.KeyValueExpr)
			spec := kv.Value.(*ast.CompositeLit)
			var parts []string
			for _, el := range spec.Elts {
				if bl, ok := el.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					parts = append(parts, bl.Value)
				}
			}
			got = append(got, kv.Key.(*ast.Ident).Name+" "+strings.Join(parts, " "))
		}
		return false
	})
	sort.Strings(got)
	want := []string{
		`HotKES "kes.skey" "KesSigningKey_ed25519_kes_2^6"`,
		`HotOpCert "node.cert" "NodeOperationalCertificate"`,
		`HotVRF "vrf.skey" "VrfSigningKey_PraosVRF"`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the table of hot kinds changed:\n got %q\nwant %q", got, want)
	}
}

var (
	creatingFlag = []string{"O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND", "O_TMPFILE"}
	openFuncs    = map[string]bool{"Open": true, "Openat": true, "Openat2": true, "Creat": true}
	osCreators   = map[string]bool{"Create": true, "OpenFile": true, "WriteFile": true, "Mkdir": true, "MkdirAll": true, "MkdirTemp": true,
		"CreateTemp": true, "Rename": true, "Link": true, "Symlink": true, "Truncate": true, "Mknod": true}
	unixCreators = map[string]bool{"Creat": true, "Mkdir": true, "Mkdirat": true, "Mknod": true, "Mknodat": true, "Symlink": true,
		"Symlinkat": true, "Link": true, "Linkat": true, "Rename": true, "Renameat": true, "Renameat2": true, "Truncate": true, "Ftruncate": true}
)

// creationCalls returns, for one source, the calls that create a file or could
// write through an alias of the os, syscall, x/sys/unix or io/ioutil packages:
// every call is found by the import path its qualifier resolves to, whatever the
// import is named, and a dot import is itself a finding.
func creationCalls(fset *token.FileSet, name string, src any) (creating []string, other []string, err error) {
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, nil, err
	}
	alias := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		switch p {
		case "os", "syscall", "golang.org/x/sys/unix", "io/ioutil":
		default:
			continue
		}
		local := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "." {
			other = append(other, fset.Position(imp.Pos()).String()+": dot import of "+p)
			continue
		}
		alias[local] = p
	}
	src2 := func(n ast.Node) string {
		var sb strings.Builder
		ast.Inspect(n, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.Ident:
				sb.WriteString(v.Name + " ")
			}
			return true
		})
		return sb.String()
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		q, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		path, ok := alias[q.Name]
		if !ok {
			return true
		}
		pos := fset.Position(call.Pos()).String()
		fn := sel.Sel.Name
		switch {
		case path == "os" && osCreators[fn], path == "io/ioutil" && (fn == "WriteFile" || fn == "TempFile" || fn == "TempDir"):
			other = append(other, pos+": "+path+"."+fn)
		case (path == "syscall" || path == "golang.org/x/sys/unix") && unixCreators[fn]:
			other = append(other, pos+": "+path+"."+fn)
		case (path == "syscall" || path == "golang.org/x/sys/unix") && openFuncs[fn]:
			text := src2(call)
			for _, fl := range creatingFlag {
				if strings.Contains(text, fl) || fn == "Creat" {
					creating = append(creating, pos+": "+text)
					break
				}
			}
		}
		return true
	})
	return creating, other, nil
}

// The plaintext writer creates a file in one place only: one openat with
// O_CREAT|O_EXCL|O_NOFOLLOW. Any other creating call, through any import alias
// of os, syscall or x/sys/unix, is refused, so a second way to write a file
// cannot be added unseen.
//
// spec: SPO-Xcustody-INV-008
func TestPlaintextWriterCreatesFilesInOnePlace(t *testing.T) {
	root := moduleDir(t)
	fset := token.NewFileSet()
	var creating, other []string
	for _, path := range nonTestGoFiles(t, filepath.Join(root, "internal/adapters/nodefiles")) {
		c, o, err := creationCalls(fset, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		creating, other = append(creating, c...), append(other, o...)
	}
	for _, o := range other {
		t.Errorf("a file-creating call in the plaintext writer: %s", o)
	}
	if len(creating) != 1 {
		t.Fatalf("want exactly one creating open call, have %d: %q", len(creating), creating)
	}
	for _, need := range []string{"Openat", "O_CREAT", "O_EXCL", "O_NOFOLLOW"} {
		if !strings.Contains(creating[0], need) {
			t.Errorf("the creating call lacks %s: %s", need, creating[0])
		}
	}
}

func TestCreationCheckerSeesAliases(t *testing.T) {
	src := `package x
import (
	osx "os"
	sc "syscall"
	u "golang.org/x/sys/unix"
	"io/ioutil"
)
func f() {
	osx.WriteFile("a", nil, 0)
	osx.OpenFile("a", 0, 0)
	sc.Open("a", sc.O_CREAT|sc.O_WRONLY, 0)
	u.Openat(1, "a", u.O_RDWR, 0)
	u.Creat("a", 0)
	ioutil.WriteFile("a", nil, 0)
	u.Mkdirat(1, "a", 0)
	u.Open("a", u.O_RDONLY, 0)
}`
	c, o, err := creationCalls(token.NewFileSet(), "x.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 2 || len(o) != 5 {
		t.Errorf("creating %d (want 2), other %d (want 5): %q %q", len(c), len(o), c, o)
	}
	_, o, _ = creationCalls(token.NewFileSet(), "y.go", "package y\nimport . \"os\"\nfunc g() { WriteFile(\"a\", nil, 0) }")
	if len(o) != 1 {
		t.Errorf("a dot import was not reported: %q", o)
	}
}
