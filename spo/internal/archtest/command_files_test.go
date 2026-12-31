package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"
)

func parsed(t *testing.T, src string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+src, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// selected is the name after the last dot of a call, "" for another node.
func selected(x ast.Node) (on ast.Expr, name string) {
	if c, ok := x.(*ast.CallExpr); ok {
		if s, ok := c.Fun.(*ast.SelectorExpr); ok {
			return s.X, s.Sel.Name
		}
	}
	return nil, ""
}

// cliRemovals is how often a command file removes or renames a file itself. None of
// them is a file of the workspace directory that init makes: Custody decides about
// those (custody.Create), and adapters/initfiles has their paths.
var cliRemovals = map[string]int{
	"internal/adapters/cli/assetmeta.go":         2, // the file it was writing
	"internal/adapters/cli/layoutopen.go":        2, // the private directories of layouts that were opened
	"internal/adapters/cli/movestate.go":         3, // the record of a move that was cut short
	"internal/adapters/cli/nodeexport.go":        3, // the files of an export, written beside and renamed
	"internal/adapters/cli/opcert.go":            1, // the certificate file of a command that failed
	"internal/adapters/cli/party_signer.go":      1, // a private directory
	"internal/adapters/cli/poll.go":              1, // the metadata file it was writing
	"internal/adapters/cli/poolwitness.go":       2, // the transfer file, written beside and renamed
	"internal/adapters/cli/state.go":             2, // the copy a move sends, and the record of the move
	"internal/adapters/cli/store_layout_read.go": 1, // a private directory
	"internal/adapters/cli/workspace.go":         2, // clear-text sources the operator confirms, an empty directory
}

func removals(f *ast.File) (n int) {
	ast.Inspect(f, func(x ast.Node) bool {
		if on, name := selected(x); name == "Remove" || name == "RemoveAll" || name == "Rename" {
			if id, ok := on.(*ast.Ident); ok && id.Name == "os" {
				n++
			}
		}
		return true
	})
	return n
}

// workspaceNames are the names of the files that init makes, and what the sealed store
// puts behind the name of its own.
var workspaceNames = []string{"workspace.spo", "workspace.spo.init-pending", "config.toml", ".head", ".head.lock", "-wal", "-shm", "-journal"}

func workspaceNamesIn(f *ast.File) (out []string) {
	ast.Inspect(f, func(x ast.Node) bool {
		if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
			if s, err := strconv.Unquote(l.Value); err == nil && slices.Contains(workspaceNames, s) {
				out = append(out, s)
			}
		}
		return true
	})
	return out
}

func TestNoCommandRemovesAWorkspaceItself(t *testing.T) {
	got := map[string]int{}
	eachFile(t, []string{"internal/adapters/cli"}, func(rel string, f *ast.File, _ *token.FileSet) {
		if n := removals(f); n > 0 {
			got[rel] = n
		}
		for _, n := range workspaceNamesIn(f) {
			t.Errorf("%s names the file %q: ports/custodyport has the names, and adapters/initfiles the paths", rel, n)
		}
	})
	ratchet(t, "removals of a file", got, cliRemovals)
	f := parsed(t, "func f() { os.Remove(a + \"-wal\"); defer os.RemoveAll(b); os.Rename(a, b); files.Remove(c); g(\"config.toml\", \"see config.toml\") }\n")
	if n, names := removals(f), workspaceNamesIn(f); n != 3 || len(names) != 2 {
		t.Errorf("the check does not bite: %d %q", n, names)
	}
}

// factorCalls are the operations on a sealed file through factors; each has a sibling
// that takes a passphrase.
var factorCalls = []string{"OpenFactors", "VerifyFileFactors", "RestoreFactors"}

// chosen are the ways to know which of the two it is: custody.Choice, or the session
// that is open already.
var chosen = []string{"ForFile", "ForBackup", "ForLayout", "factorSession"}

// ownChoices are the places that choose between passphrase and factors by themselves: a
// function that uses factors without having asked, and a look at the slot kind or the
// policy that decides it.
func ownChoices(f *ast.File) (out []string) {
	is := func(e ast.Expr, want ...string) bool {
		l, ok := e.(*ast.BasicLit)
		if !ok {
			return false
		}
		s, _ := strconv.Unquote(l.Value)
		return slices.Contains(want, s)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		uses, asked := false, false
		ast.Inspect(fn, func(x ast.Node) bool {
			if _, name := selected(x); slices.Contains(factorCalls, name) {
				uses = true
			}
			switch x := x.(type) {
			case *ast.SelectorExpr:
				asked = asked || slices.Contains(chosen, x.Sel.Name)
			case *ast.BinaryExpr:
				if s, ok := x.X.(*ast.SelectorExpr); ok && x.Op == token.EQL && s.Sel.Name == "Kind" && is(x.Y, "passphrase") {
					out = append(out, fn.Name.Name+" looks for a passphrase slot")
				}
				l, lok := x.X.(*ast.BinaryExpr)
				r, rok := x.Y.(*ast.BinaryExpr)
				if x.Op == token.LOR && lok && rok && l.Op == token.EQL && r.Op == token.EQL && is(l.Y, "hardware", "strict") && is(r.Y, "hardware", "strict") {
					out = append(out, fn.Name.Name+" decides from the policy")
				}
			}
			return true
		})
		if uses && !asked {
			out = append(out, fn.Name.Name+" uses factors without asking")
		}
	}
	return out
}

func TestOnlyCustodyChoosesBetweenPassphraseAndFactors(t *testing.T) {
	made := 0
	eachFile(t, []string{"internal/adapters/cli", "internal/adapters/tui"}, func(rel string, f *ast.File, _ *token.FileSet) {
		for _, c := range ownChoices(f) {
			t.Errorf("%s: %s: ask custody.Choice", rel, c)
		}
		ast.Inspect(f, func(x ast.Node) bool {
			if l, ok := x.(*ast.CompositeLit); ok {
				if s, ok := l.Type.(*ast.SelectorExpr); ok && s.Sel.Name == "Choice" {
					if p, ok := s.X.(*ast.Ident); ok && p.Name == "appcustody" {
						made++
					}
				}
			}
			return true
		})
	})
	if made != 1 {
		t.Errorf("custody.Choice is made in %d places of the commands, want one (app.choice)", made)
	}
	f := parsed(t, `func own() { o.OpenFactors(p, in, x) }
func asks() { if by, _ := c.ForFile(p); by { o.VerifyFileFactors(p, in, false) } }
func slot() { if s.Kind == "passphrase" {} }
func policy() { by := p == "hardware" || p == "strict"; _ = by }
func other() { if p == "strict" || (p == "hardware" && d == "") {} }
`)
	if c := ownChoices(f); len(c) != 3 {
		t.Errorf("the check does not bite: %q", c)
	}
}

// credentialFuncs are the fields of cli.Deps that are a function and take or give a
// credential. Such a function is an operation of a context, so it is a port with a use
// case before it.
func credentialFuncs(f *ast.File) (out []string) {
	ast.Inspect(f, func(x ast.Node) bool {
		d, ok := x.(*ast.TypeSpec)
		if !ok || d.Name.Name != "Deps" {
			return true
		}
		s, ok := d.Type.(*ast.StructType)
		if !ok {
			return true
		}
		for _, field := range s.Fields.List {
			fn, ok := field.Type.(*ast.FuncType)
			if !ok {
				continue
			}
			secret := false
			ast.Inspect(fn, func(y ast.Node) bool {
				id, ok := y.(*ast.Ident)
				secret = secret || ok && slices.Contains([]string{"Buffer", "Secret", "FactorOpen"}, id.Name)
				return true
			})
			if secret {
				out = append(out, field.Names[0].Name)
			}
		}
		return false
	})
	return out
}

func TestNoFieldOfTheCommandsIsAnOperationWithACredential(t *testing.T) {
	eachFile(t, []string{"internal/adapters/cli"}, func(rel string, f *ast.File, _ *token.FileSet) {
		for _, n := range credentialFuncs(f) {
			t.Errorf("%s: Deps.%s takes or gives a credential: make it a port of its context, with a use case before it", rel, n)
		}
	})
	f := parsed(t, "type Deps struct { Export func(p *secret.Buffer) error; Open func(f *FactorOpen); Source layoutport.WorkspaceTaker; Sink func(url string) error }\n")
	if n := credentialFuncs(f); len(n) != 2 {
		t.Errorf("the check does not bite: %q", n)
	}
}

// settingsWrites is how often a command writes config.toml back whole. Naming and ordering
// the providers is not among them: that is app/providerkey over ports/providerport.
var settingsWrites = map[string]int{
	"internal/adapters/cli/app.go":       1, // saveConfig, which refuses an untrusted file
	"internal/adapters/cli/movestate.go": 1, // the location, when a move ends
	"internal/adapters/cli/provider.go":  1, // mode set
	"internal/adapters/cli/state.go":     1, // the location, when one is attached
}

func settingsWritten(f *ast.File) (n int) {
	ast.Inspect(f, func(x ast.Node) bool {
		on, name := selected(x)
		if s, ok := on.(*ast.SelectorExpr); name == "saveConfig" || name == "Save" && ok && s.Sel.Name == "Config" {
			n++
		}
		return true
	})
	return n
}

func TestTheProviderSettingsAreWrittenThroughTheirPort(t *testing.T) {
	got := map[string]int{}
	eachFile(t, []string{"internal/adapters/cli"}, func(rel string, f *ast.File, _ *token.FileSet) {
		if n := settingsWritten(f); n > 0 {
			got[rel] = n
		}
	})
	ratchet(t, "writes of config.toml", got, settingsWrites)
	if n := settingsWritten(parsed(t, "func f() { a.saveConfig(c); a.d.Config.Save(w, c); x.Save(c); a.d.Config.Load(w) }\n")); n != 2 {
		t.Errorf("the check does not bite: %d", n)
	}
}
