package tui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
)

// handlerContexts are the contexts whose help documents the keys a handler
// takes. A function that matches a key against a binding must be here.
var handlerContexts = map[string][]keyCtx{
	"key":              {ctxGlobal},
	"menuKey":          {ctxMenu, ctxGlobal},
	"helpKey":          {ctxHelp},
	"paletteKey":       {ctxPalette},
	"formKey":          {ctxForm},
	"handleKey":        {ctxForm},
	"runKey":           {ctxRunning, ctxDone, ctxGlobal, ctxFlow},
	"scrollKey":        {ctxRunning, ctxDone},
	"promptKey":        {ctxPrompt},
	"deskKey":          {ctxGlobal},
	"askKey":           {ctxAsk},
	"listKey":          {ctxInbox, ctxOutbox, ctxPeers},
	"lineKey":          {ctxInbox, ctxOutbox, ctxPeers},
	"decideKey":        {ctxDone},
	"activityKey":      {ctxActivity, ctxActivityPrompt, ctxEditing},
	"threadKey":        {ctxThread},
	"unlockKey":        {ctxUnlock},
	"nextKey":          {ctxNext},
	"flowKey":          {ctxFlow, ctxGlobal},
	"flowPromptKey":    {ctxPrompt},
	"cardKey":          {ctxCard},
	"pickerKey":        {ctxPicker},
	"lockKey":          {ctxLock},
	"importFoldersKey": {ctxImportFolders},
	"importSelectKey":  {ctxImportSelect},
	"importSummaryKey": {ctxImportSummary},
	"handle":           {ctxEditing}, // lineInput and maskedInput
	"isAny":            nil,          // the matcher itself (keymap.go)
}

// bindingsUsed are the bindings each function of the files matches keys
// against, by their names in km ("Menu.Up"): k.is(km.Menu.Up), or through a
// local name for a group (mn := km.Menu; k.is(mn.Up)).
func bindingsUsed(fset *token.FileSet, files []*ast.File) map[string][]string {
	out := map[string][]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			alias := map[string]string{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, rhs := range as.Rhs {
					if u, ok := rhs.(*ast.UnaryExpr); ok {
						rhs = u.X
					}
					if sel, ok := rhs.(*ast.SelectorExpr); ok && isIdent(sel.X, "km") && i < len(as.Lhs) {
						if id, ok := as.Lhs[i].(*ast.Ident); ok {
							alias[id.Name] = sel.Sel.Name
						}
					}
				}
				return true
			})
			matches := false
			var used []string
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || (sel.Sel.Name != "is" && sel.Sel.Name != "isAny") {
					return true
				}
				matches = true
				for _, a := range call.Args {
					ast.Inspect(a, func(n ast.Node) bool {
						if name := bindingName(n, alias); name != "" {
							used = append(used, name)
							return false
						}
						return true
					})
				}
				return true
			})
			// the bindings a handler names in a list (lists := []key.Binding{...})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				cl, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				if at, ok := cl.Type.(*ast.ArrayType); !ok || !isSel(at.Elt, "key", "Binding") {
					return true
				}
				for _, e := range cl.Elts {
					if name := bindingName(e, alias); name != "" {
						used = append(used, name)
					}
				}
				return true
			})
			if matches {
				out[fn.Name.Name] = append(out[fn.Name.Name], used...)
			}
		}
	}
	return out
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }

func isSel(e ast.Expr, x, sel string) bool {
	s, ok := e.(*ast.SelectorExpr)
	return ok && isIdent(s.X, x) && s.Sel.Name == sel
}

// bindingName is "Group.Binding" for km.Group.Binding or alias.Binding.
func bindingName(n ast.Node, alias map[string]string) string {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	switch x := sel.X.(type) {
	case *ast.SelectorExpr:
		if isIdent(x.X, "km") {
			return x.Sel.Name + "." + sel.Sel.Name
		}
	case *ast.Ident:
		if g, ok := alias[x.Name]; ok {
			return g + "." + sel.Sel.Name
		}
	}
	return ""
}

// literalKeys are the places where a key is compared with a literal rather than
// matched against a binding: what the help cannot know of.
func literalKeys(fset *token.FileSet, files []*ast.File) []string {
	var out []string
	keyField := func(e ast.Expr) bool {
		s, ok := e.(*ast.SelectorExpr)
		return ok && (s.Sel.Name == "name" || s.Sel.Name == "text") && isIdent(s.X, "k")
	}
	nonEmpty := func(e ast.Expr) bool {
		l, ok := e.(*ast.BasicLit)
		return ok && l.Kind == token.STRING && l.Value != `""`
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BinaryExpr:
				if (keyField(n.X) && nonEmpty(n.Y)) || (keyField(n.Y) && nonEmpty(n.X)) {
					out = append(out, fset.Position(n.Pos()).String())
				}
			case *ast.SwitchStmt:
				if n.Tag != nil && keyField(n.Tag) {
					out = append(out, fset.Position(n.Pos()).String())
				}
			case *ast.CallExpr:
				// strings.Contains("qnehor?12345", k.text) and the like
				if s, ok := n.Fun.(*ast.SelectorExpr); ok && isIdent(s.X, "strings") {
					for _, a := range n.Args {
						if keyField(a) {
							out = append(out, fset.Position(n.Pos()).String())
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// helpHas reports whether the help of one of the contexts lists a binding the
// same as b (the same keys, the same words).
func helpHas(ctxs []keyCtx, b key.Binding) bool {
	for _, c := range ctxs {
		for _, it := range helpOf(c).items {
			for _, x := range it.keys {
				if reflect.DeepEqual(x.Keys(), b.Keys()) && x.Help() == b.Help() {
					return true
				}
			}
		}
	}
	return false
}

// kmBinding is the binding of km by its name ("Menu.Up").
func kmBinding(name string) (key.Binding, bool) {
	g, b, _ := strings.Cut(name, ".")
	v := reflect.ValueOf(km).FieldByName(g)
	if !v.IsValid() {
		return key.Binding{}, false
	}
	f := v.FieldByName(b)
	if !f.IsValid() {
		return key.Binding{}, false
	}
	kb, ok := f.Interface().(key.Binding)
	return kb, ok
}

// missingHelp is what the handlers match that the help of their contexts does
// not list, and the handlers that have no contexts.
func missingHelp(used map[string][]string, ctxs map[string][]keyCtx) []string {
	var out []string
	for fn, names := range used {
		cs, ok := ctxs[fn]
		if !ok {
			out = append(out, fn+" matches keys and has no context in handlerContexts")
			continue
		}
		for _, n := range names {
			b, ok := kmBinding(n)
			switch {
			case !ok:
				out = append(out, fn+": km."+n+" is not a binding")
			case !helpHas(cs, b):
				out = append(out, fn+" takes km."+n+" ("+strings.Join(b.Keys(), ",")+"), which the help of its screen does not list")
			}
		}
	}
	sort.Strings(out)
	return out
}

func parsePackage(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		src, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, n, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return fset, files
}

// Every key a screen takes is in the help of that screen, and every binding is
// in some help: the keys are defined once (keymap.go), handled and drawn from the
// same bindings.
//
// spec: SPO-Xmail-IF-702
func TestEveryKeyHandledIsInTheHelp(t *testing.T) {
	fset, files := parsePackage(t)
	used := bindingsUsed(fset, files)
	if len(used) < 20 {
		t.Fatalf("only %d handlers found: %v", len(used), used)
	}
	for _, p := range missingHelp(used, handlerContexts) {
		t.Error(p)
	}
	for _, p := range literalKeys(fset, files) {
		t.Errorf("%s: a key is compared with a literal; match it against a binding of km", p)
	}
	// every binding is listed somewhere
	all := []keyCtx{}
	for _, h := range keyHelps {
		all = append(all, h.ctx)
	}
	v := reflect.ValueOf(km)
	for i := range v.NumField() {
		g := v.Field(i)
		for j := range g.NumField() {
			b := g.Field(j).Interface().(key.Binding)
			if len(b.Keys()) == 0 {
				t.Errorf("km.%s.%s has no keys", v.Type().Field(i).Name, g.Type().Field(j).Name)
			} else if !helpHas(all, b) {
				t.Errorf("km.%s.%s is in no help", v.Type().Field(i).Name, g.Type().Field(j).Name)
			}
		}
	}

	// the checks bite: a handler that takes a key its help leaves out, one that has
	// no context, and comparisons with literals
	const src = `package tui
func fake(k keyInput) {
	mn := km.Menu
	switch {
	case k.is(mn.Up), k.is(km.Lock.Unlock):
	}
	if k.name == "esc" || "q" == k.text {
	}
	switch k.text {
	}
	_ = strings.Contains("abc", k.text)
}
func other(k keyInput) { _ = k.is(km.Form.Run) }
`
	bset := token.NewFileSet()
	bf, err := parser.ParseFile(bset, "bite.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	bu := bindingsUsed(bset, []*ast.File{bf})
	if got := missingHelp(bu, map[string][]keyCtx{"fake": {ctxMenu}}); len(got) != 2 {
		t.Errorf("the help check does not bite: %v", got)
	}
	if got := literalKeys(bset, []*ast.File{bf}); len(got) != 4 {
		t.Errorf("the literal check does not bite: %v", got)
	}
}

// The line of keys and the help are drawn from the same items: what the line
// shows is in the help, word for word.
//
// spec: SPO-Xmail-IF-702
func TestTheLineOfKeysIsPartOfTheHelp(t *testing.T) {
	r := newDeskRig(t, false)
	m := r.m
	for _, h := range keyHelps {
		short := m.shortHelp(h.ctx)
		for _, s := range short {
			found := false
			for _, it := range h.items {
				found = found || it.hint() == s
			}
			if !found {
				t.Errorf("%s: %v is on the line and not in the help", h.title, s)
			}
		}
		if h.ctx != ctxGlobal && h.ctx != ctxEditing && len(short) == 0 {
			t.Errorf("%s has nothing for the line of keys", h.title)
		}
	}
}
