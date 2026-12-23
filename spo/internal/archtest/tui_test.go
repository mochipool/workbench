package archtest

import (
	"os/exec"
	"strings"
	"testing"
)

// The TUI cannot bypass the cold-key rule: it reaches the workspace through the
// command tree it is given and through nothing else. Of this module it imports
// only platform packages and its own theme and ui packages, so nothing it holds
// can send an envelope that the outbox's rule (SPO-Xparty-PRE-004) has not seen.
const (
	tuiPkg   = module + "/internal/adapters/tui"
	themePkg = tuiPkg + "/theme"
	uiPkg    = tuiPkg + "/ui"
)

// inTUI reports that a package is the TUI or one of its packages.
func inTUI(path string) bool { return path == tuiPkg || strings.HasPrefix(path, tuiPkg+"/") }

func tuiViolations(pkgs []pkg) []string {
	var out []string
	for _, p := range pkgs {
		if !inTUI(p.ImportPath) {
			continue
		}
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, module+"/") && !strings.HasPrefix(imp, module+"/internal/platform/") && !(inTUI(imp) && imp != tuiPkg) {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		}
	}
	return out
}

// spec: SPO-Xpeerlink-SEC-082
func TestTheTUIReachesTheWorkspaceByCommandsOnly(t *testing.T) {
	pkgs := load(t)
	seen := false
	for _, p := range pkgs {
		seen = seen || p.ImportPath == tuiPkg
	}
	if !seen {
		t.Fatal("the TUI package was not found")
	}
	for _, v := range tuiViolations(pkgs) {
		t.Error(v)
	}
	// the rule bites
	got := tuiViolations([]pkg{
		{ImportPath: tuiPkg, Imports: []string{module + "/internal/platform/secret", module + "/internal/app/multisig",
			module + "/internal/ports", module + "/internal/adapters/tailcat", "strings", themePkg}},
		{ImportPath: uiPkg, Imports: []string{themePkg, module + "/internal/adapters/cli", tuiPkg}},
	})
	if len(got) != 5 {
		t.Fatalf("the bite check: %v", got)
	}
}

// The charm packages the module may import, and where: the TUI draws with
// bubbletea, lipgloss, bubbles' key and spinner, x/ansi and colorprofile, and
// nothing else of the suite. Its theme and ui packages are pure functions over
// lipgloss, x/ansi and colorprofile: no program, no keys. What is left out is left
// out on purpose (ADR 0020): bubbles' text input, text area, list, file picker and
// viewport, huh and glamour.
//
// spec: SPO-Xmail-SEC-704
var charmAllowed = map[string]func(string) bool{
	"charm.land/bubbletea/v2":               func(p string) bool { return p == tuiPkg },
	"charm.land/bubbles/v2/key":             func(p string) bool { return p == tuiPkg },
	"charm.land/bubbles/v2/spinner":         func(p string) bool { return p == tuiPkg },
	"charm.land/lipgloss/v2":                inTUI,
	"github.com/charmbracelet/x/ansi":       inTUI,
	"github.com/charmbracelet/colorprofile": inTUI,
}

func isCharm(imp string) bool {
	return strings.HasPrefix(imp, "charm.land/") || strings.HasPrefix(imp, "github.com/charmbracelet/")
}

func charmViolations(pkgs []pkg) []string {
	var out []string
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if !isCharm(imp) {
				continue
			}
			if ok, known := charmAllowed[imp]; !known || !ok(p.ImportPath) {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		}
		// the theme and ui packages import nothing else outside the module but the
		// standard library
		if p.ImportPath == themePkg || p.ImportPath == uiPkg {
			for _, imp := range p.Imports {
				if strings.Contains(strings.SplitN(imp, "/", 2)[0], ".") && !isCharm(imp) && !strings.HasPrefix(imp, module+"/") {
					out = append(out, p.ImportPath+" imports "+imp)
				}
			}
		}
	}
	return out
}

// spec: SPO-Xmail-SEC-704
func TestTheTUIUsesOnlyTheChosenCharmPackages(t *testing.T) {
	for _, v := range charmViolations(load(t)) {
		t.Error(v)
	}
	// the rule bites: a refused package, an allowed one in the wrong place, a
	// module of the suite nobody chose, and another library in ui
	got := charmViolations([]pkg{
		{ImportPath: tuiPkg, Imports: []string{"charm.land/bubbles/v2/textinput", "charm.land/bubbles/v2/key", "charm.land/lipgloss/v2"}},
		{ImportPath: uiPkg, Imports: []string{"charm.land/bubbletea/v2", "charm.land/lipgloss/v2", "github.com/mattn/go-runewidth", "strings"}},
		{ImportPath: themePkg, Imports: []string{"charm.land/huh/v2"}},
		{ImportPath: module + "/internal/adapters/cli", Imports: []string{"github.com/charmbracelet/x/ansi"}},
	})
	if len(got) != 5 {
		t.Fatalf("the bite check: %v", got)
	}
}

// refusedInClosure are packages that must not be in the binary at all: a
// clipboard (what is selected or typed in a TUI must not reach one), and the
// components ADR 0020 refuses. bubbles requires the clipboard module for its
// text input; the binary imports neither.
var refusedInClosure = []string{
	"github.com/atotto/clipboard",
	"charm.land/bubbles/v2/textinput", "charm.land/bubbles/v2/textarea", "charm.land/bubbles/v2/list",
	"charm.land/bubbles/v2/filepicker", "charm.land/bubbles/v2/viewport",
	"charm.land/huh", "github.com/charmbracelet/huh", "charm.land/glamour", "github.com/charmbracelet/glamour",
}

func closureViolations(deps []string) []string {
	var out []string
	for _, d := range deps {
		for _, r := range refusedInClosure {
			if d == r || strings.HasPrefix(d, r+"/") {
				out = append(out, d)
			}
		}
	}
	return out
}

// spec: SPO-Xmail-SEC-704
func TestNoClipboardInTheBinary(t *testing.T) {
	args := []string{"list", "-deps"}
	if buildTags != "" {
		args = append(args, "-tags", buildTags)
	}
	out, err := exec.Command("go", append(args, module+"/cmd/spo")...).Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	deps := strings.Fields(string(out))
	found := false
	for _, d := range deps {
		found = found || d == "charm.land/bubbles/v2/key"
	}
	if !found {
		t.Fatalf("the closure of cmd/spo looks wrong: no bubbles/key in %d packages", len(deps))
	}
	for _, v := range closureViolations(deps) {
		t.Errorf("cmd/spo depends on %s", v)
	}
	// the rule bites
	if got := closureViolations([]string{"strings", "github.com/atotto/clipboard", "charm.land/bubbles/v2/viewport", "charm.land/glamour/v2/ansi"}); len(got) != 3 {
		t.Fatalf("the bite check: %v", got)
	}
}
