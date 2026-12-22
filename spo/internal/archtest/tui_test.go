package archtest

import (
	"strings"
	"testing"
)

// The TUI cannot bypass the cold-key rule: it reaches the workspace through the
// command tree it is given and through nothing else. Of this module it imports
// only platform packages, so nothing it holds can send an envelope that the
// outbox's rule (SPO-Xparty-PRE-004) has not seen.
const tuiPkg = module + "/internal/adapters/tui"

func tuiViolations(pkgs []pkg) []string {
	var out []string
	for _, p := range pkgs {
		if p.ImportPath != tuiPkg {
			continue
		}
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, module+"/") && !strings.HasPrefix(imp, module+"/internal/platform/") {
				out = append(out, tuiPkg+" imports "+imp)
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
	got := tuiViolations([]pkg{{ImportPath: tuiPkg, Imports: []string{module + "/internal/platform/secret", module + "/internal/app/multisig",
		module + "/internal/ports", module + "/internal/adapters/tailcat", "strings"}}})
	if len(got) != 3 {
		t.Fatalf("the bite check: %v", got)
	}
}
