// Package archtest enforces the dependency rule of ADR 0002 on the import graph.
package archtest

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/mochipool/workbench/spo"

type pkg struct {
	ImportPath string
	Imports    []string
}

func load(t *testing.T) []pkg {
	t.Helper()
	args := []string{"list", "-json=ImportPath,Imports"}
	if buildTags != "" {
		args = append(args, "-tags", buildTags)
	}
	out, err := exec.Command("go", append(args, module+"/...")...).Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	var pkgs []pkg
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

func layer(path string) string {
	rest := strings.TrimPrefix(path, module+"/")
	switch {
	case strings.HasPrefix(rest, "internal/domain"):
		return "domain"
	case strings.HasPrefix(rest, "internal/app"):
		return "app"
	case strings.HasPrefix(rest, "internal/ports"):
		return "ports"
	case strings.HasPrefix(rest, "internal/adapters/cli"), strings.HasPrefix(rest, "internal/adapters/tui"):
		return "ui" // driving adapters: they call use cases
	case strings.HasPrefix(rest, "internal/adapters"):
		return "adapters"
	case strings.HasPrefix(rest, "internal/platform"):
		return "platform"
	case strings.HasPrefix(rest, "cmd/"):
		return "cmd"
	}
	return "other"
}

// allowed[from] lists the layers a layer may import.
var allowed = map[string][]string{
	"domain":   {"domain"},
	"ports":    {"domain", "ports", "platform"},
	"app":      {"domain", "ports", "app"},
	"platform": {"platform"},
	"adapters": {"domain", "ports", "platform", "adapters"},
	"ui":       {"domain", "ports", "app", "platform"},
	"cmd":      {"domain", "ports", "app", "platform", "adapters", "ui"},
}

func TestLayering(t *testing.T) {
	for _, p := range load(t) {
		from := layer(p.ImportPath)
		ok, known := allowed[from]
		if !known {
			continue
		}
		for _, imp := range p.Imports {
			if !strings.HasPrefix(imp, module+"/") {
				continue
			}
			// spo/test/ is out of the layers; custody_test.go keeps it out of the
			// release build and the plain store out of production code.
			if strings.HasPrefix(imp, module+"/test/") {
				continue
			}
			// The binary holds the start-up helper, a composition of its own that only
			// main may start (nodehelper_test.go).
			if p.ImportPath == cmdPkg && imp == helperPkg {
				continue
			}
			// The TUI draws with its own theme and ui packages (ADR 0020).
			if inTUI(p.ImportPath) && inTUI(imp) && imp != tuiPkg {
				continue
			}
			to := layer(imp)
			permitted := false
			for _, a := range ok {
				permitted = permitted || a == to
			}
			if !permitted {
				t.Errorf("%s (%s) must not import %s (%s)", p.ImportPath, from, imp, to)
			}
		}
	}
}

// Confinement: each of these imports is allowed in exactly one place.
func TestConfinedImports(t *testing.T) {
	confined := map[string]string{
		"os/exec": module + "/internal/platform/execx",
		// The tunnel libraries (tailcat, tailscale.com, gVisor, WireGuard) are
		// confined by tunnel_closure_test.go, which names every importer.
		"github.com/blinklabs-io":     module + "/internal/adapters/native",
		"github.com/awnumar/memguard": module + "/internal/platform/secret",
		"modernc.org/sqlite":          module + "/internal/adapters/sqlitestore",
		// The QR code encoder: only the qrcode adapter draws a QR code.
		"rsc.io/qr": module + "/internal/adapters/qrcode",
		// The one reader of QR codes, which is given pictures of strangers.
		"github.com/makiuchi-d/gozxing": module + "/internal/adapters/linkcard",
		// The terminal UI library, its text-width helper (x/ansi) included
		// (ADR 0009), in the TUI and its theme and ui packages (ADR 0020); which
		// of its packages each may import is tui_test.go's.
		"github.com/charmbracelet": module + "/internal/adapters/tui",
		// Its second version has moved to this path.
		"charm.land": module + "/internal/adapters/tui",
	}
	for _, p := range load(t) {
		for _, imp := range p.Imports {
			for target, home := range confined {
				// Blink Labs libraries are confined to adapters/native and its
				// subpackages (adapters/native/n2c, the node-to-client adapter).
				inHome := p.ImportPath == home ||
					(target == "github.com/blinklabs-io" && strings.HasPrefix(p.ImportPath, home+"/")) ||
					((target == "github.com/charmbracelet" || target == "charm.land") && strings.HasPrefix(p.ImportPath, home+"/"))
				if (imp == target || strings.HasPrefix(imp, target+"/")) && !inHome {
					t.Errorf("%s imports %s; only %s may", p.ImportPath, imp, home)
				}
			}
		}
	}
}

// ADR 0009: the TUI is a second driver of the command tree the composition
// root builds. It receives the tree as a *cobra.Command and a factory, so it
// imports neither the CLI adapter nor any adapter, and no other package
// imports it but cmd/spo.
func TestTUIIsDrivenThroughTheCommandTreeOnly(t *testing.T) {
	tui := module + "/internal/adapters/tui"
	for _, p := range load(t) {
		for _, imp := range p.Imports {
			switch {
			case (p.ImportPath == tui || strings.HasPrefix(p.ImportPath, tui+"/")) && strings.HasPrefix(imp, module+"/internal/adapters/") && imp != tui && !strings.HasPrefix(imp, tui+"/"):
				t.Errorf("%s imports %s: the TUI reaches commands only through the cobra tree it is handed", p.ImportPath, imp)
			case imp == tui && !strings.HasPrefix(p.ImportPath, module+"/cmd/"):
				t.Errorf("%s imports the TUI; only the composition root may", p.ImportPath)
			case strings.HasPrefix(imp, tui+"/") && p.ImportPath != tui && !strings.HasPrefix(p.ImportPath, tui+"/"):
				t.Errorf("%s imports %s; only the TUI draws with its theme and ui packages", p.ImportPath, imp)
			}
		}
	}
}

// ADR 0012 stage 1: the backup use case reaches a sink only through the object
// ports, and no package of the module imports an AWS module: the S3 sink and the
// web identity are on the standard library.
//
// spec: SPO-Xbackup-INV-002
func TestBackupSinkUseCaseImportsNoAdapter(t *testing.T) {
	uc := module + "/internal/app/backupsink"
	seen := false
	for _, p := range load(t) {
		if p.ImportPath != uc {
			continue
		}
		seen = true
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, module+"/internal/adapters") || strings.HasPrefix(imp, "github.com/aws/") {
				t.Errorf("%s imports %s", uc, imp)
			}
		}
	}
	if !seen {
		t.Fatal("the backupsink package was not found")
	}
	// and no package imports an AWS module
	for _, p := range load(t) {
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, "github.com/aws/") {
				t.Errorf("%s imports %s; the module uses no AWS SDK", p.ImportPath, imp)
			}
		}
	}
}

// ADR 0012 stage 1 (F14): a use case does not touch the file system. It gets
// scratch space through scratchport.Scratch. No non-test package under internal/app
// imports "os".
//
// spec: SPO-Xbackup-INV-002
func TestUseCasesDoNotImportOS(t *testing.T) {
	for _, p := range load(t) {
		if !strings.HasPrefix(p.ImportPath, module+"/internal/app/") {
			continue
		}
		for _, imp := range p.Imports {
			if imp == "os" {
				t.Errorf("%s imports os; a use case reaches files through a port", p.ImportPath)
			}
		}
	}
}

// ADR 0012 stage 3: the object layout is pure. It imports no adapter, no file,
// no network and no process package, and nothing of the platform or the ports:
// it builds and checks bytes it is given.
//
// spec: SPO-Xlayout-INV-001
func TestLayoutIsPure(t *testing.T) {
	layout := module + "/internal/domain/layout"
	seen := false
	for _, p := range load(t) {
		if p.ImportPath != layout {
			continue
		}
		seen = true
		for _, imp := range p.Imports {
			switch {
			case strings.HasPrefix(imp, module+"/internal/adapters"),
				strings.HasPrefix(imp, module+"/internal/platform"),
				strings.HasPrefix(imp, module+"/internal/ports"),
				strings.HasPrefix(imp, module+"/internal/app"),
				imp == "os", strings.HasPrefix(imp, "os/"),
				imp == "net", strings.HasPrefix(imp, "net/"),
				imp == "io/ioutil", imp == "io/fs", imp == "syscall", imp == "unsafe", imp == "math/rand", imp == "crypto/rand":
				t.Errorf("%s imports %s; the layout is pure", layout, imp)
			}
		}
	}
	if !seen {
		t.Fatal("the layout package was not found")
	}
}

// ADR 0012 stage 3: the layout reader reaches the directory, the keys, the store
// and scratch space only through ports. It imports no adapter, no platform
// package (no seal, no secret), no os, no net and no process package, and no
// other use case.
//
// spec: SPO-Xlayout-INV-027
func TestLayoutReadUseCaseImportsOnlyPorts(t *testing.T) {
	uc := module + "/internal/app/layoutread"
	seen := false
	for _, p := range load(t) {
		if p.ImportPath != uc {
			continue
		}
		seen = true
		for _, imp := range p.Imports {
			switch {
			case strings.HasPrefix(imp, module+"/internal/adapters"),
				strings.HasPrefix(imp, module+"/internal/platform"),
				strings.HasPrefix(imp, module+"/internal/app"),
				imp == "os", strings.HasPrefix(imp, "os/"),
				imp == "net", strings.HasPrefix(imp, "net/"),
				imp == "io/ioutil", imp == "io/fs", imp == "syscall", imp == "unsafe", imp == "crypto/rand", imp == "math/rand":
				t.Errorf("%s imports %s; the layout reader touches the world only through ports", uc, imp)
			}
		}
	}
	if !seen {
		t.Fatal("the layoutread package was not found")
	}
}
