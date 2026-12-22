package archtest

import (
	"slices"
	"strings"
	"testing"
)

// mailImports is what the mail between parties may import of this module (ADR
// 0016 decision 3). It reaches a peer through the port of the link only, so that
// nothing in it can name a tunnel, a key or an adapter; and the session loop may
// not import a signing port's user but multisig, whose deciding methods its own
// test forbids.
//
// spec: SPO-Xmail-SEC-002
var mailImports = map[string][]string{
	"/internal/domain/mail": {"/internal/domain/party"},
	"/internal/app/mail":    {"/internal/domain/mail", "/internal/domain/party", "/internal/ports"},
	"/internal/app/session": {"/internal/app/mail", "/internal/app/multisig", "/internal/domain/mail", "/internal/domain/party", "/internal/ports", "/internal/ports/peerport"},
}

func mailViolations(pkgs []pkg) (out []string, found int) {
	for _, p := range pkgs {
		allow, ok := mailImports[strings.TrimPrefix(p.ImportPath, module)]
		if !ok {
			continue
		}
		found++
		for _, imp := range p.Imports {
			own, inModule := strings.CutPrefix(imp, module)
			std := !strings.Contains(strings.SplitN(imp, "/", 2)[0], ".")
			if (inModule && !slices.Contains(allow, own)) || (!inModule && !std) || imp == "net" || strings.HasPrefix(imp, "net/") || imp == "os/exec" {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		}
	}
	return out, found
}

func TestMailImports(t *testing.T) {
	v, found := mailViolations(load(t))
	if found != len(mailImports) {
		t.Errorf("%d of %d packages of the mail were found", found, len(mailImports))
	}
	for _, x := range v {
		t.Error(x)
	}
	for _, bad := range []string{module + "/internal/adapters/peerlink", module + "/internal/adapters/tailcat", "github.com/tailscale/tailcat", "tailscale.com/tsnet", module + "/internal/platform/secret", "net"} {
		if v, _ := mailViolations([]pkg{{ImportPath: module + "/internal/app/session", Imports: []string{bad}}}); len(v) != 1 {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
}
