package archtest

import (
	"os/exec"
	"testing"
)

// ADR 0015 work package 10: the two platform packages that the unlock backends
// use to exchange a web identity token (platform/stsweb, platform/mountfile)
// keep the S3 client's rule, so a store client may link them too: nothing of
// storeClientBans, no AWS SDK and no test package. They link no network code at
// all, and their direct imports are exact allow-lists.
//
// spec: SPO-Xobjstore-INV-301
var (
	stswebPkg    = module + "/internal/platform/stsweb"
	mountfilePkg = module + "/internal/platform/mountfile"
)

var stswebDirectImports = []string{"bytes", "encoding/xml", "errors", "fmt", "net/url", "regexp", "strconv", "strings", "time"}

var mountfileDirectImports = []string{"errors", "fmt", "io", "io/fs", "os", "path/filepath", "strings", "syscall"}

func TestWebIdentityPlatformPackagesLinkNoNetwork(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is absent")
	}
	roots := []string{stswebPkg, mountfilePkg}
	g := graphFor(t, roots...)
	if len(g) < 20 {
		t.Fatalf("a graph of %d packages is not a listing", len(g))
	}
	for _, v := range s3clientViolations(g, roots) {
		t.Error(v)
	}
	// the two platform packages reach no network and no TLS at all
	for p := range walkImports(g, roots, "") {
		if p == "net" || p == "net/http" || p == "crypto/tls" {
			t.Errorf("a web identity platform package reaches %s", p)
		}
	}
	// the bite check: a package that reached the secret buffers or vaultkms fails
	for _, bad := range []string{module + "/internal/platform/secret", module + "/internal/adapters/vaultkms"} {
		syn := importGraph{stswebPkg: {bad}, bad: nil}
		if v := s3clientViolations(syn, []string{stswebPkg}); len(v) == 0 {
			t.Errorf("the bite check: an import of %s passes", bad)
		}
	}
	seen := 0
	for _, p := range load(t) {
		var allow []string
		switch p.ImportPath {
		case stswebPkg:
			allow = stswebDirectImports
		case mountfilePkg:
			allow = mountfileDirectImports
		default:
			continue
		}
		seen++
		for _, v := range allowListViolations(p.Imports, allow) {
			t.Errorf("%s %s", p.ImportPath, v)
		}
	}
	if seen != 2 {
		t.Fatalf("found %d of the 2 packages", seen)
	}
}
