package archtest

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// A transport carries sealed envelopes it cannot open, and a lease or an object
// store never sees one. So the ports between a transport or a lease and its
// callers, and the statement domain a peer verifies a wallet binding with, must
// not have anything that opens an envelope in their import closure: not the age
// library, not the envelope adapter, not a database, not the secret buffers.
// The closure is listed by the go tool, so a package reached through a port
// counts (a direct-import check would miss it).
//
// spec: SPO-Xpeerlink-SEC-009, SPO-Xwalletproof-INV-001

var transportPackages = []string{
	module + "/internal/domain/walletproof",
	module + "/internal/ports/streamport",
	module + "/internal/ports/leaseport",
}

// storeClientBans are what the object-store client side (objstore/s3client,
// objlease, platform/sigv4, stsweb, mountfile) must not link beyond
// transportBanned (SPO-Xpeerlink-SEC-078): nothing that signs with a wallet or a
// party key or holds a wallet, nothing that reads or decrypts the workspace
// store, no command line of the spo tool and no use case.
var storeClientBans = []string{
	"/internal/adapters/native",
	"/internal/adapters/hwcli",
	"/internal/adapters/fido2cli",
	"/internal/adapters/gpg",
	"/internal/adapters/envelope",
	"/internal/adapters/sqlitestore",
	"/internal/adapters/vaultkms", // the unlock backends: a store client links no store encryption
	"/internal/adapters/partystore",
	"/internal/adapters/cli",
	"/internal/adapters/tui",
	"/internal/app/",
	"/internal/domain/proofkey",
	"/internal/domain/unlock",
	"/internal/platform/seal",
	"/internal/platform/secret",
	"/internal/ports", // every port (most reach the secret buffers) but those of storeClientPorts
	"github.com/spf13/cobra",
	"filippo.io/age",
}

// storeClientPorts are leaves that hold no secret buffer.
var storeClientPorts = []string{"/internal/ports/streamport", "/internal/ports/leaseport"}

// storeClientBan returns the ban dep falls under, or "".
func storeClientBan(dep string) string {
	for _, b := range storeClientBans {
		if b == "/internal/ports" {
			own := strings.TrimPrefix(dep, module)
			if (own == b || strings.HasPrefix(own, b+"/")) && !slices.Contains(storeClientPorts, own) {
				return b
			}
			continue
		}
		if strings.Contains(dep, b) {
			return b
		}
	}
	return ""
}

// The list bites: the operator binary reaches several of the banned packages,
// and each entry names itself.
//
// spec: SPO-Xpeerlink-SEC-078
func TestStoreClientBansBite(t *testing.T) {
	set := depsOf(t, module+"/cmd/spo")
	for _, must := range []string{module + "/internal/adapters/native", module + "/internal/adapters/cli", module + "/internal/ports", module + "/internal/ports/objectport", module + "/internal/ports/keyport", module + "/internal/app/multisig"} {
		if !set[must] || storeClientBan(must) == "" {
			t.Errorf("the bite check: %s is not reached by cmd/spo or not banned", must)
		}
	}
	for _, free := range []string{module + "/internal/ports/leaseport", module + "/internal/platform/sigv4", "net/http"} {
		if b := storeClientBan(free); b != "" {
			t.Errorf("%s is banned by %q", free, b)
		}
	}
}

// transportBanned are the import-path fragments no one of the packages above
// may reach: the hard bans and the primitive bans of tunnel_closure_test.go,
// which states the rule for every transport package, the tunnel adapter included.
var transportBanned = slices.Concat(hardBans, primitiveBans)

// bannedBy returns the banned fragment that dep contains, or "".
func bannedBy(dep string) string { return banOf(dep, transportBanned) }

// The banned list bites what it names and spares what a transport needs (ed25519
// verification, blake2b ids, crypto/rand).
//
// spec: SPO-Xpeerlink-SEC-009
func TestTransportBannedListBitesWhatItNames(t *testing.T) {
	for _, dep := range []string{
		"crypto/ecdh", "golang.org/x/crypto/curve25519", "crypto/hpke", "crypto/mlkem", "crypto/hkdf",
		"golang.org/x/crypto/hkdf", "golang.org/x/crypto/nacl/box", "golang.org/x/crypto/nacl/secretbox", "golang.org/x/crypto/nacl/sign",
		"golang.org/x/crypto/chacha20poly1305", "filippo.io/age", module + "/internal/domain/unlock",
	} {
		if bannedBy(dep) == "" {
			t.Errorf("%s is not banned", dep)
		}
	}
	for _, dep := range []string{
		"crypto/ed25519", "crypto/rand", "golang.org/x/crypto/blake2b", "crypto/sha256",
		module + "/internal/domain/custody", module + "/internal/domain/party",
	} {
		if b := bannedBy(dep); b != "" {
			t.Errorf("%s is banned by %q, but a transport may link it", dep, b)
		}
	}
}

// depsOf lists the non-test import closure of pkgs, standard library included.
func depsOf(t *testing.T, pkgs ...string) map[string]bool {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is absent")
	}
	args := append([]string{"list", "-deps", "-test=false", "-json=ImportPath"}, pkgs...)
	out, err := exec.Command("go", args...).Output()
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

// spec: SPO-Xpeerlink-SEC-009, SPO-Xwalletproof-INV-001
func TestTransportPackagesReachNothingThatCouldOpenAnEnvelope(t *testing.T) {
	for _, p := range transportPackages {
		t.Run(strings.TrimPrefix(p, module+"/"), func(t *testing.T) {
			set := depsOf(t, p)
			if !set[p] {
				t.Fatalf("%s is not in its own closure", p)
			}
			if len(set) < 5 {
				t.Fatalf("a closure of %d packages is not a listing", len(set))
			}
			for dep := range set {
				if b := bannedBy(dep); b != "" {
					t.Errorf("%s reaches %s (banned: %s)", p, dep, b)
				}
			}
		})
	}
}

func parseNonTest(t *testing.T, dir string) []*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, p := range pkgs {
		for _, f := range p.Files {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return files
}

func mentions(fl *ast.FieldList, typ string) bool {
	if fl == nil {
		return false
	}
	found := false
	for _, f := range fl.List {
		ast.Inspect(f.Type, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == typ {
				found = true
			}
			return true
		})
	}
	return found
}

// A walletproof.VerifiedDeviceRevoke is made only by VerifyDeviceRevoke: no other
// function of walletproof returns the type, no code outside VerifyDeviceRevoke
// fills one, and its fields are unexported. Together with the compiler (a type
// with unexported fields cannot be built outside its package) a holder of one
// has a verified statement.
//
// spec: SPO-Xwalletproof-SEC-062
func TestVerifiedDeviceRevokeIsMadeOnlyByItsVerification(t *testing.T) {
	var makers []string
	for _, f := range parseNonTest(t, "../domain/walletproof") {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if mentions(d.Type.Results, "VerifiedDeviceRevoke") {
					makers = append(makers, d.Name.Name)
				}
				ast.Inspect(d, func(n ast.Node) bool {
					if cl, ok := n.(*ast.CompositeLit); ok {
						if id, ok := cl.Type.(*ast.Ident); ok && id.Name == "VerifiedDeviceRevoke" && len(cl.Elts) > 0 && d.Name.Name != "VerifyDeviceRevoke" {
							t.Errorf("%s fills a VerifiedDeviceRevoke; only VerifyDeviceRevoke may", d.Name.Name)
						}
					}
					return true
				})
			case *ast.GenDecl:
				for _, s := range d.Specs {
					ts, ok := s.(*ast.TypeSpec)
					if !ok || ts.Name.Name != "VerifiedDeviceRevoke" {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						t.Fatal("VerifiedDeviceRevoke is not a struct")
					}
					for _, fl := range st.Fields.List {
						for _, n := range fl.Names {
							if n.IsExported() {
								t.Errorf("VerifiedDeviceRevoke has the exported field %s", n.Name)
							}
						}
					}
				}
			}
		}
	}
	if !slices.Equal(makers, []string{"VerifyDeviceRevoke"}) {
		t.Errorf("functions of walletproof that return a VerifiedDeviceRevoke: %v, want only VerifyDeviceRevoke", makers)
	}
}

// The stream port and the lease port stay leaves: the stream port names party
// keys only (the transport's peers), the lease port nothing of this module, and
// their closures reach no adapter, no use case and no other port, so whoever
// implements or fakes one links no more than that.
//
// spec: SPO-Xpeerlink-SEC-016
func TestStreamAndLeasePortsStayLeaves(t *testing.T) {
	const ports = module + "/internal/ports/"
	allow := map[string][]string{
		ports + "streamport":                {module + "/internal/domain/party"},
		ports + "streamport/streamporttest": {module + "/internal/domain/party", ports + "streamport"},
		ports + "leaseport":                 {},
		ports + "leaseport/leaseporttest":   {ports + "leaseport"},
	}
	n := 0
	for _, p := range load(t) {
		ok, watched := allow[p.ImportPath]
		if !watched {
			continue
		}
		n++
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, module+"/") && !slices.Contains(ok, imp) {
				t.Errorf("%s imports %s; it may import only %v of this module", p.ImportPath, imp, ok)
			}
		}
		for dep := range depsOf(t, p.ImportPath) {
			if strings.HasPrefix(dep, module+"/") && allow[dep] == nil && !strings.HasPrefix(dep, module+"/internal/domain/") {
				t.Errorf("the closure of %s reaches %s", p.ImportPath, dep)
			}
		}
	}
	if n != len(allow) {
		t.Fatalf("found %d of the %d packages", n, len(allow))
	}
}

// The module ships exactly one command: the operator's binary, which is also what a
// block producer runs (ADR 0011, amendment "One binary"). ADR 0016 removed the relay;
// a second command is a decision, not an accident.
//
// spec: SPO-Xpeerlink-INV-001
func TestTheModuleHasExactlyOneCommand(t *testing.T) {
	var got []string
	for _, p := range loadNamed(t) {
		// test/hardware holds fakes that only tests run
		if p.Name == "main" && !strings.HasPrefix(p.ImportPath, module+"/test/") {
			got = append(got, strings.TrimPrefix(p.ImportPath, module+"/"))
		}
	}
	slices.Sort(got)
	if want := []string{"cmd/spo"}; !slices.Equal(got, want) {
		t.Errorf("the commands of the module are %v, want %v", got, want)
	}
}

type namedPkg struct{ ImportPath, Name string }

// loadNamed lists the packages of the module with their package names.
func loadNamed(t *testing.T) []namedPkg {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is absent")
	}
	cmd := exec.Command("go", "list", "-json=ImportPath,Name", "./...")
	cmd.Dir = moduleDir(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed, so the rule cannot be checked (this is a failure, not a skip): %v", err)
	}
	var pkgs []namedPkg
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var p namedPkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}
