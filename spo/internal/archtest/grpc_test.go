package archtest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// isGRPC says whether an import is of gRPC or protobuf (ADR 0018).
func isGRPC(imp string) bool {
	for _, m := range []string{"google.golang.org/grpc", "google.golang.org/protobuf", "google.golang.org/genproto", "github.com/golang/protobuf"} {
		if imp == m || strings.HasPrefix(imp, m+"/") {
			return true
		}
	}
	return false
}

// grpcImporters are the packages that speak gRPC, each with what it uses of it. The
// generated packages are generatedImports. Everything else, the domain, the ports and
// the use cases above all, knows nothing of it.
//
// spec: SPO-Xpeerlink-SEC-901
var grpcImporters = map[string][]string{
	"/internal/adapters/grpcwire": {
		"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/encoding", "google.golang.org/grpc/grpclog",
		"google.golang.org/grpc/keepalive", "google.golang.org/grpc/mem", "google.golang.org/grpc/status", "google.golang.org/protobuf/encoding/protowire", "google.golang.org/protobuf/proto",
	},
	"/internal/adapters/peerlink": {
		"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/metadata", "google.golang.org/grpc/peer",
		"google.golang.org/grpc/status", "google.golang.org/grpc/tap",
	},
	"/internal/adapters/tailcat": {
		"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/peer",
		"google.golang.org/grpc/status", "google.golang.org/grpc/tap",
	},
	"/internal/adapters/tailcat/relay": {
		"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/peer",
		"google.golang.org/grpc/status", "google.golang.org/grpc/tap", "google.golang.org/protobuf/proto",
	},
}

const wirePkg = "/internal/adapters/grpcwire"

var generatedImports = []string{
	"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/status",
	"google.golang.org/protobuf/reflect/protoreflect", "google.golang.org/protobuf/runtime/protoimpl",
}

func grpcViolations(pkgs []pkg) (out []string) {
	for _, p := range pkgs {
		rel := strings.TrimPrefix(p.ImportPath, module)
		if strings.HasPrefix(rel, "/test/") {
			continue
		}
		may := grpcImporters[rel]
		if strings.HasPrefix(rel, wirePkg+"/") {
			may = generatedImports
		}
		for _, imp := range p.Imports {
			if isGRPC(imp) && !slices.Contains(may, imp) {
				out = append(out, rel+" imports "+imp)
			}
		}
	}
	return out
}

// spec: SPO-Xpeerlink-SEC-901
func TestOnlyTheWireSpeaksGRPC(t *testing.T) {
	for _, v := range grpcViolations(load(t)) {
		t.Error(v)
	}
	for _, bad := range []pkg{
		{module + "/internal/app/peerlink", []string{"google.golang.org/grpc"}},
		{module + "/internal/adapters/cli", []string{"google.golang.org/protobuf/proto"}},
		{module + "/internal/adapters/envelope", []string{"google.golang.org/protobuf/proto"}},
		{module + "/internal/adapters/peerlink", []string{"google.golang.org/grpc/reflection"}},
		{module + wirePkg, []string{"google.golang.org/grpc/encoding/gzip"}},
	} {
		if len(grpcViolations([]pkg{bad})) != 1 {
			t.Errorf("the rule does not bite on %v", bad)
		}
	}
}

// grpcBans are the parts of gRPC that would answer a peer beside the services of the
// contract, or unpack what it compressed.
var grpcBans = []string{
	"google.golang.org/grpc/reflection", "google.golang.org/grpc/channelz/service", "google.golang.org/grpc/admin", "google.golang.org/grpc/health",
	"google.golang.org/grpc/encoding/gzip", "google.golang.org/grpc/xds",
	"grpc-web", "grpcweb", "grpc-gateway", "connectrpc.com",
}

// grpcHealthClient is linked by gRPC itself: the messages of the health check, which
// the client asks for only when a service config says so, and none is read.
const grpcHealthClient = "google.golang.org/grpc/health/grpc_health_v1"

func grpcBanned(dep string) bool { return dep != grpcHealthClient && banOf(dep, grpcBans) != "" }

// spec: SPO-Xpeerlink-SEC-905
func TestTheProgramLinksNoOtherServiceOfGRPC(t *testing.T) {
	set := depsOf(t, module+"/cmd/spo")
	if !set["google.golang.org/grpc"] {
		t.Fatal("the program does not link gRPC: the rule checks nothing")
	}
	for dep := range set {
		if grpcBanned(dep) {
			t.Errorf("the program links %s", dep)
		}
	}
	for _, bad := range []string{"google.golang.org/grpc/reflection/grpc_reflection_v1", "google.golang.org/grpc/encoding/gzip", "github.com/improbable-eng/grpc-web/go/grpcweb"} {
		if !grpcBanned(bad) {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
}

// The contracts and the code generated from them are the ones that tools/gen-proto.sh
// wrote together: a change of either without the script shows here, with no compiler
// and no network.
//
// spec: SPO-Xpeerlink-IF-902
func TestTheGeneratedCodeIsCurrent(t *testing.T) {
	root := filepath.Join("..", "..")
	f, err := os.Open(filepath.Join(root, "api", "generated.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	want := map[string]string{}
	for s := bufio.NewScanner(f); s.Scan(); {
		if sum, name, ok := strings.Cut(s.Text(), "  "); ok {
			want[name] = sum
		}
	}
	seen := 0
	for _, dir := range []string{"api", strings.TrimPrefix(wirePkg, "/")} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".proto") || strings.HasSuffix(p, ".pb.go")) {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			sum := sha256.Sum256(b)
			if want[rel] != hex.EncodeToString(sum[:]) {
				t.Errorf("%s is not what tools/gen-proto.sh wrote: run it", rel)
			}
			seen++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen != len(want) || seen == 0 {
		t.Errorf("%d files are there, %d are listed: run tools/gen-proto.sh", seen, len(want))
	}
}
