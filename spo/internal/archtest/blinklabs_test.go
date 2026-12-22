package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ADR 0019: Cardano's encodings come from Blink Labs' modules, which only
// adapters/native imports (TestConfinedImports). This is the list of files that
// still write or read CBOR heads, or bech32, by hand. Both need a shift by five
// bits (a head is major<<5 | info, a bech32 character is five bits), which is what
// the test counts, so a new codec cannot appear unnoticed. The numbers only go
// down: a codec that goes must leave the list, and a new one belongs on
// gouroboros' types in adapters/native.
var handWrittenCodecs = map[string]int{
	// Not Cardano's: our own canonical formats, and age's keys.
	"internal/domain/identity/canon.go":                     6,
	"internal/platform/bech32/bech32.go":                    2,
	"internal/domain/walletproof/strict.go":                 2, // stricter than CBOR on purpose (ADR 0014)
	"internal/domain/walletproof/walletprooftest/wallet.go": 1,
	"internal/adapters/native/n2c/n2ctest/scenario.go":      1, // a stand-in node
	// Kept in the domain, and held to Blink Labs' code by
	// adapters/native/differential_test.go.
	"internal/domain/chain/bech32.go":        2,
	"internal/domain/nativescript/script.go": 2,
	"internal/domain/cose/cbor.go":           2,
	"internal/domain/pool/envelope.go":       2,
	// Metadata shapes gouroboros has no type for.
	"internal/domain/poll/poll.go":      1,
	"internal/domain/tokenmeta/cbor.go": 6,
	// The transaction builder and the strict view of a body: the remaining phase.
	"internal/domain/txbuild/plutus.go":      1,
	"internal/adapters/native/cborview.go":   1,
	"internal/adapters/native/govcbor.go":    1,
	"internal/adapters/native/metadata.go":   1,
	"internal/adapters/native/opcert.go":     1,
	"internal/adapters/native/ledgercbor.go": 1, // definite lengths for gouroboros' output
}

// ownFormats are the packages that use a general CBOR library, for formats that
// are not Cardano's: envelopes between parties, sealed records, FIDO2 data.
var ownFormats = []string{"internal/adapters/envelope", "internal/adapters/fido2cli", "internal/adapters/sqlitestore", "internal/platform/seal"}

// codecModules are the libraries a second codec would come from.
var codecModules = []string{"github.com/fxamacker/cbor", "github.com/btcsuite", "github.com/cosmos", "github.com/ugorji", "github.com/veraison"}

func TestCardanoEncodingsAreNotWrittenByHand(t *testing.T) {
	const root = "../.."
	found := map[string]int{}
	files := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			files++
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, imp := range f.Imports {
				for _, m := range codecModules {
					if strings.HasPrefix(strings.Trim(imp.Path.Value, `"`), m) && !slices.Contains(ownFormats, pathpkg.Dir(rel)) {
						t.Errorf("%s imports %s: use gouroboros in adapters/native (ADR 0019)", rel, imp.Path.Value)
					}
				}
			}
			if n := shiftsByFive(f); n > 0 {
				found[rel] = n
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 300 {
		t.Fatalf("only %d files were read", files)
	}
	for file, n := range found {
		switch allowed := handWrittenCodecs[file]; {
		case n > allowed:
			t.Errorf("%s shifts by five bits %d times, %d allowed: a CBOR or bech32 codec by hand; use gouroboros in adapters/native (ADR 0019)", file, n, allowed)
		case n < allowed:
			t.Errorf("%s shifts by five bits %d times and the list says %d: lower the number", file, n, allowed)
		}
	}
	for file := range handWrittenCodecs {
		if found[file] == 0 {
			t.Errorf("%s has no codec by hand any more: take it off the list", file)
		}
	}
}

func shiftsByFive(f *ast.File) (n int) {
	five := func(e ast.Expr) bool {
		l, ok := e.(*ast.BasicLit)
		return ok && l.Kind == token.INT && (l.Value == "5" || l.Value == "0x5" || l.Value == "0x05")
	}
	ast.Inspect(f, func(x ast.Node) bool {
		switch x := x.(type) {
		case *ast.BinaryExpr:
			if (x.Op == token.SHL || x.Op == token.SHR) && five(x.Y) {
				n++
			}
		case *ast.AssignStmt:
			if (x.Tok == token.SHL_ASSIGN || x.Tok == token.SHR_ASSIGN) && five(x.Rhs[0]) {
				n++
			}
		}
		return true
	})
	return n
}

// The detector finds what it is for.
func TestShiftsByFiveFindsACodec(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc h(m, n byte) byte { m <<= 5; return m | (n >> 5) | n<<4 }", 0)
	if err != nil || shiftsByFive(f) != 2 {
		t.Fatalf("%d, %v", shiftsByFive(f), err)
	}
}
