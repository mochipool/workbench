// Package floor lowers, in the test binary that imports it, the weakest Argon2id
// parameters the seal package accepts, so that a test may create and open slots
// that cost next to nothing. It is apart from test/cheapkdf because the tests
// inside sqlitestore cannot import a package that imports sqlitestore.
//
// It reaches seal's variable through go:linkname: the production code has no
// function, flag, variable of the environment or build tag that does the same.
// Only _test.go files and test/cheapkdf may import it, and no program may have
// it among its dependencies (internal/archtest,
// TestOnlyTestsUseCheapKeyDerivation).
package floor

import (
	_ "unsafe" // go:linkname

	"github.com/mochipool/workbench/spo/internal/platform/seal"
)

//go:linkname kdfFloor github.com/mochipool/workbench/spo/internal/platform/seal.kdfFloor
var kdfFloor seal.KDFParams

func init() { kdfFloor = Cheap() }

// Cheap is what slots cost in a test that is not about the cost: 64 KiB, 1 pass,
// 1 lane, the parameters the tests of the seal package use.
func Cheap() seal.KDFParams { return seal.KDFParams{MemoryKiB: 64, Passes: 1, Lanes: 1} }

// Production puts the floor of the released program back for one test. A slot
// made at the cheap cost is refused while it holds. The test must not run in
// parallel with others.
func Production(t interface{ Cleanup(func()) }) {
	old := kdfFloor
	kdfFloor = seal.MinKDF()
	t.Cleanup(func() { kdfFloor = old })
}
