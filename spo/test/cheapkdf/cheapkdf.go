// Package cheapkdf makes the test binary that imports it create passphrase
// slots at next to no cost (floor.Cheap), and accept them. A package of tests
// that drives whole commands unlocks a workspace hundreds of times, and key
// derivation at the production cost is then nearly all of its running time.
//
// It reaches a variable of sqlitestore and one of seal through go:linkname, so
// the production code carries no switch for it. Only _test.go files may import
// it (internal/archtest, TestOnlyTestsUseCheapKeyDerivation), and the released
// program refuses a workspace made with it.
package cheapkdf

import (
	_ "unsafe" // go:linkname

	_ "github.com/mochipool/workbench/spo/internal/adapters/sqlitestore" // defines the variable
	"github.com/mochipool/workbench/spo/internal/platform/seal"
	"github.com/mochipool/workbench/spo/test/cheapkdf/floor"
)

//go:linkname newSlotKDF github.com/mochipool/workbench/spo/internal/adapters/sqlitestore.kdfForNewSlots
var newSlotKDF seal.KDFParams

func init() { newSlotKDF = floor.Cheap() }

// Production puts the floor of the released program back for one test and makes
// new slots at that floor (seal.MinKDF): for a test that is about the cost, or
// that hands its workspace to the real program. A workspace made at the cheap
// cost does not open while it holds. The test must not run in parallel with
// others.
func Production(t interface{ Cleanup(func()) }) {
	floor.Production(t)
	old := newSlotKDF
	newSlotKDF = seal.MinKDF()
	t.Cleanup(func() { newSlotKDF = old })
}
