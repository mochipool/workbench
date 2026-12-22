// Package cheapkdf makes the test binary that imports it create passphrase
// slots at the weakest Argon2id parameters the release binary accepts
// (seal.MinKDF, a quarter of the memory of the default). A package of tests
// that drives whole commands unlocks a workspace hundreds of times, and key
// derivation is then nearly all of its running time.
//
// It reaches sqlitestore's variable through go:linkname, so the production code
// carries no switch for it. Only _test.go files may import it
// (internal/archtest, TestOnlyTestsUseCheapKeyDerivation).
package cheapkdf

import (
	_ "unsafe" // go:linkname

	_ "github.com/mochipool/workbench/spo/internal/adapters/sqlitestore" // defines the variable
	"github.com/mochipool/workbench/spo/internal/platform/seal"
)

//go:linkname newSlotKDF github.com/mochipool/workbench/spo/internal/adapters/sqlitestore.kdfForNewSlots
var newSlotKDF seal.KDFParams

func init() { newSlotKDF = seal.MinKDF() }
