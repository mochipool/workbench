package cheapkdf_test

import (
	"os"
	"testing"

	"github.com/mochipool/workbench/spo/test/netguard"
)

// A test of this package that reaches for the network fails it.
func TestMain(m *testing.M) { os.Exit(netguard.Run(m)) }
