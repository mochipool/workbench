package cli_test

import (
	"os"
	"testing"

	"github.com/mochipool/workbench/spo/test/leakguard"
	"github.com/mochipool/workbench/spo/test/netguard"
)

func TestMain(m *testing.M) {
	os.Exit(leakguard.Run(func() int { return netguard.Run(m) }))
}
