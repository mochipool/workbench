package hardware_test

import (
	"github.com/mochipool/workbench/spo/internal/ports/chainport"

	"context"
)

// noopSingle accepts a single-source read without recording it: these tests
// compare bytes with an oracle and have no audit log.
var noopSingle chainport.SingleSourceHook = func(context.Context, string, string) error { return nil }
