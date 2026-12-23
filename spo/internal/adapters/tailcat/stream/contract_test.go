package stream

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/streamport/streamporttest"
)

// The port contract suite of the relay's stream ports, against the real
// tailcat listener, dialer and streams (ADR 0013 work package 5). The one
// tunnel fault the suite needs, a cut, is injected by a test wrapper (see
// cutState); everything else is the real tunnel.
//
// spec: SPO-Xpeerlink-IF-003
// spec: SPO-Xpeerlink-IF-004
func TestStreamContractOverTailcat(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: builds a tunnel for every case of the contract")
	}
	reg := relayRegion(t)
	streamporttest.RunStream(t, realRig(reg))
}
