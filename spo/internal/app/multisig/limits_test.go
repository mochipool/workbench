package multisig_test

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// A registration may not wait longer than a request for its signatures lives. Pool
// operations do not know Collaboration, so the number is in both.
//
// spec: SPO-Xparty-INV-009
func TestARegistrationWaitsNoLongerThanARequestLives(t *testing.T) {
	if poolops.MaxValidFor != party.MaxRequestLifetime {
		t.Errorf("a registration may wait %v, a request %v", poolops.MaxValidFor, party.MaxRequestLifetime)
	}
}

// The domain knows the one way of arrival that is no network by its stored name.
//
// spec: SPO-Xparty-PRE-007
func TestTheFileRouteHasTheNameTheDomainKnows(t *testing.T) {
	if signing.ViaFile != envelopeport.ViaFile.String() {
		t.Errorf("the domain has %q, the port %q", signing.ViaFile, envelopeport.ViaFile)
	}
}
