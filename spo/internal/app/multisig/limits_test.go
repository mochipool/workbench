package multisig_test

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/party"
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
