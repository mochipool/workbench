package cli

import (
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// An expired collection is not one to finish, though no signature is missing.
//
// spec: SPO-Xmail-OUT-889
func TestExpiredCollectionIsNotToFinish(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	complete := signing.Session{TTL: 100}
	for name, c := range map[string]struct {
		end  time.Time
		want bool
	}{
		"still valid":  {now.Add(time.Hour), true},
		"at its end":   {now, false},
		"expired":      {now.Add(-time.Hour), false},
		"time unknown": {time.Time{}, true},
	} {
		if got := waitsToFinish(complete, c.end, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Only a pool registration goes back to a pool operator.
//
// spec: SPO-Xparty-OUT-889
func TestSignedWitnessFileGoesBackToItsSender(t *testing.T) {
	reg := txview.TxView{Certificates: []txview.ViewCert{{Kind: txview.CertPoolRegistration}}}
	if got := sendBack(reg); got != "Send it back to the pool operator." {
		t.Error(got)
	}
	if got := sendBack(txview.TxView{}); got != "Send it back to whoever sent you the file." {
		t.Error(got)
	}
}
