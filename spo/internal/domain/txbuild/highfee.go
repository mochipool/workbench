package txbuild

import (
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// HighFee is the fee above which a transaction is said to pay too much: one of
// the largest size pays less without a Plutus script (16384 bytes at mainnet's
// prices are about 0.88 ADA). The review of a witness file and the confirmation
// of a transaction built here use the same limit.
const HighFee chain.Lovelace = 2_000_000

// ErrHighFeeUnconfirmed: the fee is above HighFee and nobody is asked to
// confirm the transaction.
var ErrHighFeeUnconfirmed = errors.New("the fee is above the limit of a transaction that nobody confirms")

func adaText(l chain.Lovelace) string {
	return fmt.Sprintf("%d.%06d ADA", uint64(l)/1_000_000, uint64(l)%1_000_000)
}

// HighFeeWarning is the warning a person is shown with a fee above HighFee of a
// transaction without a Plutus script, or "" when none is due. A Plutus script
// can need more, so its fee is shown without one.
//
// spec: SPO-Xchain-PR-991
func HighFeeWarning(fee chain.Lovelace, plutus bool) string {
	if fee <= HighFee || plutus {
		return ""
	}
	return fmt.Sprintf("the fee of %s is far more than a transaction needs without a Plutus script (at most %s), and nobody gets it back: the protocol parameters it was computed from may be false", adaText(fee), adaText(HighFee))
}

// CheckUnconfirmedFee refuses a fee above HighFee when nobody is asked to
// confirm the transaction: only a person who sees it may pay it.
//
// spec: SPO-Xchain-PRE-992
func CheckUnconfirmedFee(fee chain.Lovelace) error {
	if fee <= HighFee {
		return nil
	}
	return fmt.Errorf("%w: the fee is %s, above %s; nothing was signed, submitted or queued. Run the command without --yes to see the summary and decide", ErrHighFeeUnconfirmed, adaText(fee), adaText(HighFee))
}
