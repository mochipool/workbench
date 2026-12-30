package txport

import (
	"context"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// TxIDCalculator gives the id of a transaction or body from its CBOR; the
// collection recomputes the body hash of a stored or imported body with it.
type TxIDCalculator interface {
	TransactionID(cbor []byte) (chain.TxID, error)
}

// SummarySigner is a signature that the transaction needs, as the board shows it.
type SummarySigner struct {
	Name string
	Role custody.Role
	// Later: somebody else signs, or this computer does afterwards. Party is the
	// co-signer who is asked, if any.
	Later bool
	Party identity.Fingerprint
}

// TxSummary is what the operator sees before a transaction is signed and
// sent. Nothing in it is secret.
type TxSummary struct {
	Kind        string // "payment"
	Source      string // the operator's name for the paying address, or the address
	SourceAddr  chain.Address
	Destination string
	DestAddr    chain.Address
	Amount      string // the amount word, as typed
	Inputs      int
	Outputs     []txbuild.Output
	Fee         chain.Lovelace
	// Minted is what the transaction mints (negative: burns). A burned token
	// is in no output, so the summary names it from here.
	Minted []txbuild.MintEntry
	TTL    uint64
	// ValidUntil is when the TTL slot starts and ValidFor what is left of it, both
	// zero when the use case does not say (SPO-Xparty-OUT-201).
	ValidUntil time.Time
	ValidFor   time.Duration
	Message    []string
	Size       int // estimated signed size in bytes
	TxID       chain.TxID
	// Body is the transaction body that is signed, so that what it does is said from
	// its bytes. Signers are the signatures it needs, in order.
	Body    []byte
	Signers []SummarySigner
	// Route says where the transaction goes: "submit" or "queue".
	Route string

	// What the stake use cases add. Kind is then "stake registration",
	// "stake deregistration", "pool delegation", "vote delegation" or
	// "rewards withdrawal".
	Account     string // the stake account's name
	StakeAddr   chain.StakeAddress
	Attachments []string       // one line per certificate or withdrawal
	Deposit     chain.Lovelace // key deposit paid
	// Leaving is all that the paying address loses: the deposit, the fee and what
	// goes to other addresses. Recorded is true when it and the deposit are what
	// was written down when the transaction was built and could not be worked out
	// from its inputs again (SPO-Xparty-OUT-202).
	Leaving    chain.Lovelace
	Recorded   bool
	Refund     chain.Lovelace // key deposit refunded
	Withdrawal chain.Lovelace // rewards withdrawn
	// Sources names the chain sources the checks and amounts came from;
	// SingleSource is true when a read of the "harmful if false" class
	// rests on one of them, acknowledged by policy (ADR 0006).
	Sources      []chain.Source
	SingleSource bool
	// Unchecked lists the chain checks that were not made, with the reason.
	Unchecked []string
	// Anchor says who signed the anchor document of the transaction: the result,
	// each author's key and claimed name, and the parts no signature covers. The
	// names are the document's own words.
	Anchor []string
	// Notes are statements the command makes about what the summary rests on
	// (two sources that share a host and were declared independent).
	Notes []string
	// Warnings are what the pipeline found wrong with the transaction it built,
	// each shown on a line of its own: a fee above txbuild.HighFee
	// (SPO-Xchain-PR-991), UTxOs left out because they hold a reference script
	// (SPO-Xledger-OUT-997).
	Warnings []string

	// What the pool use cases add (Kind is "pool registration",
	// "pool re-registration" or "pool retirement"). Stage says which of the
	// two confirmations of 05c this is: "body" before the witnesses are
	// collected (SPO-05c-PR-001), "submit" before the transaction goes out
	// (SPO-05c-PR-003); empty for every other use case. Pledge is shown with
	// the warning of SPO-05c-PR-003; Missing lists the open witness slots.
	Stage   string
	Pool    string // bech32 pool id
	Pledge  chain.Lovelace
	Missing []string

	// TickerCheck is what the ticker-protection list said, in one line, or empty
	// (a check that was not made is in Unchecked). TickerReserved asks the
	// operator to acknowledge it before the transaction's own question.
	TickerCheck    string
	TickerReserved bool
}

// Confirmer asks the operator to approve a transaction. The default answer
// of any implementation is No: an empty answer, an error or a closed input
// is false (SPO-Ptx-PR-002).
type Confirmer interface {
	Confirm(ctx context.Context, summary TxSummary) (bool, error)
}

// QueuedTx is a signed transaction waiting to be carried to an online
// machine (SPO-Ptransfer-OUT-010).
type QueuedTx struct {
	Type     string // "Transaction" for a payment
	FromName string
	FromAddr chain.Address
	ToName   string
	ToAddr   chain.Address
	Tx       txbuild.SignedTx
	// Description appears in the history entry.
	Description string
	// Extra are the type's own fields, written between `era` and
	// `fromAddr` in this order (`stakeAddr`, `delegName`, ...,
	// SPO-Ptransfer-OUT-010).
	Extra []QueuedField
}

// QueuedField is one extra field of a queue entry.
type QueuedField struct{ Key, Value string }

// TxQueue holds signed transactions for later submission. Enqueue returns
// only after the entry has been written and read back; a mismatch is an
// error (SPO-Ptransfer-OUT-012).
type TxQueue interface {
	Enqueue(ctx context.Context, tx QueuedTx) error
}
