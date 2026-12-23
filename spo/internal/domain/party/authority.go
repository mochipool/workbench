package party

import (
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// AuthorityPart is one part of a transaction body that decides a signature: an
// operator is not asked to sign on a review that did not show it whole.
type AuthorityPart struct {
	Name string
	// Only is a view that holds this part of v and nothing else.
	Only func(v txview.TxView) txview.TxView
}

// AuthorityParts is the single list of them, in the order a review shows them. What
// names the parts, warns that one was folded, or attributes a line of the review to
// its part reads this list. Proposals are no part: a body with one is refused before
// there is a review (Undisplayable).
//
// spec: SPO-Xparty-PR-002, SPO-Xparty-PR-003
func AuthorityParts() []AuthorityPart {
	return []AuthorityPart{
		{"certificates", func(v txview.TxView) txview.TxView { return txview.TxView{Certificates: v.Certificates} }},
		{"votes", func(v txview.TxView) txview.TxView { return txview.TxView{Votes: v.Votes} }},
		{"withdrawals", func(v txview.TxView) txview.TxView { return txview.TxView{Withdrawals: v.Withdrawals} }},
		{"mint", func(v txview.TxView) txview.TxView { return txview.TxView{Mint: v.Mint} }},
		{"required signers", func(v txview.TxView) txview.TxView { return txview.TxView{RequiredSigners: v.RequiredSigners} }},
		{"treasury", func(v txview.TxView) txview.TxView { return txview.TxView{TreasuryValue: v.TreasuryValue} }},
		{"donation", func(v txview.TxView) txview.TxView { return txview.TxView{Donation: v.Donation} }},
	}
}
