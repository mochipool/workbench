package mail

import (
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// Security review, round three: a receipt that travels back through a holder is one
// of the 32 envelopes its sender may have there. A party that takes none of them (it
// stays away, or declines what the holder hands over) uses up that room for a week,
// and the mail of its victim to everybody else finds none.
func TestReviewOnePeerCannotUseUpTheRoomForTheOthers(t *testing.T) {
	t.Skip("open (security review 2026-12, U2): needs a share of MaxHeldPerSender for each recipient; the numbers are the owner's (ADR 0017)")
	now := time.Unix(1_800_000_000, 0)
	hostile, victim, friend := party.Fingerprint{1}, party.Fingerprint{2}, party.Fingerprint{3}
	var held []HeldItem
	for range MaxHeldPerSender {
		if x, err := Hold(held, HeldItem{From: victim, To: hostile, Size: 300, Until: now.Add(HoldReceiptTTL)}, now); err == nil {
			held = append(held, x)
		}
	}
	if _, err := Hold(held, HeldItem{From: victim, To: friend, Size: 300, Until: now.Add(time.Hour)}, now); err != nil {
		t.Errorf("the victim's mail to a friend: %v", err)
	}
}
