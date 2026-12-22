package signing

import (
	"slices"
	"testing"
	"time"
)

// A request is claimed once, only after its body was shown and while it is open, and
// only the claim that holds it stores an answer.
//
// spec: SPO-Xparty-INV-028, SPO-Xparty-INV-016
func TestARequestIsClaimedOnce(t *testing.T) {
	now, gate := time.Unix(1_800_000_000, 0), 10*time.Minute
	q := Request{BodyHash: "b0", Body: []byte{1}, Expires: now.Unix() + 9000, State: RequestPending}
	if q.Claim(now, gate) {
		t.Fatal("a request nobody reviewed was claimed")
	}
	q.MarkReviewed()
	closed := q
	closed.Close("rotated")
	closed.Close("submitted")
	if closed.Closed != "rotated" || closed.Claim(now, gate) || closed.Decline(now, gate, "no", "id", nil) || closed.Reopen(now) {
		t.Fatalf("a closed request was decided: %+v", closed)
	}
	if !q.Claim(now, gate) || q.Claim(now.Add(gate-time.Second), gate) {
		t.Fatal("one claim, and no second one while it is at the gate")
	}
	first := q.SigningSince
	if !q.Claim(now.Add(gate), gate) {
		t.Fatal("a stale claim could not be taken over")
	}
	if q.Approve(first, "r1", []byte("one")) || q.Release(first) {
		t.Fatal("the claim that was taken over decided the request")
	}
	if !q.Approve(q.SigningSince, "r2", []byte("two")) || q.State != RequestApproved || q.SigningSince != 0 || q.Undecided() {
		t.Fatalf("approved: %+v", q)
	}
	if q.Claim(now.Add(24*time.Hour), gate) || q.Decline(now.Add(24*time.Hour), gate, "no", "id", nil) {
		t.Fatal("an answered request was decided again")
	}
	if !q.Reopen(now) || q.Reviewed != "" || q.Claim(now, gate) {
		t.Fatal("a reopened request must be reviewed again")
	}
	q.Refuse("out of scope", true)
	if q.Body != nil || q.Reopen(now) || q.Claimable(now, gate) {
		t.Fatalf("a refused request keeps no body and stays refused: %+v", q)
	}
}

// Who was asked for a slot is remembered when the request is taken back, until that
// party is asked again; an answer ends the waiting and a late notice changes nothing.
//
// spec: SPO-Xparty-INV-203, SPO-Xparty-INV-201, SPO-Xparty-INV-033
func TestARequestForASlotIsTakenBackAndAnswered(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var a Asked
	s := a.Track("a1", Ref{Kind: KindPool, Name: "p"})
	s.Ask(1, "m1", "bob", now, now.Add(time.Hour))
	if !s.Slots[1].WaitsFor("bob", now) || s.Slots[1].WaitsFor("bob", now.Add(time.Hour)) || !s.AskedOf(1, "bob") {
		t.Fatalf("asked: %+v", s.Slots[1])
	}
	if was := s.TakeBack(1, "carol"); was.LastRequest != "m1" || !s.TookBackFrom(1, "bob") || s.AskedOf(1, "bob") {
		t.Fatalf("taken back: %+v", s.Slots[1])
	}
	s.Ask(1, "m2", "carol", now, now.Add(time.Hour))
	s.TakeBack(1, "bob")
	s.Ask(1, "m3", "bob", now, now.Add(time.Hour))
	if s.TookBackFrom(1, "bob") || !s.TookBackFrom(1, "carol") {
		t.Fatalf("asked again: %+v", s.Slots[1])
	}
	if !s.NotChecked(1, now) || s.Slots[1].UncheckedAt == 0 {
		t.Fatal("the notice was not recorded")
	}
	s.Accept(1, "r3")
	if s.NotChecked(1, now) || s.Slots[1].UncheckedAt != 0 || s.Forget(1, "bob") || !a.IsAnswer("r3") || !a.AnsweredBy("a1", 1, "r3") || a.AnsweredBy("a1", 0, "r3") {
		t.Fatalf("answered: %+v", s.Slots[1])
	}
	s.Ask(0, "m4", "dave", now.Add(-time.Hour), now.Add(time.Hour))
	if got := s.Recipients(); !slices.Equal(got, []string{"dave", "bob"}) || s.FirstAsked() != now.Unix()-3600 {
		t.Fatalf("recipients %v, first asked %d", got, s.FirstAsked())
	}
	dave := "dave"
	if got := s.Void(&dave); !slices.Equal(got, []int{0}) {
		t.Fatalf("voided %v", got)
	}
	if got := s.Void(nil); !slices.Equal(got, []int{1}) {
		t.Fatalf("voided %v", got)
	}
	s.Close("submitted")
	s.Close("expired")
	for range a.Open() {
		t.Fatal("a closed session is open")
	}
	if s.Closed != "submitted" {
		t.Fatal("the first outcome did not stay")
	}
}
