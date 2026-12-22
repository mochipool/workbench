package party

import (
	"errors"
	"testing"
	"time"
)

var acceptedAt = time.Unix(1_800_000_000, 0)

// spec: SPO-Xparty-INV-007
func TestAnAcceptedIDIsRefusedUntilItExpires(t *testing.T) {
	a := NewAcceptedIDs(nil, acceptedAt)
	id, exp := MessageID{1}, acceptedAt.Add(time.Hour)
	if a.Seen(id) || a.Accept(Fingerprint{1}, id, exp) != nil || !a.Seen(id) {
		t.Fatal("not recorded")
	}
	// the id counts, whoever sends it
	for _, s := range []Fingerprint{{1}, {2}} {
		if err := a.Accept(s, id, exp); !errors.Is(err, ErrReplay) {
			t.Errorf("again from %x: %v", s[0], err)
		}
	}
	if !NewAcceptedIDs(a.Entries(), exp).Seen(id) {
		t.Error("forgotten in the second it expires in")
	}
	if NewAcceptedIDs(a.Entries(), exp.Add(time.Second)).Seen(id) {
		t.Error("kept after it expired")
	}
	a.Entries()[0].ID = MessageID{9}
	if !a.Seen(id) {
		t.Error("Entries gives the log itself away")
	}
}

// One sender over its share is refused alone, an entry without a sender counts in
// nobody's, and a full log refuses everybody rather than forget.
//
// spec: SPO-Xparty-INV-022
func TestTheShareOfOneSender(t *testing.T) {
	num := func(tag byte, i int) MessageID { return MessageID{tag, byte(i), byte(i >> 8)} }
	exp := acceptedAt.Add(time.Hour)
	var old []AcceptedID
	for i := range MaxReplayPerSender {
		old = append(old, AcceptedID{ID: num(1, i), Expires: exp.Unix()})
	}
	a := NewAcceptedIDs(old, acceptedAt)
	for i := range MaxReplayPerSender {
		if err := a.Accept(Fingerprint{1}, num(2, i), exp); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	n := len(a.Entries())
	if err := a.Accept(Fingerprint{1}, num(3, 0), exp); !errors.Is(err, ErrReplayFull) || len(a.Entries()) != n || a.Seen(num(3, 0)) {
		t.Fatalf("over the share: %v", err)
	}
	if err := a.Accept(Fingerprint{2}, num(3, 0), exp); err != nil {
		t.Fatalf("another sender: %v", err)
	}
	full := make([]AcceptedID, MaxReplayEntries)
	for i := range full {
		full[i] = AcceptedID{Sender: Fingerprint{byte(i), byte(i >> 8), 1}, ID: num(4, i), Expires: exp.Unix()}
	}
	if err := NewAcceptedIDs(full, acceptedAt).Accept(Fingerprint{3}, num(5, 0), exp); !errors.Is(err, ErrReplayFull) {
		t.Fatalf("a full log: %v", err)
	}
	full[0].Expires = acceptedAt.Unix() - 1
	if err := NewAcceptedIDs(full, acceptedAt).Accept(Fingerprint{3}, num(5, 0), exp); err != nil {
		t.Fatalf("room again: %v", err)
	}
}
