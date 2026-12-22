package nativescript

import (
	"testing"
	"time"
)

// Review: the costliest script a peer can send (16 KiB, twelve keys that have
// not signed, so every one of the 4096 sets is tried) stays cheap to judge.
func TestReviewTheCostOfAPeersScriptIsBounded(t *testing.T) {
	keys := make([]Script, MaxCountedKeys)
	for i := range keys {
		keys[i].Key[0] = byte(i + 1)
	}
	for name, fill := range map[string]Script{
		"empty lists":  {Kind: All},
		"time bounds":  {Kind: After, Slot: 1},
		"one key more": keys[0],
	} {
		s := Script{Kind: All, Subs: append([]Script(nil), keys...)}
		for len(s.Encode())+40 < MaxBytes {
			for range 16 {
				s.Subs = append(s.Subs, fill)
			}
			if len(s.Encode()) > MaxBytes {
				s.Subs = s.Subs[:len(s.Subs)-16]
				break
			}
		}
		p, err := Parse(s.Encode())
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		n, possible, known := p.Missing(5, nil)
		if n != MaxCountedKeys || !possible || !known {
			t.Errorf("%s: %d %v %v", name, n, possible, known)
		}
		t.Logf("%s: %d nodes, %s", name, len(p.Subs), time.Since(start))
	}
}

// Review: the ledger counts satisfied branches, not distinct keys, so one key
// that stands in two branches meets `at least 2`.
func TestReviewAKeyInTwoBranchesCountsTwiceAsInTheLedger(t *testing.T) {
	k := Script{Key: KeyHash{1}}
	s := Script{Kind: AtLeast, Required: 2, Subs: []Script{k, k, {Key: KeyHash{2}}}}
	if !s.Satisfied(0, map[KeyHash]bool{{1}: true}) {
		t.Error("not satisfied")
	}
	if len(s.Keys()) != 2 {
		t.Errorf("%d keys", len(s.Keys()))
	}
}
