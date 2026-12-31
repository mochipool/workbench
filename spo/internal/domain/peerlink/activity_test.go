package peerlink

import (
	"testing"
	"time"
)

// spec: SPO-Xpeerlink-SEC-214
func TestAnActivityCarriesNoMoreThanItNeeds(t *testing.T) {
	id := [16]byte{1}
	for a, want := range map[Activity]bool{
		{}: true, {Doing: Writing}: true, {Reading, id}: true, {Signing, id}: true,
		{Nothing, id}: false, {Writing, id}: false, {Doing: Reading}: false, {Doing: Signing}: false, {Doing: 9}: false,
	} {
		if a.Valid() != want {
			t.Errorf("%+v: valid is %v", a, !want)
		}
	}
	now := time.Now()
	for s, want := range map[Said]bool{
		{Activity{Doing: Writing}, now}: true, {Activity{Doing: Writing}, now.Add(-ActivityLife)}: false, {Activity{}, now}: false,
	} {
		if s.Fresh(now) != want {
			t.Errorf("%+v: fresh is %v", s, !want)
		}
	}
}
