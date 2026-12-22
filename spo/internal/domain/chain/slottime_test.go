package chain

import (
	"testing"
	"time"
)

// Known slots of the public networks: the first Shelley slot of each.
//
// spec: SPO-Xparty-INV-202
func TestSlotTimeAfterAByronEra(t *testing.T) {
	at := func(s string) time.Time {
		x, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, c := range []struct {
		name   string
		start  string
		epochs uint64
		slot   uint64
		want   string
	}{
		{"mainnet", "2017-09-23T21:44:51Z", 208, 4492800, "2020-07-29T21:44:51Z"},
		{"mainnet later", "2017-09-23T21:44:51Z", 208, 4492801 + 86400, "2020-07-30T21:44:52Z"},
		{"preprod", "2022-06-01T00:00:00Z", 4, 86400, "2022-06-21T00:00:00Z"},
		{"preview", "2022-10-25T00:00:00Z", 0, 86400, "2022-10-26T00:00:00Z"},
	} {
		b := ByronEra{Start: at(c.start), SlotDuration: 20 * time.Second, K: 2160, ToShelleyEpochs: c.epochs}
		g := Genesis{SystemStart: at(c.start), SlotLength: time.Second, SlotOrigin: b.Origin(time.Second)}
		got, err := g.SlotTime(c.slot)
		if err != nil || !got.Equal(at(c.want)) {
			t.Errorf("%s: slot %d is at %v, %v, want %s", c.name, c.slot, got, err, c.want)
		}
		if s, err := g.SlotAt(got.Add(500 * time.Millisecond)); err != nil || s != c.slot {
			t.Errorf("%s: SlotAt = %d, %v", c.name, s, err)
		}
	}
	g := Genesis{SystemStart: at("2017-09-23T21:44:51Z"), SlotLength: time.Second, NoSlotTime: "no Byron genesis"}
	if _, err := g.SlotTime(1); err == nil {
		t.Error("a slot was placed in time without knowing the Byron era")
	}
	if _, err := g.SlotAt(at("2026-01-01T00:00:00Z")); err == nil {
		t.Error("a time was given a slot without knowing the Byron era")
	}
	if n, err := g.SlotsIn(36 * time.Hour); err != nil || n != 129600 {
		t.Errorf("SlotsIn = %d, %v", n, err)
	}
	if _, err := (Genesis{SystemStart: g.SystemStart, SlotLength: time.Second}).SlotTime(^uint64(0)); err == nil {
		t.Error("an endless slot has a time")
	}
}
