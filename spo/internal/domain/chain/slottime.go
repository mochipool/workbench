package chain

import (
	"errors"
	"fmt"
	"time"
)

// Origin is when slot 0 would have started had every slot had the length of a
// Shelley slot. For a network that began in the Byron era this is not the system
// start: the first slots were longer (20 s on mainnet and preprod), so a slot
// number counted from the system start at the Shelley length lands years early.
func (b ByronEra) Origin(slotLength time.Duration) time.Time {
	slots := b.ToShelleyEpochs * 10 * b.K
	return b.Start.Add(time.Duration(slots) * (b.SlotDuration - slotLength))
}

func (g Genesis) origin() (time.Time, error) {
	switch {
	case g.SlotLength <= 0:
		return time.Time{}, errors.New("the genesis has no slot length")
	case g.NoSlotTime != "":
		return time.Time{}, errors.New(g.NoSlotTime)
	case !g.SlotOrigin.IsZero():
		return g.SlotOrigin, nil
	}
	return g.SystemStart, nil
}

// SlotTime is when a slot of the Shelley era or a later one starts.
//
// spec: SPO-Xparty-INV-202
func (g Genesis) SlotTime(slot uint64) (time.Time, error) {
	o, err := g.origin()
	if err != nil {
		return time.Time{}, err
	}
	if slot > uint64((1<<62)/g.SlotLength) {
		return time.Time{}, errors.New("the slot is beyond any time")
	}
	return o.Add(time.Duration(slot) * g.SlotLength), nil
}

// SlotAt is the slot that contains t, 0 before the first one.
//
// spec: SPO-Xparty-INV-202
func (g Genesis) SlotAt(t time.Time) (uint64, error) {
	o, err := g.origin()
	if err != nil || t.Before(o) {
		return 0, err
	}
	return uint64(t.Sub(o) / g.SlotLength), nil
}

// SlotsIn is how many whole slots fit in d.
func (g Genesis) SlotsIn(d time.Duration) (uint64, error) {
	if g.SlotLength <= 0 {
		return 0, errors.New("the genesis has no slot length")
	}
	if d < g.SlotLength {
		return 0, fmt.Errorf("%s is shorter than one slot", d)
	}
	return uint64(d / g.SlotLength), nil
}
