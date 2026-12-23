package pool

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// KesSeverity is how near the KES key a pool's operational certificate names is
// to its end (spo status).
type KesSeverity string

// The severities, from good to bad. Unknown is never good: a key whose end cannot
// be stated is reported as one that needs a look.
const (
	KesOK      KesSeverity = "ok"
	KesSoon    KesSeverity = "soon"
	KesUrgent  KesSeverity = "urgent"
	KesUnknown KesSeverity = "unknown"
	KesExpired KesSeverity = "expired"
)

// rank orders the severities; the larger is the worse.
func (s KesSeverity) rank() int {
	switch s {
	case KesOK:
		return 0
	case KesSoon:
		return 1
	case KesUrgent:
		return 2
	case KesExpired:
		return 4
	}
	return 3 // unknown, and any word that is none of these
}

// Worse reports whether s is worse than t.
func (s KesSeverity) Worse(t KesSeverity) bool { return s.rank() > t.rank() }

// WorstKes is the worst of the severities, ok for none.
func WorstKes(all ...KesSeverity) KesSeverity {
	w := KesOK
	for _, s := range all {
		if s.Worse(w) {
			w = s
		}
	}
	return w
}

// The default thresholds of spo status, in days.
const (
	DefaultSoonDays   = 14
	DefaultUrgentDays = 3
	// MaxThresholdDays bounds a threshold: a KES key lives about 90 days on the
	// public networks, so a longer warning means nothing.
	MaxThresholdDays = 3650
)

// KesThresholds say when a key's end is near: within Soon it is soon, within
// Urgent urgent. Urgent is shorter than Soon.
type KesThresholds struct {
	Soon, Urgent time.Duration
}

// ErrThresholds: the thresholds are not two positive numbers of days with the
// urgent one smaller.
var ErrThresholds = errors.New("the thresholds must be whole days, both more than 0, the urgent one less than the soon one")

// DefaultKesThresholds are 14 days for soon and 3 for urgent.
func DefaultKesThresholds() KesThresholds {
	t, _ := KesThresholdsInDays(DefaultSoonDays, DefaultUrgentDays)
	return t
}

// KesThresholdsInDays checks and builds the thresholds.
//
// spec: SPO-Xcustody-IF-019
func KesThresholdsInDays(soon, urgent int) (KesThresholds, error) {
	if urgent <= 0 || soon <= 0 || urgent >= soon || soon > MaxThresholdDays {
		return KesThresholds{}, fmt.Errorf("%w (soon %d, urgent %d, at most %d)", ErrThresholds, soon, urgent, MaxThresholdDays)
	}
	day := 24 * time.Hour
	return KesThresholds{Soon: time.Duration(soon) * day, Urgent: time.Duration(urgent) * day}, nil
}

// Days are the thresholds in whole days.
func (t KesThresholds) Days() (soon, urgent int) {
	return int(t.Soon / (24 * time.Hour)), int(t.Urgent / (24 * time.Hour))
}

// Severity is the severity of a key that ends at expires, seen at now. A zero
// expires is a key whose end is not known. The boundaries belong to the worse
// side: a key with exactly Urgent left is urgent, one at its end expired.
//
// spec: SPO-Xcustody-INV-024
func (t KesThresholds) Severity(expires, now time.Time) KesSeverity {
	if expires.IsZero() {
		return KesUnknown
	}
	switch left := expires.Sub(now); {
	case left <= 0:
		return KesExpired
	case left <= t.Urgent:
		return KesUrgent
	case left <= t.Soon:
		return KesSoon
	}
	return KesOK
}

// DaysLeft is the time left in whole days, rounded down: -1 a moment after the
// end.
func DaysLeft(left time.Duration) int {
	return int(math.Floor(left.Hours() / 24))
}

// ErrBadKesExpiry: the kes-expire record is not one this program or upstream wrote.
var ErrBadKesExpiry = errors.New("the KES expiry record cannot be read")

// ParseKesExpiry reads a kes-expire record (OUT-004 of 04d). The members are
// strings as upstream writes them; a number is taken too. The date is read in
// loc, the zone it was written in; dateKnown is false when the text is not a
// date of that layout or names a zone that loc does not have at that time, so
// that the date cannot be placed in time here. The periods do not depend on it.
//
// spec: SPO-Xcustody-INV-025
func ParseKesExpiry(b []byte, loc *time.Location) (e KesExpiry, dateKnown bool, err error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return KesExpiry{}, false, fmt.Errorf("%w: %v", ErrBadKesExpiry, err)
	}
	num := func(key string) (uint64, error) {
		v, ok := raw[key]
		if !ok {
			return 0, fmt.Errorf("%w: no %s", ErrBadKesExpiry, key)
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			s = string(v)
		}
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 63)
		if err != nil {
			return 0, fmt.Errorf("%w: %s is not a number", ErrBadKesExpiry, key)
		}
		return n, nil
	}
	idx, err := num("latestKESfileindex")
	if err != nil {
		return KesExpiry{}, false, err
	}
	if idx > math.MaxInt32 {
		return KesExpiry{}, false, fmt.Errorf("%w: latestKESfileindex is out of range", ErrBadKesExpiry)
	}
	if e.CurrentKESPeriod, err = num("currentKESperiod"); err != nil {
		return KesExpiry{}, false, err
	}
	if e.ExpireKESPeriod, err = num("expireKESperiod"); err != nil {
		return KesExpiry{}, false, err
	}
	e.LatestKESFileIndex = int(idx)
	var date string
	if v, ok := raw["expireKESdate"]; ok && json.Unmarshal(v, &date) == nil && loc != nil {
		if t, err := time.ParseInLocation(ExpireDateLayout, strings.TrimSpace(date), loc); err == nil && zoneOf(t, loc) {
			e.ExpireKESDate, dateKnown = t, true
		}
	}
	return e, dateKnown, nil
}

// zoneOf reports whether the zone t was read with is the zone loc has at t: a
// zone abbreviation loc does not know is read with offset zero, which is wrong
// wherever the abbreviation is not UTC.
func zoneOf(t time.Time, loc *time.Location) bool {
	name, off := t.Zone()
	if name == "UTC" && off == 0 {
		return true
	}
	lname, loff := t.In(loc).Zone()
	return name == lname && off == loff
}

// KesExpiryTime is when the period expire begins, the first in which a key
// issued expire-maxKESEvolutions periods before can no longer sign. It inverts
// KesPeriod, including upstream's slot-length factor (SPO-04d-INV-001).
//
// spec: SPO-Xcustody-INV-025
func KesExpiryTime(g chain.Genesis, expire uint64) (time.Time, error) {
	secs, err := slotSeconds(g)
	if err != nil {
		return time.Time{}, err
	}
	per, err := kesPeriodSlots(g, secs)
	if err != nil {
		return time.Time{}, err
	}
	if expire > math.MaxUint64/per {
		return time.Time{}, errors.New("the KES period is beyond any slot")
	}
	return g.SlotTime(expire * per)
}

// KesPeriodAt is the KES period at a time.
func KesPeriodAt(g chain.Genesis, t time.Time) (uint64, error) {
	slot, err := g.SlotAt(t)
	if err != nil {
		return 0, err
	}
	return KesPeriod(g, slot)
}
