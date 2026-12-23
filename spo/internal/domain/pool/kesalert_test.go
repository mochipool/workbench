package pool

import (
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// spec: SPO-Xcustody-INV-024
func TestKesSeverityBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	th := DefaultKesThresholds()
	for _, c := range []struct {
		name string
		left time.Duration
		zero bool
		want KesSeverity
	}{
		{"no end known", 0, true, KesUnknown},
		{"long ago", -40 * day, false, KesExpired},
		{"a moment ago", -time.Nanosecond, false, KesExpired},
		{"exactly now", 0, false, KesExpired},
		{"a moment left", time.Nanosecond, false, KesUrgent},
		{"one day", day, false, KesUrgent},
		{"exactly three days", 3 * day, false, KesUrgent},
		{"three days and a moment", 3*day + time.Nanosecond, false, KesSoon},
		{"a week", 7 * day, false, KesSoon},
		{"exactly fourteen days", 14 * day, false, KesSoon},
		{"fourteen days and a moment", 14*day + time.Nanosecond, false, KesOK},
		{"ninety days", 90 * day, false, KesOK},
	} {
		exp := now.Add(c.left)
		if c.zero {
			exp = time.Time{}
		}
		if got := th.Severity(exp, now); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// other thresholds move the boundaries
	th2, err := KesThresholdsInDays(30, 10)
	if err != nil {
		t.Fatal(err)
	}
	if th2.Severity(now.Add(20*day), now) != KesSoon || th2.Severity(now.Add(10*day), now) != KesUrgent || th2.Severity(now.Add(31*day), now) != KesOK {
		t.Error("the thresholds given are not the ones applied")
	}
}

// spec: SPO-Xcustody-INV-024
func TestTheWorstSeverity(t *testing.T) {
	for _, c := range []struct {
		in   []KesSeverity
		want KesSeverity
	}{
		{nil, KesOK},
		{[]KesSeverity{KesOK, KesOK}, KesOK},
		{[]KesSeverity{KesOK, KesSoon}, KesSoon},
		{[]KesSeverity{KesUrgent, KesSoon}, KesUrgent},
		{[]KesSeverity{KesUrgent, KesUnknown}, KesUnknown},
		{[]KesSeverity{KesExpired, KesUnknown, KesOK}, KesExpired},
		{[]KesSeverity{"nonsense"}, "nonsense"},
	} {
		if got := WorstKes(c.in...); got != c.want {
			t.Errorf("%v: %s, want %s", c.in, got, c.want)
		}
	}
	if KesSeverity("nonsense").rank() != KesUnknown.rank() {
		t.Error("a word that is no severity must count as unknown, not as ok")
	}
}

// spec: SPO-Xcustody-IF-019
func TestKesThresholdsAreChecked(t *testing.T) {
	for _, c := range []struct {
		soon, urgent int
		ok           bool
	}{
		{14, 3, true}, {2, 1, true}, {MaxThresholdDays, 1, true},
		{3, 3, false}, {3, 14, false}, {14, 0, false}, {0, 0, false}, {-1, -5, false}, {14, -1, false}, {MaxThresholdDays + 1, 3, false},
	} {
		th, err := KesThresholdsInDays(c.soon, c.urgent)
		if (err == nil) != c.ok {
			t.Errorf("soon %d urgent %d: %v", c.soon, c.urgent, err)
		}
		if err != nil && !errors.Is(err, ErrThresholds) {
			t.Errorf("not ErrThresholds: %v", err)
		}
		if c.ok {
			if s, u := th.Days(); s != c.soon || u != c.urgent {
				t.Errorf("days %d %d", s, u)
			}
		}
	}
}

func TestDaysLeftRoundsDown(t *testing.T) {
	day := 24 * time.Hour
	for left, want := range map[time.Duration]int{0: 0, day - 1: 0, day: 1, 3*day + 23*time.Hour: 3, -time.Second: -1, -day: -1, -day - 1: -2} {
		if got := DaysLeft(left); got != want {
			t.Errorf("%s: %d, want %d", left, got, want)
		}
	}
}

// spec: SPO-Xcustody-INV-025
func TestParseKesExpiryReadsWhatIssueWrote(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	at := time.Date(2027, 3, 4, 5, 6, 7, 0, loc)
	e := KesExpiry{LatestKESFileIndex: 7, CurrentKESPeriod: 812, ExpireKESPeriod: 874, ExpireKESDate: at}
	b := []byte(`{
	"latestKESfileindex": "007",
	"currentKESperiod": "812",
	"expireKESperiod": "874",
	"expireKESdate": "` + at.Format(ExpireDateLayout) + `"
}
`)
	got, known, err := ParseKesExpiry(b, loc)
	if err != nil || !known || got.LatestKESFileIndex != 7 || got.CurrentKESPeriod != 812 || got.ExpireKESPeriod != 874 || !got.ExpireKESDate.Equal(e.ExpireKESDate) {
		t.Fatalf("%+v %v %v", got, known, err)
	}
	// what JSON() writes reads back in UTC as well
	utc := KesExpiry{LatestKESFileIndex: 1, CurrentKESPeriod: 2, ExpireKESPeriod: 64, ExpireKESDate: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	if got, known, err := ParseKesExpiry([]byte(`{"latestKESfileindex":1,"currentKESperiod":2,"expireKESperiod":64,"expireKESdate":"Sat Jan  2 03:04:05 UTC 2027"}`), time.UTC); err != nil || !known || !got.ExpireKESDate.Equal(utc.ExpireKESDate) {
		t.Fatalf("numbers and UTC: %+v %v %v", got, known, err)
	}
}

// A date in a zone this computer does not have, or one in another locale, cannot be
// placed in time: the periods are still read, the date is not guessed.
//
// spec: SPO-Xcustody-INV-025
func TestParseKesExpiryDoesNotGuessADate(t *testing.T) {
	for _, date := range []string{"Thu Mar  4 05:06:07 XYZ 2027", "jeu. 4 mars 2027 05:06:07 CET", "", "Thu Mar  4 05:06:07 CET 2027"} {
		b := []byte(`{"latestKESfileindex":"003","currentKESperiod":"10","expireKESperiod":"72","expireKESdate":"` + date + `"}`)
		got, known, err := ParseKesExpiry(b, time.UTC)
		if err != nil || known || !got.ExpireKESDate.IsZero() || got.ExpireKESPeriod != 72 || got.LatestKESFileIndex != 3 {
			t.Errorf("%q: %+v %v %v", date, got, known, err)
		}
	}
	for _, bad := range []string{``, `[]`, `{}`, `{"latestKESfileindex":"x","currentKESperiod":"1","expireKESperiod":"2"}`,
		`{"latestKESfileindex":"1","currentKESperiod":"-1","expireKESperiod":"2"}`, `{"latestKESfileindex":"1","currentKESperiod":"1"}`,
		`{"latestKESfileindex":"99999999999","currentKESperiod":"1","expireKESperiod":"2"}`} {
		if _, _, err := ParseKesExpiry([]byte(bad), time.UTC); !errors.Is(err, ErrBadKesExpiry) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// spec: SPO-Xcustody-INV-025
func TestKesExpiryTimeInvertsThePeriod(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := chain.Genesis{SystemStart: start, SlotLength: time.Second, SlotsPerKESPeriod: 129600, MaxKESEvolutions: 62}
	at, err := KesExpiryTime(g, 100)
	if err != nil || !at.Equal(start.Add(100*129600*time.Second)) {
		t.Fatalf("%s %v", at, err)
	}
	p, err := KesPeriodAt(g, at)
	if err != nil || p != 100 {
		t.Fatalf("the period at the expiry is %d (%v)", p, err)
	}
	if p, _ := KesPeriodAt(g, at.Add(-time.Second)); p != 99 {
		t.Errorf("a second before: %d", p)
	}
	for _, bad := range []chain.Genesis{{SystemStart: start, SlotLength: time.Second}, {SystemStart: start, SlotsPerKESPeriod: 10}, {SlotLength: time.Second, SlotsPerKESPeriod: 10, NoSlotTime: "no byron era"}} {
		if _, err := KesExpiryTime(bad, 3); err == nil {
			t.Errorf("%+v: no error", bad)
		}
	}
	if _, err := KesExpiryTime(g, 1<<62); err == nil {
		t.Error("a period beyond any slot")
	}
	// a genesis file whose slotsPerKESPeriod times the slot length wraps to zero
	// or to a small number is refused: it neither divides by zero nor misplaces
	// the period
	for _, per := range []uint64{1 << 63, 1<<63 + 5} {
		wrap := chain.Genesis{SystemStart: start, SlotLength: 2 * time.Second, SlotsPerKESPeriod: per}
		if _, err := KesExpiryTime(wrap, 3); err == nil {
			t.Errorf("slotsPerKESPeriod %d with two-second slots: no error", per)
		}
		if _, err := KesPeriod(wrap, 1000); err == nil {
			t.Errorf("KesPeriod with slotsPerKESPeriod %d and two-second slots: no error", per)
		}
	}
}
