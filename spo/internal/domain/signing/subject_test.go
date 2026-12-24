package signing

import "testing"

// The form is stored in the outbox, and two slots never share a subject.
func TestASubjectIsReadAsItWasMade(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range []struct {
		session string
		slot    int
		want    string
	}{{"", 0, ""}, {"c1c1", 0, "c1c1/0"}, {"c1c1", 4, "c1c1/4"}, {"c1c1", 41, "c1c1/41"}, {"c1", 4, "c1/4"}, {"", 4, "/4"}, {"a/1", 2, "a/1/2"}, {"a", -1, "a/-1"}} {
		got := Subject(c.session, c.slot)
		if got != c.want || seen[got] {
			t.Errorf("%q %d: %q, want %q, alone", c.session, c.slot, got, c.want)
		}
		seen[got] = true
		if session, slot := ReadSubject(got); session != c.session || slot != c.slot {
			t.Errorf("%q is read as %q %d", got, session, slot)
		}
	}
	if session, slot := ReadSubject("other words"); session != "other words" || slot != 0 {
		t.Errorf("%q %d", session, slot)
	}
}
