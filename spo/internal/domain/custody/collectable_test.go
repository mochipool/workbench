package custody

import "testing"

// spec: SPO-Xparty-PRE-600, SPO-Xparty-SEC-600
func TestOnlyAStakeKeyIsAskedOverASession(t *testing.T) {
	seen := map[string]Role{}
	for _, r := range Roles() {
		if r.SignsOverSession() != (r == RoleStake) {
			t.Errorf("%s: over a session %v", r, r.SignsOverSession())
		}
		if r.SignsOverSession() && !r.SignsElsewhere() {
			t.Errorf("%s signs over a session and not elsewhere", r)
		}
		s := r.SlotSuffix()
		if o, dup := seen[s]; dup && s != "" {
			t.Errorf("%s and %s have one ending", r, o)
		}
		seen[s] = r
		if s != "" && !r.SignsElsewhere() {
			t.Errorf("%s has an ending and signs no transaction elsewhere", r)
		}
	}
	for _, r := range []Role{RoleKES, RoleVRF, Role("something new")} {
		if r.SignsElsewhere() || r.SignsOverSession() {
			t.Errorf("%s signs elsewhere", r)
		}
	}
}
