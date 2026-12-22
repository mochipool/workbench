package custody

import (
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

func info(policy string, slots ...custodyport.Slot) custodyport.WorkspaceInfo {
	return custodyport.WorkspaceInfo{Policy: policy, Slots: slots}
}

func refused(t *testing.T, name string, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("%s: %v, want %q", name, err, want)
	}
}

// spec: SPO-Xunlock-PRE-806
func TestWhichRotationIsRefusedBeforeAnythingIsAsked(t *testing.T) {
	one, two := custodyport.Slot{ID: []byte{0xAB, 1}, Kind: "fido2-hmac"}, custodyport.Slot{ID: []byte{0xCD, 2}, Kind: "fido2-hmac"}
	for _, tc := range []struct {
		name string
		r    Rotation
		want string // "" when it goes on
		plan RotationPlan
	}{
		{"standard to standard", Rotation{Now: info("standard"), Policy: "standard"}, "", RotationPlan{}},
		{"standard to hardware", Rotation{Now: info("standard"), Policy: "hardware", SessionDevice: "d", NewRecovery: "r"}, "", RotationPlan{Daily: "d"}},
		{"with a new daily one", Rotation{Now: info("standard"), Policy: "hardware", SessionDevice: "d", NewDaily: "n", NewRecovery: "r"}, "", RotationPlan{Daily: "n", DailyIsNew: true}},
		{"no recovery authenticator", Rotation{Now: info("standard"), Policy: "hardware", SessionDevice: "d"}, "needs a second authenticator", RotationPlan{}},
		{"one authenticator for both", Rotation{Now: info("standard"), Policy: "hardware", SessionDevice: "d", NewRecovery: "d"}, "must be a different device", RotationPlan{}},
		{"strict unconfirmed", Rotation{Now: info("standard"), Policy: "strict", SessionDevice: "d"}, "--yes-strict", RotationPlan{}},
		{"strict", Rotation{Now: info("standard"), Policy: "strict", SessionDevice: "d", YesStrict: true}, "", RotationPlan{Daily: "d"}},
		{"strict is not loosened", Rotation{Now: info("strict"), Policy: "standard"}, "does not loosen it", RotationPlan{}},
		{"strict to strict", Rotation{Now: info("strict", one, two), Policy: "strict", SessionDevice: "d", YesStrict: true, YesRemove: []string{"AB01", "cd02"}}, "",
			RotationPlan{Daily: "d", Removes: []custodyport.Slot{one, two}}},
		{"hardware", Rotation{Now: info("hardware"), Policy: "hardware", SessionDevice: "d", NewRecovery: "r"}, "", RotationPlan{Daily: "d", CurrentRecovery: "r"}},
		{"hardware to standard", Rotation{Now: info("hardware"), Policy: "standard", SessionDevice: "d"}, "give --current-recovery-device", RotationPlan{}},
		{"the daily one as recovery", Rotation{Now: info("hardware"), Policy: "standard", SessionDevice: "d", CurrentRecovery: "d"}, "different device from the daily", RotationPlan{}},
		{"the recovery one as daily", Rotation{Now: info("hardware"), Policy: "hardware", SessionDevice: "d", NewDaily: "c", CurrentRecovery: "c", NewRecovery: "r"}, "kept apart from the daily one", RotationPlan{}},
		{"a recovery", Rotation{Now: info("hardware"), Policy: "hardware", RecoverySession: true, SessionDevice: "c", NewDaily: "n", NewRecovery: "r"}, "",
			RotationPlan{Daily: "n", DailyIsNew: true, CurrentRecovery: "c", SessionIsRecovery: true}},
		{"a recovery with no daily one", Rotation{Now: info("hardware"), Policy: "hardware", RecoverySession: true, SessionDevice: "c", NewRecovery: "r"}, "name the new daily authenticator", RotationPlan{}},
		{"a recovery with two", Rotation{Now: info("hardware"), Policy: "hardware", RecoverySession: true, SessionDevice: "c", NewDaily: "n", NewRecovery: "r", CurrentRecovery: "x"}, "must not name another", RotationPlan{}},
	} {
		p, err := tc.r.Plan()
		refused(t, tc.name, err, tc.want)
		if err == nil && (p.Daily != tc.plan.Daily || p.DailyIsNew != tc.plan.DailyIsNew || p.CurrentRecovery != tc.plan.CurrentRecovery || p.SessionIsRecovery != tc.plan.SessionIsRecovery || len(p.Removes) != len(tc.plan.Removes)) {
			t.Errorf("%s: %+v", tc.name, p)
		}
	}
	// the operator is warned about the slots up to the one that is not confirmed
	p, err := Rotation{Now: info("strict", one, two, one), Policy: "strict", YesStrict: true, YesRemove: []string{"ab01"}}.Plan()
	refused(t, "an unconfirmed slot", err, "--yes-remove cd02 (slot fido2-hmac)")
	if len(p.Removes) != 2 {
		t.Errorf("%+v", p.Removes)
	}
	for _, c := range []struct {
		from, to string
		want     bool
	}{{"standard", "standard", false}, {"standard", "hardware", true}, {"hardware", "standard", true}, {"strict", "strict", true}} {
		if NeedsAuthenticator(c.from, c.to) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

// spec: SPO-Xunlock-OUT-024
func TestTheLastSlotOfAKindStays(t *testing.T) {
	slot := func(id byte, kind string, factors ...string) custodyport.Slot {
		return custodyport.Slot{ID: []byte{id, id}, Kind: kind, Factors: factors}
	}
	pass, rec, key := slot(0x10, "passphrase"), slot(0x20, "recovery"), slot(0x31, "fido2-hmac", "fido2")
	key2, comp := slot(0x32, "fido2-hmac", "fido2"), slot(0x40, "composite", "recovery", "fido2")
	for _, tc := range []struct {
		name string
		r    Removal
		want string
	}{
		{"a convenience", Removal{Now: info("standard", pass, rec, key), Prefix: "31"}, ""},
		{"the last passphrase", Removal{Now: info("standard", pass, rec, key), Prefix: "1010"}, "last passphrase slot"},
		{"the recovery key", Removal{Now: info("standard", pass, rec, key), Prefix: "20"}, "only way to recover"},
		{"one of two", Removal{Now: info("hardware", key, key2, comp), Prefix: "32", NewRecovery: "r"}, ""},
		{"with no recovery authenticator", Removal{Now: info("hardware", key, key2, comp), Prefix: "32"}, "give --recovery-device"},
		{"the last daily one", Removal{Now: info("hardware", key, comp), Prefix: "31", NewRecovery: "r"}, "last slot that opens"},
		{"the recovery composite", Removal{Now: info("hardware", key, comp), Prefix: "40", NewRecovery: "r"}, "only way to recover"},
		{"two of them", Removal{Now: info("strict", key, key2), Prefix: "3"}, "2 slots"},
		{"none of them", Removal{Now: info("strict", key, key2), Prefix: "9"}, "no slot"},
		{"no name", Removal{Now: info("strict", key, key2)}, "no slot"},
	} {
		s, cur, err := tc.r.Plan()
		refused(t, tc.name, err, tc.want)
		if err == nil && (len(s.ID) == 0 || cur != tc.r.NewRecovery) {
			t.Errorf("%s: %+v %q", tc.name, s, cur)
		}
	}
}

func TestWhatAPolicyRulesOut(t *testing.T) {
	refused(t, "", CheckBackendFactor("standard", true), "")
	refused(t, "", CheckBackendFactor("strict", false), "")
	refused(t, "", CheckBackendFactor("hardware", true), "not hardware: nothing was asked")
	refused(t, "", CheckRecoverable("standard"), "")
	refused(t, "", CheckRecoverable("hardware"), "--unlock recovery-composite")
	refused(t, "", CheckRecoverable("strict"), "no recovery path")
}
