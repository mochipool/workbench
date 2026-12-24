package custody

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// The file and --unlock choose the credential, and what cannot work is refused here,
// where nothing can have been asked yet.
//
// spec: SPO-Xunlock-INV-805
func TestOnePlaceChoosesTheCredential(t *testing.T) {
	unreadable := errors.New("not a workspace")
	files := map[string]custodyport.WorkspaceInfo{
		"standard": {Policy: "standard", Slots: []custodyport.Slot{{Kind: "passphrase"}, {Kind: "recovery"}}},
		"mixed":    {Policy: "standard", Slots: []custodyport.Slot{{Kind: "passphrase"}, {Kind: "fido2-hmac"}}},
		"hardware": {Policy: "hardware", Slots: []custodyport.Slot{{Kind: "fido2-hmac"}, {Kind: "composite"}}},
		"strict":   {Policy: "strict", Slots: []custodyport.Slot{{Kind: "fido2-hmac"}}},
		"vault":    {Policy: "standard", Slots: []custodyport.Slot{{Kind: "passphrase"}, {Kind: "composite", Factors: []string{"passphrase", "backend"}}}},
	}
	describe := func(p string) (custodyport.WorkspaceInfo, error) {
		if i, ok := files[p]; ok {
			return i, nil
		}
		return custodyport.WorkspaceInfo{}, unreadable
	}
	all := Choice{Describe: describe, HasFactors: true, HasBackend: true}
	none := Choice{Describe: describe}
	blind := Choice{HasFactors: true, HasBackend: true}
	const pass, factors = "passphrase", "factors"
	for _, c := range []struct {
		with         Choice
		unlock, file string
		want         string // or a part of the refusal
	}{
		{all, "", "standard", pass}, {all, "", "mixed", pass}, {all, "", "vault", pass}, {all, "", "hardware", factors}, {all, "", "strict", factors},
		{all, "passphrase", "standard", pass}, {all, "passphrase", "hardware", "the policy hardware and no passphrase slot"}, {all, "passphrase", "strict", "the policy strict and no passphrase slot"},
		{all, "fido2", "mixed", factors}, {all, "fido2", "standard", factors}, {all, "recovery-composite", "hardware", factors},
		{all, "backend", "vault", factors}, {all, "backend", "hardware", "no slot of this workspace has a Vault or KMS factor"},
		{all, "other", "none", `--unlock "other": use`}, {all, "", "none", "not a workspace"}, {all, "backend", "none", "not a workspace"},
		{none, "", "standard", pass}, {none, "", "hardware", "no FIDO2 factor source"}, {none, "fido2", "mixed", "no FIDO2 factor source"},
		{none, "passphrase", "hardware", "no passphrase slot"}, {none, "backend", "vault", "no Vault or KMS client"},
		{blind, "", "hardware", pass}, {blind, "passphrase", "hardware", pass}, {blind, "fido2", "x", "--unlock fido2 is not available in this build"},
		{blind, "backend", "x", "--unlock backend is not available in this build"}, {blind, "other", "x", `--unlock "other": use`},
	} {
		c.with.Unlock = c.unlock
		by, err := c.with.ForFile(c.file)
		got := pass
		if by {
			got = factors
		}
		if err != nil {
			got = err.Error()
		}
		if got != c.want && (err == nil || !strings.Contains(got, c.want)) {
			t.Errorf("--unlock %q for %s: %s, want %s", c.unlock, c.file, got, c.want)
		}
	}

	// a backup is restored by its own policy, whatever --unlock says of the workspace
	for _, unlock := range []string{"", "passphrase", "fido2", "other"} {
		for file, want := range map[string]bool{"standard": false, "mixed": false, "vault": false, "hardware": true, "strict": true} {
			if by, err := (Choice{Describe: describe, Unlock: unlock}).ForBackup(file); by != want || err != nil {
				t.Errorf("a %s backup with --unlock %q: %v %v", file, unlock, by, err)
			}
		}
	}
	if _, err := all.ForBackup("none"); !errors.Is(err, unreadable) || !strings.HasPrefix(err.Error(), "the backup cannot be read as a workspace: ") {
		t.Error(err)
	}
	if by, err := (Choice{}).ForBackup("none"); by || err != nil {
		t.Errorf("%v %v", by, err)
	}
}
