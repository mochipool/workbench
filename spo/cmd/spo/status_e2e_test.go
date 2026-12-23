package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
)

// statusOut is the part of `spo status --format json` these tests read.
type statusOut struct {
	Version int    `json:"version"`
	Worst   string `json:"worst"`
	Pools   []struct {
		Name            string   `json:"name"`
		Severity        string   `json:"severity"`
		Key             *int     `json:"key"`
		ExpirePeriod    *uint64  `json:"expirePeriod"`
		ExpiresAt       *string  `json:"expiresAt"`
		DaysLeft        *int     `json:"daysLeft"`
		ExpirySource    string   `json:"expirySource"`
		CertCounter     *uint64  `json:"certCounter"`
		NextCertCounter *uint64  `json:"nextCertCounter"`
		WaitingKey      *int     `json:"waitingKey"`
		Next            []string `json:"next"`
	} `json:"pools"`
	Pending struct {
		Count int `json:"count"`
	} `json:"pending"`
	Mail struct {
		Read  bool   `json:"read"`
		Error string `json:"error"`
	} `json:"mail"`
	Workspace struct {
		Kind       string  `json:"kind"`
		Policy     string  `json:"policy"`
		Slots      int     `json:"slots"`
		Recovery   bool    `json:"recovery"`
		Checkpoint *string `json:"checkpoint"`
	} `json:"workspace"`
}

func parseStatus(t *testing.T, out string) statusOut {
	t.Helper()
	var s statusOut
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return s
}

// On a real sealed workspace whose pool's KES key and certificate were made by the
// commands, spo status shows the expiry from the network's genesis values and the
// next counter, with the passphrase on a descriptor; --check exits 0; a second KES
// key that waits for its certificate is said; nothing is written.
//
// spec: SPO-Xcustody-IF-017, SPO-Xcustody-IF-018, SPO-Xcustody-INV-025, SPO-Xcustody-MODE-006
func TestStatusOfASealedWorkspaceShowsTheKesExpiry(t *testing.T) {
	dir := copyWorkspace(t)
	genesis := writeGenesis(t)
	step := func(args ...string) string {
		t.Helper()
		out, err := withPass(t, dir, testPass, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	step("pool", "keys", "generate", poolName)
	step("pool", "kes", "generate", poolName)
	step("pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", genesis)

	// the files, not the directory: opening a workspace makes and removes its scratch
	// file there, for spo list as well
	filesOnly := func(fp string) string {
		var keep []string
		for _, l := range strings.Split(fp, "\n") {
			if !strings.HasPrefix(l, ". ") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	before := treeFingerprint(t, dir)
	s := parseStatus(t, step("status", "--format", "json"))
	if s.Version != 1 || s.Worst != "ok" || len(s.Pools) != 1 {
		t.Fatalf("%+v", s)
	}
	p := s.Pools[0]
	// preview: KES periods of 129600 s (1.5 days), 62 of them
	if p.Name != poolName || p.Severity != "ok" || p.Key == nil || *p.Key != 0 || p.ExpirySource != "genesis" ||
		p.CertCounter == nil || *p.CertCounter != 0 || p.NextCertCounter == nil || *p.NextCertCounter != 1 || p.WaitingKey != nil {
		t.Fatalf("%+v", p)
	}
	at, err := time.Parse(time.RFC3339, *p.ExpiresAt)
	if left := time.Until(at); err != nil || left < 91*24*time.Hour || left > 93*24*time.Hour+time.Hour || *p.DaysLeft < 91 || *p.DaysLeft > 93 {
		t.Errorf("expires %v (%v), %d days left", *p.ExpiresAt, err, *p.DaysLeft)
	}
	if s.Workspace.Kind != "directory" || s.Workspace.Slots < 2 || !s.Workspace.Recovery || s.Workspace.Checkpoint != nil {
		t.Errorf("workspace: %+v", s.Workspace)
	}
	if out, err := withPass(t, dir, testPass, "status", "--check"); err != nil || !strings.Contains(out, "Nothing needs attention.") {
		t.Errorf("--check: %v\n%s", err, out)
	}
	// 92 days left is soon with a threshold of 100 days
	if _, err := withPass(t, dir, testPass, "status", "--check", "--soon-days", "100"); cli.ExitCode(err) != cli.ExitStatusSoon {
		t.Errorf("--soon-days 100: %v", err)
	}
	if got := filesOnly(treeFingerprint(t, dir)); got != filesOnly(before) {
		t.Errorf("spo status changed the workspace:\n%s\n--- now\n%s", before, got)
	}

	step("pool", "kes", "generate", poolName)
	s = parseStatus(t, step("status", "--format", "json"))
	if p := s.Pools[0]; p.WaitingKey == nil || *p.WaitingKey != 1 || *p.Key != 0 || strings.Join(p.Next, " ") != "pool opcert issue "+poolName {
		t.Errorf("after a second KES key: %+v", p)
	}
}

// A sealed layout opened read-only shows the same overview.
//
// spec: SPO-Xcustody-IF-017
func TestStatusOfALayoutOpenedReadOnly(t *testing.T) {
	isolateTmp(t)
	ws := copyWorkspace(t)
	for _, c := range [][]string{{"pool", "keys", "generate", poolName}, {"pool", "kes", "generate", poolName}} {
		if out, err := withPass(t, ws, testPass, c...); err != nil {
			t.Fatalf("%v: %v\n%s", c, err, out)
		}
	}
	root := filepath.Join(t.TempDir(), "layout")
	pin := exportLayout(t, ws, root)
	before := treeFingerprint(t, root)
	out, err, _ := openCmd(t, root, pin, "status", "--format", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s := parseStatus(t, out[strings.Index(out, "{"):])
	if len(s.Pools) != 1 || s.Pools[0].Severity != "unknown" || s.Pools[0].WaitingKey == nil || s.Workspace.Kind != "layout" {
		t.Errorf("%+v\n%s", s, out)
	}
	if got := treeFingerprint(t, root); got != before {
		t.Error("the layout directory changed")
	}
}
