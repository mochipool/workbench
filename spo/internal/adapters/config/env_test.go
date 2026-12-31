package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withEnv(t *testing.T, env map[string]string) {
	t.Helper()
	old := lookupEnv
	lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	t.Cleanup(func() { lookupEnv = old })
}

func write(t *testing.T, p, text string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// spec: SPO-Xcustody-IF-021
func TestWhereTheSettingsAre(t *testing.T) {
	dir := t.TempDir()
	const text = "network = \"preview\"\nmode = \"offline\"\n"
	withEnv(t, nil)
	if got := Path(dir); got != filepath.Join(dir, "config.toml") {
		t.Errorf("a new workspace: %s", got)
	}
	write(t, filepath.Join(dir, "spo.toml"), text)
	c, err := Load(dir)
	if err != nil || c.Network != "preview" {
		t.Fatalf("the file of an earlier version: %+v %v", c, err)
	}
	c.Mode = ModeOnline
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "spo.toml")); !strings.Contains(string(b), `"online"`) {
		t.Errorf("the change is not in the file that is read: %s", b)
	}
	write(t, filepath.Join(dir, "config.toml"), strings.Replace(text, "preview", "preprod", 1))
	if c, err := Load(dir); err != nil || c.Network != "preprod" {
		t.Errorf("both files: %+v %v", c, err)
	}
	other := filepath.Join(t.TempDir(), "mine.toml")
	write(t, other, strings.Replace(text, "preview", "mainnet", 1))
	withEnv(t, map[string]string{"SPO_CONFIG": other})
	if c, err := Load(dir); err != nil || c.Network != "mainnet" {
		t.Errorf("SPO_CONFIG: %+v %v", c, err)
	}
}

// spec: SPO-Xcustody-IF-022
func TestTheEnvironmentOverTheFile(t *testing.T) {
	dir := t.TempDir()
	withEnv(t, map[string]string{"SPO_TUI_THEME": "dark"})
	if _, err := Load(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file and no network: %v", err)
	}
	withEnv(t, map[string]string{"SPO_NETWORK": "preview"})
	if c, err := Load(dir); err != nil || c.Network != "preview" || c.Mode != ModeOffline {
		t.Fatalf("no file: %+v %v", c, err)
	}

	p := filepath.Join(dir, "config.toml")
	write(t, p, "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"https://a.example\"\n")
	withEnv(t, map[string]string{"SPO_KOIOS_URL": "https://b.example", "SPO_TUI_IDLE_LOCK": "3", "SPO_PROVIDER_SAME_HOST_OK": "true", "SPO_TUI_THEME": ""})
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Koios.URL != "https://b.example" || c.TUI == nil || *c.TUI.IdleLock != 3 || !c.SameHostOK || c.TUI.Theme != "" {
		t.Errorf("%+v", c)
	}
	c.Mode = ModeOffline
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if s := string(b); !strings.Contains(s, "a.example") || strings.Contains(s, "b.example") || strings.Contains(s, "tui") || strings.Contains(s, "same_host") || !strings.Contains(s, `"offline"`) {
		t.Errorf("what a variable said was written down, or the change was not:\n%s", s)
	}
	c.Koios.URL = "https://c.example"
	if err := Save(dir, c); err == nil || !strings.Contains(err.Error(), "SPO_KOIOS_URL") {
		t.Errorf("a change that a variable hides: %v", err)
	}
	if after, _ := os.ReadFile(p); string(after) != string(b) {
		t.Error("the refused change was written")
	}

	for k, v := range map[string]string{"SPO_TUI_IDLE_LOCK": "soon", "SPO_PROVIDER_SAME_HOST_OK": "yes", "SPO_TUI_THEME": "pink", "SPO_NETWORK": "moon"} {
		withEnv(t, map[string]string{k: v})
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), k) || strings.Contains(err.Error(), "line 0") {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
}

// Every key that a file can have has a variable, so that none is left out when one is added.
//
// spec: SPO-Xcustody-IF-022
func TestEverySettingHasAVariable(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range settings {
		if seen[s.variable()] {
			t.Errorf("%s names two settings", s.variable())
		}
		seen[s.variable()] = true
		v := value{kind: s.kind, s: "x", i: 1}
		doc := &document{}
		doc.set(setting{"", "network", kindString}, value{s: "preview"})
		doc.set(s, v)
		if _, err := decode(doc, true); err != nil && strings.Contains(err.Error(), "unknown") {
			t.Errorf("%s: %v", s.variable(), err)
		}
	}
	for _, name := range []string{"SPO_STORE", "SPO_DEVICE", "SPO_CONFIG", "SPO_WORKSPACE", "SPO_TOOLCHAIN"} {
		if seen[name] {
			t.Errorf("%s has another meaning", name)
		}
	}
}

// spec: SPO-Xcustody-IF-021
func TestInitCompletesSettingsWithoutANetwork(t *testing.T) {
	dir := t.TempDir()
	withEnv(t, nil)
	p := filepath.Join(dir, "config.toml")
	write(t, p, "\n[tui]\ntheme = \"dark\"\n")
	if _, err := Load(dir); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), "spo init") {
		t.Fatalf("%v", err)
	}
	if err := Create(dir, Config{Network: "preview", Mode: ModeLight, Koios: &Koios{}}); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil || c.Network != "preview" || c.Koios == nil || c.TUI == nil || c.TUI.Theme != "dark" {
		t.Errorf("%+v %v", c, err)
	}
	if err := Create(dir, Config{Network: "mainnet", Mode: ModeOffline}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a whole file was replaced: %v", err)
	}
}
