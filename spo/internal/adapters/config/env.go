package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The settings come from the file, and a variable of the environment wins over the
// file. EnvFile names the file; every other variable is SPO_, the section and the key
// in capitals: SPO_NETWORK, SPO_KOIOS_URL, SPO_TUI_THEME. With SPO_NETWORK set there
// need be no file at all. [store] is not among them: SPO_STORE and SPO_DEVICE are its
// variables.
//
// spec: SPO-Xcustody-IF-021, SPO-Xcustody-IF-022

const (
	// EnvFile names the settings file, in place of FileName in the workspace directory.
	EnvFile   = "SPO_CONFIG"
	envPrefix = "SPO_"
)

// lookupEnv is the process environment (a test's seam).
var lookupEnv = os.LookupEnv

// ErrIncomplete: the file has settings, but not of which network the workspace is.
var ErrIncomplete = errors.New("missing key \"network\"")

// Path is the settings file of a workspace directory: the one SPO_CONFIG names, else
// config.toml; else the spo.toml that an earlier version wrote, when only that is there.
func Path(dir string) string {
	if p, ok := lookupEnv(EnvFile); ok && p != "" {
		return p
	}
	p := filepath.Join(dir, FileName)
	if _, err := os.Lstat(p); err != nil {
		old := filepath.Join(dir, oldFileName)
		if _, err := os.Lstat(old); err == nil {
			return old
		}
	}
	return p
}

type setting struct {
	section, key string
	kind         valueKind
}

func (s setting) variable() string {
	name := s.key
	if s.section != "" {
		name = s.section + "_" + s.key
	}
	return envPrefix + strings.ToUpper(name)
}

func (s setting) String() string {
	if s.section == "" {
		return s.key
	}
	return "[" + s.section + "] " + s.key
}

// settings are the keys that a variable can give.
var settings = func() []setting {
	var out []setting
	add := func(section string, kind valueKind, keys ...string) {
		for _, k := range keys {
			out = append(out, setting{section, k, kind})
		}
	}
	add("", kindString, "network", "mode")
	add("koios", kindString, "url", "parameters_url")
	add("ogmios", kindString, "url", "token_record")
	add("node", kindString, "address")
	add("node", kindInt, "timeout_seconds")
	add("provider", kindString, "order")
	add("provider", kindBool, "same_host_ok")
	add("hardware", kindInt, "wait_seconds")
	add("hardware", kindString, "min_ledger", "min_trezor", "min_keystone")
	for _, s := range []string{"handles", "catalyst", "registry", "tickers"} {
		add(s, kindString, "url")
	}
	add("ipfs", kindString, "gateway")
	add("party", kindString, "inbox", "outbox")
	add("mail", kindBool, "hold_padding")
	add("tui", kindInt, "idle_lock")
	add("tui", kindString, "locked_session", "theme", "glyphs", "motion", "cards", "activity", "companion")
	add("tailcat", kindInt, "port")
	add("tailcat", kindString, "derp_map_url", "relay")
	for name, fields := range map[string][][2]any{"vault": (&Vault{}).fields(), "kms": (&KMS{}).fields()} {
		for _, f := range fields {
			kind := kindString
			switch f[1].(type) {
			case *int:
				kind = kindInt
			case *bool:
				kind = kindBool
			}
			add(name, kind, f[0].(string))
		}
	}
	return out
}()

// fromEnv is the value the environment gives a setting. An empty variable gives none.
func (s setting) fromEnv() (value, bool, error) {
	text, ok := lookupEnv(s.variable())
	if !ok || text == "" {
		return value{}, false, nil
	}
	v := value{kind: s.kind, s: text}
	var err error
	switch s.kind {
	case kindInt:
		v.s = ""
		if v.i, err = strconv.ParseInt(text, 10, 64); err != nil {
			return v, false, fmt.Errorf("%s must be a whole number", s.variable())
		}
	case kindBool:
		v.s = ""
		if text != "true" && text != "false" {
			return v, false, fmt.Errorf("%s must be true or false", s.variable())
		}
		v.b = text == "true"
	}
	return v, true, nil
}

func (d *document) section(name string) *section {
	for _, s := range d.sections {
		if s.name == name {
			return s
		}
	}
	return nil
}

func (s *section) find(key string) int {
	if s == nil {
		return -1
	}
	return slices.IndexFunc(s.entries, func(e entry) bool { return e.key == key })
}

func (d *document) set(s setting, v value) {
	sec := d.section(s.section)
	if sec == nil {
		sec = &section{name: s.section}
		d.sections = append(d.sections, sec)
	}
	if i := sec.find(s.key); i >= 0 {
		sec.entries[i].val = v
		return
	}
	sec.entries = append(sec.entries, entry{s.key, v})
}

// overlay puts what the environment says over the document, and returns the variables
// that did.
func (d *document) overlay() (used []string, err error) {
	for _, s := range settings {
		v, ok, err := s.fromEnv()
		if err != nil {
			return nil, err
		}
		if ok {
			d.set(s, v)
			used = append(used, s.variable())
		}
	}
	return used, nil
}

// withoutEnv is what Save writes: the settings, but for each that the environment gives
// what the file had, so that a variable of one run is never written down. A command that
// changed such a setting is refused: its change would have no effect.
func withoutEnv(data, old []byte) ([]byte, error) {
	doc, err := parseDocument(data)
	if err != nil {
		return nil, err
	}
	was, err := parseDocument(old)
	if err != nil {
		return nil, err
	}
	changed := false
	for _, s := range settings {
		v, ok, err := s.fromEnv()
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		sec := doc.section(s.section)
		i := sec.find(s.key)
		if i < 0 { // the whole section was taken out, or the value is one Marshal leaves out
			continue
		}
		now := sec.entries[i].val
		if now.line = 0; now != v {
			return nil, fmt.Errorf("%s is set by the variable %s: change or unset it there. Nothing was changed", s, s.variable())
		}
		changed = true
		before := was.section(s.section)
		if j := before.find(s.key); j >= 0 {
			sec.entries[i].val = before.entries[j].val
			continue
		}
		sec.entries = slices.Delete(sec.entries, i, i+1)
		if len(sec.entries) == 0 && before == nil && s.section != "" {
			doc.sections = slices.DeleteFunc(doc.sections, func(x *section) bool { return x == sec })
		}
	}
	if !changed {
		return data, nil
	}
	return doc.text()
}

func (d *document) text() ([]byte, error) {
	var b strings.Builder
	var q quoter
	b.WriteString(header)
	for _, s := range d.sections {
		if s.name != "" {
			fmt.Fprintf(&b, "\n[%s]\n", s.name)
		}
		for _, e := range s.entries {
			switch e.val.kind {
			case kindString:
				fmt.Fprintf(&b, "%s = %s\n", e.key, q.quote(e.key, e.val.s))
			case kindInt:
				fmt.Fprintf(&b, "%s = %d\n", e.key, e.val.i)
			case kindBool:
				fmt.Fprintf(&b, "%s = %t\n", e.key, e.val.b)
			}
		}
	}
	return []byte(b.String()), q.err
}
