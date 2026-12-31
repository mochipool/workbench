// Package relay is what a group's own DERP server is made of, seen by people: its
// address, which each member writes in config.toml; the pass, with which a member
// tells whoever runs it which tunnel keys to admit; and what it keeps.
//
// The server passes packets that two devices sealed to each other. Nothing here is
// a key that opens one.
package relay

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

const (
	// Scheme starts an address.
	Scheme = "spo-relay"

	DefaultPort     = 443
	DefaultSTUNPort = 3478

	// MaxPassKeys bounds the keys of one member: its own and one for each peer.
	MaxPassKeys = 512
	// MaxMembers bounds the members of one relay.
	MaxMembers = 128
	// MaxPassBytes bounds a pass file before it is read.
	MaxPassBytes = 128 << 10
)

// Address says where a relay is and which certificate it has. The certificate is
// pinned by its hash, so no authority and no name server is trusted for it.
type Address struct {
	Host string // a lower-case DNS name or an IPv4 address
	Port int    // TCP: DERP over TLS
	STUN int    // UDP
	Cert [32]byte
}

// IsAddress says whether s is meant to be one.
func IsAddress(s string) bool { return strings.HasPrefix(s, Scheme+":") }

// Check refuses an address that cannot be one.
func (a Address) Check() error {
	switch {
	case !hostOK(a.Host):
		return fmt.Errorf("the relay's host %q must be a lower-case DNS name or an IPv4 address (give an IPv6 address a name)", a.Host)
	case a.Port < 1 || a.Port > 65535 || a.STUN < 1 || a.STUN > 65535:
		return errors.New("a port of the relay is not 1 to 65535")
	case a.Cert == [32]byte{}:
		return errors.New("the relay's address names no certificate")
	}
	return nil
}

// String is the address as it is written. A host that Check takes has no colon.
func (a Address) String() string {
	return Scheme + "://" + a.Host + ":" + strconv.Itoa(a.Port) + "?stun=" + strconv.Itoa(a.STUN) + "&cert=" + hex.EncodeToString(a.Cert[:])
}

// Parse takes exactly what String makes: there is one way to write an address.
//
// spec: SPO-Xrelay-IF-001
func Parse(s string) (Address, error) {
	bad := errors.New("that is not a relay address: copy the whole line that spo relay show prints (" + Scheme + "://HOST:PORT?stun=PORT&cert=HASH)")
	rest, ok := strings.CutPrefix(s, Scheme+"://")
	where, how, hasQuery := strings.Cut(rest, "?")
	colon := strings.LastIndexByte(where, ':')
	stun, hash, hasCert := strings.Cut(strings.TrimPrefix(how, "stun="), "&cert=")
	if !ok || !hasQuery || !hasCert || colon < 0 {
		return Address{}, bad
	}
	a := Address{Host: where[:colon]}
	cert, err := hex.DecodeString(hash)
	if err != nil || len(cert) != len(a.Cert) {
		return Address{}, bad
	}
	copy(a.Cert[:], cert)
	a.Port, _ = strconv.Atoi(where[colon+1:]) // 0 is no port, and Check refuses it
	a.STUN, _ = strconv.Atoi(stun)
	if err := a.Check(); err != nil {
		return Address{}, err
	}
	if a.String() != s { // whatever else can be read as the same address
		return Address{}, bad
	}
	return a, nil
}

func hostOK(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		// the DERP client cannot reach a bare IPv6 address on port 443: it needs a name
		return ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() && ip.String() == s
	}
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// Pass is what a member gives to whoever runs the relay: the public tunnel keys
// that must be admitted so that the member can be reached there. They are the
// member's own listen key and, for each of its peers, the key that peer dials it
// under. So the peers of a member need no pass of their own to call it, and the
// member vouches for them. It names no peer and holds no secret.
type Pass struct {
	Label string
	Keys  []party.NodeKey
}

// NewPass sorts the keys, which says nothing about which is whose.
func NewPass(label string, keys []party.NodeKey) (Pass, error) {
	p := Pass{Label: label, Keys: slices.Clone(keys)}
	slices.SortFunc(p.Keys, func(a, b party.NodeKey) int { return slices.Compare(a[:], b[:]) })
	p.Keys = slices.Compact(p.Keys)
	return p, checkKeys(p.Keys)
}

func checkKeys(keys []party.NodeKey) error {
	if len(keys) == 0 || len(keys) > MaxPassKeys {
		return fmt.Errorf("a member of a relay has 1 to %d tunnel keys, not %d", MaxPassKeys, len(keys))
	}
	if slices.Contains(keys, party.NodeKey{}) {
		return errors.New("a tunnel key is zero")
	}
	return nil
}

type passFile struct {
	Version int      `json:"spo-relay-pass"`
	Label   string   `json:"label"`
	Keys    []string `json:"keys"`
}

// Encode is the pass as a file.
func (p Pass) Encode() []byte {
	b, _ := json.MarshalIndent(passFile{1, p.Label, HexKeys(p.Keys)}, "", "  ") // strings and a number
	return append(b, '\n')
}

// ParsePass reads a pass file. The label is what its maker calls itself.
//
// spec: SPO-Xrelay-IF-002
func ParsePass(b []byte) (Pass, error) {
	if len(b) > MaxPassBytes {
		return Pass{}, errors.New("that is too large to be a relay pass")
	}
	var f passFile
	if err := json.Unmarshal(b, &f); err != nil || f.Version == 0 {
		return Pass{}, errors.New("that is not a relay pass: the member makes one with spo relay pass FILE")
	}
	if f.Version != 1 {
		return Pass{}, errors.New("that relay pass is of a newer version of spo")
	}
	keys, err := ParseKeys(f.Keys)
	if err != nil {
		return Pass{}, err
	}
	return NewPass(f.Label, keys)
}

// HexKeys and ParseKeys are the keys as text.
func HexKeys(keys []party.NodeKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = hex.EncodeToString(k[:])
	}
	return out
}

func ParseKeys(in []string) ([]party.NodeKey, error) {
	if len(in) > MaxPassKeys {
		return nil, checkKeys(make([]party.NodeKey, len(in)))
	}
	out := make([]party.NodeKey, len(in))
	for i, s := range in {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != len(out[i]) {
			return nil, errors.New("a tunnel key is not 64 hexadecimal digits")
		}
		copy(out[i][:], b)
	}
	return out, nil
}

// ErrNotAdmitted: a relay answered and does not serve the key it was asked about.
var ErrNotAdmitted = errors.New("the relay does not admit this key")

// Member is one member as the relay knows it.
type Member struct {
	Name string
	Keys []party.NodeKey
}

// State is all that a relay keeps.
type State struct {
	Address Address
	// CertPEM and KeyPEM are its certificate and private key. Who has the key can
	// stand in for the relay, which sees sealed packets; it opens nothing.
	CertPEM, KeyPEM string
	Members         []Member
}

// Check refuses a state that no relay should start with.
func (s State) Check() error {
	if err := s.Address.Check(); err != nil {
		return err
	}
	if len(s.Members) > MaxMembers {
		return fmt.Errorf("a relay has at most %d members", MaxMembers)
	}
	seen := map[string]bool{}
	for _, m := range s.Members {
		if err := NameOK(m.Name); err != nil {
			return err
		}
		if seen[m.Name] {
			return fmt.Errorf("the member %q is listed twice", m.Name)
		}
		seen[m.Name] = true
		if err := checkKeys(m.Keys); err != nil {
			return fmt.Errorf("member %q: %w", m.Name, err)
		}
	}
	return nil
}

// NameOK is the rule for the name of a member.
func NameOK(n string) error {
	if n == "" || len(n) > 64 || strings.Trim(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
		return errors.New("the name of a member is 1 to 64 letters, digits, '.', '_' and '-'")
	}
	return nil
}

// Allow gives the member the keys of its pass, in place of those it had.
//
// spec: SPO-Xrelay-SEC-001
func (s *State) Allow(name string, p Pass) (replaced bool, err error) {
	next := State{Address: s.Address, Members: slices.Clone(s.Members)}
	m := Member{Name: name, Keys: slices.Clone(p.Keys)}
	if i := slices.IndexFunc(next.Members, func(x Member) bool { return x.Name == name }); i >= 0 {
		next.Members[i], replaced = m, true
	} else {
		next.Members = append(next.Members, m)
		slices.SortFunc(next.Members, func(a, b Member) int { return cmp.Compare(a.Name, b.Name) })
	}
	if err := next.Check(); err != nil {
		return false, err
	}
	s.Members = next.Members
	return replaced, nil
}

// Deny takes a member away, with the keys of its pass. A key that this member
// calls another one with is in the pass of that other one, and stays until that
// member gives a new pass: the relay cannot tell whose it is.
func (s *State) Deny(name string) error {
	i := slices.IndexFunc(s.Members, func(x Member) bool { return x.Name == name })
	if i < 0 {
		return fmt.Errorf("the relay has no member %q", name)
	}
	s.Members = slices.Delete(slices.Clone(s.Members), i, i+1)
	return nil
}

// Allowed is every key that may connect.
func (s State) Allowed() map[party.NodeKey]bool {
	out := map[party.NodeKey]bool{}
	for _, m := range s.Members {
		for _, k := range m.Keys {
			out[k] = true
		}
	}
	return out
}
