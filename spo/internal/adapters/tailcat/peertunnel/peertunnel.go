// Package peertunnel makes the tailcat engines of the peer link
// (adapters/peerlink.Tunnel) from the secret records of the workspace.
//
// Each device has one listening engine under its enrolled node key, and one
// dialling engine for each peer it dials, under a node key made for that peer
// alone. tailcat has no engine that does both, and two engines with one node key
// make the device unreachable (stream.TestTwoDialersWithOneNodeKey and the
// control in proof_test.go), so no two engines ever share a key.
//
// The secrets are read from the vault when an engine starts and are not kept
// here; tailcat keeps heap copies for as long as an engine runs.
package peertunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/peerlink"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/stream"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

var (
	nodeRef = ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}
	pskRef  = ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}
)

// ErrNoOwnAddress: this device has no address yet, so nobody could have dialled it.
var ErrNoOwnAddress = errors.New("this device has no link address yet: make a link card for a peer first (spo party card export FILE --for NAME)")

// Config of the tunnel.
type Config struct {
	Vault ports.NamedVault
	// DERPMapURL is where the map of relays is, the default one when empty; or the
	// address of the group's own relay (domain/relay), and then no map is fetched.
	DERPMapURL string
	// AskRelay asks a relay whether it admits a private tunnel key; the relay's own
	// adapter does it (cmd). relay.ErrNotAdmitted: it does not. Only CheckRelay
	// needs it.
	AskRelay func(ctx context.Context, at relay.Address, private func(use func([]byte) error) error) error
	// Region is the test rig's DERP region; nil in the program.
	Region *stream.Region
	// OnStuck is told, once for each engine, that a teardown is overdue
	// (concern T9). The link reports the same from CloseWithin.
	OnStuck func(error)
	Logf    func(format string, args ...any)
	drain   time.Duration
}

// Tunnel implements peerlink.Tunnel.
type Tunnel struct{ cfg Config }

var _ peerlink.Tunnel = Tunnel{}

// New makes the tunnel. It starts nothing.
func New(cfg Config) Tunnel { return Tunnel{cfg} }

// reader opens a record each time its bytes are asked for.
func (t Tunnel) reader(ref ports.NamedRef) stream.SecretReader {
	return func(use func([]byte) error) error {
		b, err := t.cfg.Vault.Open(context.Background(), ref)
		if err != nil {
			return err
		}
		defer b.Destroy()
		return b.Use(use)
	}
}

// CheckRelay asks the group's own relay whether it admits each key of this device's
// pass: its own (peer nil) and the one that each peer dials it under. The key of a
// tunnel that runs is used beside it for a moment.
//
// spec: SPO-Xrelay-IF-004
func (t Tunnel) CheckRelay(ctx context.Context, peer *party.NodeKey) error {
	a, err := relay.Parse(t.cfg.DERPMapURL)
	if err != nil {
		return err
	}
	k := t.reader(nodeRef)
	if peer != nil {
		k = t.dialReader(*peer, true)
	}
	if t.cfg.AskRelay == nil {
		return errors.New("peer tunnel: nothing here can ask a relay")
	}
	return t.cfg.AskRelay(ctx, a, k)
}

// dialReader is the private key this device dials the peer under, or with
// fromPeer the one the peer dials this device under.
func (t Tunnel) dialReader(peer party.NodeKey, fromPeer bool) stream.SecretReader {
	return func(use func([]byte) error) error {
		return t.reader(nodeRef)(func(node []byte) error {
			k, err := deriveDial(node, peer, fromPeer)
			defer clear(k[:])
			if err != nil {
				return err
			}
			return use(k[:])
		})
	}
}

// DialKey is the public key this device dials the peer under: what its link card
// for that peer names.
//
// spec: SPO-Xpeerlink-INV-204
func (t Tunnel) DialKey(peer party.NodeKey) (party.NodeKey, error) {
	return stream.PublicKey(t.dialReader(peer, false))
}

// PeerDialKey is the public key the peer with that listen key dials this device
// under: what this device admits after it took in a card that names no dial key.
//
// spec: SPO-Xpeerlink-INV-206
func (t Tunnel) PeerDialKey(peer party.NodeKey) (party.NodeKey, error) {
	return stream.PublicKey(t.dialReader(peer, true))
}

// WithNode is the tunnel of this device as it will be with that node key in place of
// the stored one: for the address and the dial keys of a key that is not stored yet.
// k stays the caller's.
//
// spec: SPO-Xpeerlink-INV-208
func (t Tunnel) WithNode(k *secret.Buffer) Tunnel {
	t.cfg.Vault = withNode{t.cfg.Vault, k}
	return t
}

type withNode struct {
	ports.NamedVault
	node *secret.Buffer
}

func (v withNode) Open(ctx context.Context, ref ports.NamedRef) (*secret.Buffer, error) {
	if ref != nodeRef {
		return v.NamedVault.Open(ctx, ref)
	}
	var out *secret.Buffer
	err := v.node.Use(func(b []byte) (err error) { out, err = secret.TryTake(bytes.Clone(b)); return err })
	return out, err
}

func (t Tunnel) listener() stream.ListenerConfig {
	return stream.ListenerConfig{NodeKey: t.reader(nodeRef), PSK: t.reader(pskRef), DERPMapURL: t.cfg.DERPMapURL, Region: t.cfg.Region,
		DrainTimeout: t.cfg.drain, Logf: t.cfg.Logf, OnTeardownStuck: t.stuck("the listening tunnel")}
}

// ErrOtherRelay: config.toml names a relay that this device's address does not.
var ErrOtherRelay = errors.New("the relay in config.toml is not the one of this device's link address: make a new address and new cards (spo party card export FILE --new-address)")

// ownRelay is the group's own relay as a region, nil when a map is used.
func (t Tunnel) ownRelay() (*stream.RegionPin, error) {
	if !relay.IsAddress(t.cfg.DERPMapURL) {
		return nil, nil
	}
	a, err := relay.Parse(t.cfg.DERPMapURL)
	if err != nil {
		return nil, err
	}
	n := stream.RegionNode{Name: a.Host, HostName: a.Host, CertName: fmt.Sprintf("sha256-raw:%x", a.Cert), DERPPort: a.Port, STUNPort: a.STUN}
	return &stream.RegionPin{ID: 1, Nodes: []stream.RegionNode{n}}, nil
}

func (t Tunnel) stuck(what string) func(error) {
	return func(err error) {
		if t.cfg.OnStuck != nil {
			t.cfg.OnStuck(fmt.Errorf("%s: %w: %w", what, peerport.ErrTunnelStuck, err))
		}
	}
}

// NewAddress chooses this device's address with that pre-shared key, nil for the
// stored one: the nearest relay region now. The
// caller stores it as peerport.OwnAddress; every later start uses that region, so
// the cards given out stay good.
func (t Tunnel) NewAddress(ctx context.Context, psk *secret.Buffer) (*secret.Buffer, error) {
	cfg := t.listener()
	if psk != nil {
		cfg.PSK = psk.Use
	}
	if cfg.Region == nil {
		var err error
		if cfg.Pin, err = t.ownRelay(); err != nil {
			return nil, err
		}
	}
	a, err := stream.NewAddress(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return secret.TryTake([]byte(a))
}

// CheckAddress refuses an address that does not lead to the node key given.
func CheckAddress(address []byte, node party.NodeKey) error {
	k, err := stream.AddressNodeKey(func(use func([]byte) error) error { return use(address) })
	if err != nil {
		return err
	}
	if party.NodeKey(k) != node {
		return errors.New("the address leads to another node key")
	}
	return nil
}

// CheckAddress is the package's CheckAddress and refuses a relay region that this
// device should not contact (stream.CheckPeerAddress). The test rig's relay is on
// the loopback, so with its region set only the key is checked.
//
// spec: SPO-Xpeerlink-SEC-206
func (t Tunnel) CheckAddress(address []byte, node party.NodeKey) error {
	if err := CheckAddress(address, node); err != nil {
		return err
	}
	return t.checkRegion(func(use func([]byte) error) error { return use(address) })
}

func (t Tunnel) checkRegion(address stream.SecretReader) error {
	if t.cfg.Region != nil {
		return nil
	}
	if ownMapOnLoopback(t.cfg.DERPMapURL) {
		return stream.CheckPeerAddressOnThisComputer(address)
	}
	return stream.CheckPeerAddress(address)
}

// ownMapOnLoopback says whether the operator's own relay, or its map, is served from
// this computer: only then may a peer's address name a relay on the loopback.
func ownMapOnLoopback(mapURL string) bool {
	u, err := url.Parse(mapURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Unmap().IsLoopback()
}

// closer adds the claim on the node key to an engine's end.
type closer struct {
	release func()
	close   func(time.Duration) error
}

// CloseWithin gives the key back only when the engine has stopped.
func (c closer) CloseWithin(d time.Duration) error {
	if err := c.close(d); err != nil {
		return fmt.Errorf("%w: %w", peerport.ErrTunnelStuck, err)
	}
	c.release()
	return nil
}

type listener struct {
	*stream.Listener
	closer
}

func (l listener) CloseWithin(d time.Duration) error { return l.closer.CloseWithin(d) }

// Listen implements peerlink.Tunnel.
//
// spec: SPO-Xpeerlink-SEC-203, SPO-Xpeerlink-INV-203
func (t Tunnel) Listen(ctx context.Context, allowed []party.NodeKey) (peerlink.Listener, error) {
	if len(allowed) == 0 {
		return nil, errors.New("peer tunnel: nobody to admit")
	}
	cfg := t.listener()
	cfg.Allowed = allowed
	own, err := t.cfg.Vault.Open(ctx, peerport.OwnAddress)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, ErrNoOwnAddress
	}
	if err != nil {
		return nil, err
	}
	defer own.Destroy()
	if cfg.Region == nil {
		if cfg.Pin, err = stream.PinOfAddress(own.Use); err != nil {
			return nil, err
		}
		want, err := t.ownRelay()
		if err != nil {
			return nil, err
		}
		if want != nil && !slices.Equal(want.Nodes, cfg.Pin.Nodes) {
			return nil, ErrOtherRelay
		}
	}
	pub, err := stream.PublicKey(cfg.NodeKey)
	if err != nil {
		return nil, err
	}
	release, err := Claim(pub)
	if err != nil {
		return nil, err
	}
	l, err := stream.Listen(ctx, cfg)
	if err != nil {
		release()
		return nil, err
	}
	out := listener{l, closer{release, l.CloseWithin}}
	addr, err := l.Address()
	if err == nil {
		err = own.Use(func(b []byte) error {
			if string(b) != addr {
				return errors.New("this device's keys are not those of its link address: make a new address and new cards (spo party card export --new-address)")
			}
			return nil
		})
	}
	if err != nil {
		return nil, errors.Join(err, out.CloseWithin(stream.DefaultTeardownTimeout))
	}
	return out, nil
}

type dialer struct {
	*stream.Dialer
	closer
}

func (d dialer) CloseWithin(w time.Duration) error { return d.closer.CloseWithin(w) }

// Dialer implements peerlink.Tunnel. Without a card of the peer it uses the
// address of the peer's invitation, if there is one: it leads to the same key.
//
// spec: SPO-Xpeerlink-INV-203, SPO-Xpeerlink-IF-204
func (t Tunnel) Dialer(ctx context.Context, to peerport.RosterPeer) (peerlink.Dialer, error) {
	addr, err := t.cfg.Vault.Open(ctx, peerport.PeerAddress(to.Name))
	if errors.Is(err, ports.ErrNotFound) {
		addr, err = t.cfg.Vault.Open(ctx, ports.NamedRef{Name: to.Name, Kind: ports.TailcatAddr})
	}
	if err != nil {
		return nil, err
	}
	defer addr.Destroy()
	if err := t.checkRegion(addr.Use); err != nil { // one stored before the check of the import
		return nil, err
	}
	key := t.dialReader(to.Listen, false)
	pub, err := stream.PublicKey(key)
	if err != nil {
		return nil, err
	}
	release, err := Claim(pub)
	if err != nil {
		return nil, err
	}
	// An address without a region would send the tunnel to the map. With a relay of
	// the group's own there is none, and the dial fails: nothing goes to a public one.
	d, err := stream.NewDialer(stream.DialerConfig{Address: addr.Use, NodeKey: key, ExpectServerKey: to.Listen, DERPMapURL: t.cfg.DERPMapURL,
		DialTimeout: 30 * time.Second, DrainTimeout: t.cfg.drain, Logf: t.cfg.Logf, OnTeardownStuck: t.stuck("the tunnel to " + to.Name)})
	if err != nil {
		release()
		return nil, err
	}
	return dialer{d, closer{release, d.CloseWithin}}, nil
}
