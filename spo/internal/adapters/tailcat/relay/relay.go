// Package relay runs a DERP server and the STUN server beside it for one group: the
// code of tailscale's own servers, in this process, open to the group's tunnel keys
// and to nobody else.
//
// The server passes packets that WireGuard sealed between two devices. It holds
// nothing: a packet for a key that is not connected is dropped.
package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/tunnelenv"
)

// NewCertificate makes the certificate of a relay at host, and its hash, which the
// relay's address carries. It is self-signed: the hash is what a client trusts.
//
// spec: SPO-Xrelay-SEC-002
func NewCertificate(host string) (certPEM, keyPEM string, hash [32]byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", hash, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", hash, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "spo relay"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(50, 0, 0), // a new one means new cards for everybody
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip := net.ParseIP(host); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return "", "", hash, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", hash, err
	}
	enc := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	return enc("CERTIFICATE", der), enc("PRIVATE KEY", raw), sha256.Sum256(der), nil
}

// Limits of the server. A connection of a stranger lives at most about 20 s, the
// time limits of the HTTP request and of the DERP handshake.
const (
	maxConns       = 1024
	maxConnsSource = 128 // one address, or one /64
	// clientRate and clientBurst bound what one key sends, in bytes. Peer mail is
	// envelopes of at most 1 MiB.
	clientRate  = 4 << 20
	clientBurst = 8 << 20
)

// Config of Serve.
type Config struct {
	State relay.State
	// Listen and STUNListen are the TCP and UDP addresses to bind.
	Listen, STUNListen string
	// Reload reads the state again, each Every (0: 3 s). Its address and
	// certificate are those of the start. An error keeps the members as they are.
	Reload func() (relay.State, error)
	Every  time.Duration
	// Ready is called once with the bound addresses.
	Ready func(tcp, udp net.Addr)
	// Log takes what an operator should know, one line each.
	Log func(string)
}

// gate is the list of admitted keys.
type gate struct {
	id      string
	allowed atomic.Pointer[map[party.NodeKey]bool]
	refused func(party.NodeKey)
}

func (g *gate) admits(k party.NodeKey) bool {
	m := g.allowed.Load()
	return m != nil && k != (party.NodeKey{}) && (*m)[k]
}

// The DERP server asks about each client that proved its key, before it serves it,
// by an HTTP request to a URL. The URL here has a scheme of its own that this
// process answers by itself, so nothing is asked over a socket. Whatever fails on
// the way refuses the client.
const gateScheme = "spo-relay-gate"

var gates struct {
	sync.Mutex
	registered bool
	next       int
	byID       map[string]*gate
}

type gateTransport struct{}

func (gateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	gates.Lock()
	g := gates.byID[r.URL.Host]
	gates.Unlock()
	if g == nil {
		return nil, errors.New("no such relay")
	}
	var q tailcfg.DERPAdmitClientRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&q); err != nil {
		return nil, err
	}
	k := party.NodeKey(q.NodePublic.Raw32())
	ok := g.admits(k)
	if !ok {
		g.refused(k)
	}
	b, err := json.Marshal(tailcfg.DERPAdmitClientResponse{Allow: ok})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: r}, nil
}

func (g *gate) open() (close func(), err error) {
	gates.Lock()
	defer gates.Unlock()
	if !gates.registered {
		t, ok := http.DefaultTransport.(*http.Transport)
		if !ok { // what the DERP server's client uses
			return nil, errors.New("the relay cannot check its clients in this process, so it does not start")
		}
		t.RegisterProtocol(gateScheme, gateTransport{})
		gates.registered, gates.byID = true, map[string]*gate{}
	}
	gates.next++
	g.id = "relay-" + strconv.Itoa(gates.next)
	gates.byID[g.id] = g
	return func() {
		gates.Lock()
		defer gates.Unlock()
		delete(gates.byID, g.id)
	}, nil
}

// newServer is the one place where a DERP server is made: with the gate, and
// closed to everybody when the gate cannot be asked.
//
// spec: SPO-Xrelay-SEC-001
func newServer(g *gate) *derpserver.Server {
	s := derpserver.New(key.NewNode(), func(string, ...any) {})
	s.SetVerifyClientURL(gateScheme + "://" + g.id + "/")
	s.SetVerifyClientURLFailOpen(false)
	s.UpdateRateLimits(derpserver.RateConfig{PerClientRateLimitBytesPerSec: clientRate, PerClientRateBurstBytes: clientBurst})
	return s
}

// Serve runs the relay until ctx ends.
//
// spec: SPO-Xrelay-SEC-001, SPO-Xrelay-INV-001
func Serve(ctx context.Context, c Config) error {
	if err := tunnelenv.Prepare(); err != nil {
		return err
	}
	if err := c.State.Check(); err != nil {
		return err
	}
	cert, err := tls.X509KeyPair([]byte(c.State.CertPEM), []byte(c.State.KeyPEM))
	if err != nil || len(cert.Certificate) != 1 || sha256.Sum256(cert.Certificate[0]) != c.State.Address.Cert {
		return errors.New("the relay's certificate is not the one its address names: its file was changed")
	}
	if c.Log == nil {
		c.Log = func(string) {}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	say := newRefusals(ctx, c.Log)
	g := &gate{refused: say.note}
	allowed := c.State.Allowed()
	g.allowed.Store(&allowed)
	closeGate, err := g.open()
	if err != nil {
		return err
	}
	defer closeGate()

	raw, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return err
	}
	l := newCapped(raw)
	defer l.Close()
	stun := stunserver.New(ctx)
	if err := stun.Listen(c.STUNListen); err != nil {
		return err
	}

	var current atomic.Pointer[derpserver.Server]
	current.Store(newServer(g))
	defer func() { current.Load().Close() }()
	mux := http.NewServeMux()
	mux.HandleFunc("/derp", func(w http.ResponseWriter, r *http.Request) { derpserver.Handler(current.Load()).ServeHTTP(w, r) })
	mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)
	mux.HandleFunc("/derp/latency-check", derpserver.ProbeHandler)
	srv := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, // no HTTP/2: it cannot be upgraded
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}}
	defer srv.Close()
	fail := make(chan error, 2)
	go func() { fail <- srv.ServeTLS(l, "", "") }()
	go func() { fail <- stun.Serve() }()
	if c.Ready != nil {
		c.Ready(raw.Addr(), stun.LocalAddr())
	}

	every := c.Every
	if every <= 0 {
		every = 3 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	problem := ""
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-fail:
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("the relay stopped: %w", err)
		case <-t.C:
		}
		if c.Reload == nil {
			continue
		}
		s, err := c.Reload()
		if err != nil {
			if err.Error() != problem {
				problem = err.Error()
				c.Log("the list of members cannot be read, so it stays as it was: " + problem)
			}
			continue
		}
		problem = ""
		next, old := s.Allowed(), *g.allowed.Load()
		if maps.Equal(next, old) {
			continue
		}
		g.allowed.Store(&next)
		lost := 0
		for k := range old {
			if !next[k] {
				lost++
			}
		}
		if lost > 0 {
			// The server cannot end one client, so all start again, each through
			// the gate. A connection made before the exchange is in l, and one made
			// after it meets the new server.
			was := current.Swap(newServer(g))
			l.closeAll()
			was.Close()
		}
		c.Log(fmt.Sprintf("the list of members changed: %d member(s), %d tunnel key(s) are admitted; %d were taken away", len(s.Members), len(next), lost))
	}
}

// refusals says that strangers were refused, at most one line a minute.
type refusals struct {
	mu   sync.Mutex
	n    int
	last party.NodeKey
	wake chan struct{}
}

func newRefusals(ctx context.Context, say func(string)) *refusals {
	r := &refusals{wake: make(chan struct{}, 1)}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
			}
			r.mu.Lock()
			n, k := r.n, r.last
			r.n = 0
			r.mu.Unlock()
			say(fmt.Sprintf("refused %d connection(s) with a tunnel key that no member's pass names (the last one begins with %x): a member that enrolled somebody since needs to give you a new pass", n, k[:4]))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	return r
}

func (r *refusals) note(k party.NodeKey) {
	r.mu.Lock()
	r.n++
	r.last = k
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// capped is a listener with a bound on the connections open at once.
type capped struct {
	net.Listener
	mu   sync.Mutex
	open map[*conn]netip.Addr
	per  map[netip.Addr]int
}

type conn struct {
	net.Conn
	l *capped
}

func newCapped(l net.Listener) *capped {
	return &capped{Listener: l, open: map[*conn]netip.Addr{}, per: map[netip.Addr]int{}}
}

func source(a net.Addr) netip.Addr {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}
	ip, _ := netip.AddrFromSlice(t.IP)
	if ip = ip.Unmap(); ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Addr()
	}
	return ip
}

func (l *capped) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from := source(c.RemoteAddr())
		l.mu.Lock()
		if len(l.open) >= maxConns || l.per[from] >= maxConnsSource {
			l.mu.Unlock()
			c.Close()
			continue
		}
		x := &conn{c, l}
		l.open[x] = from
		l.per[from]++
		l.mu.Unlock()
		return x, nil
	}
}

func (l *capped) closeAll() {
	l.mu.Lock()
	all := make([]*conn, 0, len(l.open))
	for c := range l.open {
		all = append(all, c)
	}
	l.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}

func (c *conn) Close() error {
	c.l.mu.Lock()
	if from, ok := c.l.open[c]; ok {
		delete(c.l.open, c)
		if c.l.per[from]--; c.l.per[from] == 0 {
			delete(c.l.per, from)
		}
	}
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// ErrNotAdmitted: the relay answered and does not serve this key.
var ErrNotAdmitted = errors.New("the relay does not admit this key")

// Check connects to the relay with a private tunnel key and waits until it is
// served.
//
// spec: SPO-Xrelay-IF-004
func Check(ctx context.Context, a relay.Address, private func(use func([]byte) error) error) error {
	if err := tunnelenv.Prepare(); err != nil {
		return err
	}
	netns.SetEnabled(false) // as stream.probeRegion
	return private(func(raw []byte) error {
		if len(raw) != 32 {
			return errors.New("that is not a tunnel key")
		}
		k := key.NodePrivateFromRaw32(mem.B(raw))
		n := &tailcfg.DERPNode{Name: a.Host, RegionID: 1, HostName: a.Host, CertName: fmt.Sprintf("sha256-raw:%x", a.Cert), DERPPort: a.Port, STUNPort: a.STUN}
		reg := &tailcfg.DERPRegion{RegionID: 1, Nodes: []*tailcfg.DERPNode{n}}
		c := derphttp.NewRegionClient(k, func(string, ...any) {}, netmon.NewStatic(), func() *tailcfg.DERPRegion { return reg })
		defer c.Close()
		defer context.AfterFunc(ctx, func() { c.Close() })()
		if err := c.Connect(ctx); err != nil {
			return fmt.Errorf("the relay at %s port %d cannot be reached, or is not the one its address names: %w", a.Host, a.Port, err)
		}
		for {
			m, err := c.Recv()
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return ErrNotAdmitted
			}
			if _, ok := m.(derp.ServerInfoMessage); ok {
				return nil
			}
		}
	})
}
