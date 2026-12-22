// Package peerlink implements peerport.Link over any tunnel that gives
// authenticated streams (streamport): the listener, one dial loop for each peer,
// the handshake, the one connection that is kept for each peer, the frames and
// their acknowledgements. It knows no tunnel library and no key. The tailcat
// engines are adapters/tailcat/peertunnel; what a Hello says and who may connect
// is peerport.Directory, which the application implements.
//
// A connection is admitted in three steps: the tunnel's own access list, the
// listener's comparison of the tunnel's node key with the roster, and a sealed,
// signed Hello from each side that names both ends of the tunnel. Only then is
// the peer online and any other frame read.
package peerlink

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	domain "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

// Listener is the listening engine.
type Listener interface {
	streamport.StreamListener
	// SetAllowed replaces the access list; the streams of a removed key end.
	SetAllowed([]party.NodeKey) error
	// CloseWithin stops the engine and waits; an error means it may still run.
	CloseWithin(time.Duration) error
}

// Dialer is the engine of one dial. It is used once: the link closes it, and
// waits for that, before it asks for another to the same peer, so a dial key is
// never live twice.
type Dialer interface {
	streamport.StreamDialer
	// NodeKey is the public key it dials under.
	NodeKey() party.NodeKey
	CloseWithin(time.Duration) error
}

// Tunnel makes the engines.
type Tunnel interface {
	// Listen starts the listening engine. allowed is never empty. ctx bounds the
	// start only.
	Listen(ctx context.Context, allowed []party.NodeKey) (Listener, error)
	Dialer(ctx context.Context, to peerport.RosterPeer) (Dialer, error)
}

// Config of a link. The zero durations mean the defaults.
type Config struct {
	Directory peerport.Directory
	Tunnel    Tunnel
	// OnFault is told what the operator should know and what no call returns: the
	// listener did not start, the registry could not be read, a tunnel did not
	// stop. It must not block. Errors never hold a secret.
	OnFault func(error)

	Timing           domain.Timing
	DialTimeout      time.Duration // one dial, the tunnel's start included
	ListenTimeout    time.Duration // the start of the listening engine
	HandshakeTimeout time.Duration
	PingEvery        time.Duration
	Silence          time.Duration // a connection this long silent is dead
	WriteTimeout     time.Duration // for one chunk
	AckTimeout       time.Duration
	RefreshEvery     time.Duration
	StopTimeout      time.Duration // for one engine to stop
}

func (c *Config) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if c.Timing == (domain.Timing{}) {
		c.Timing = domain.DefaultTiming
	}
	if c.OnFault == nil {
		c.OnFault = func(error) {}
	}
	def(&c.DialTimeout, 30*time.Second)
	def(&c.ListenTimeout, time.Minute)
	def(&c.HandshakeTimeout, 15*time.Second)
	def(&c.PingEvery, 15*time.Second)
	def(&c.Silence, 45*time.Second)
	def(&c.WriteTimeout, 30*time.Second)
	def(&c.AckTimeout, 2*time.Minute)
	def(&c.RefreshEvery, 5*time.Second)
	def(&c.StopTimeout, 30*time.Second)
}

const (
	// maxHandshakes bounds the inbound handshakes at once, over all peers.
	maxHandshakes = 16
	// maxPeerHandshakes is how many of them one peer may have, so that a few that
	// never finish cannot take them all.
	maxPeerHandshakes = 2
	// Each inbound handshake costs a decryption, a signature check and a store
	// write, so a peer gets helloBurst of them and one more every helloEvery.
	helloBurst = 6
	helloEvery = 5 * time.Second
)

// peer is one party of the roster. fp, wake and ctx do not change; the rest is
// guarded by Link.mu.
type peer struct {
	fp     party.Fingerprint
	info   peerport.RosterPeer
	sess   *domain.Session
	conn   *conn
	wake   chan struct{} // capacity 1: look at the session again
	cancel context.CancelFunc
	ctx    context.Context
	tokens float64
	hands  int // inbound handshakes that run now
	filled time.Time
}

func (p *peer) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Link implements peerport.Link.
type Link struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	ids    atomic.Uint64

	refreshing sync.Mutex // one change of the access list at a time

	mu       sync.Mutex
	closed   bool
	self     party.Fingerprint
	listen   party.NodeKey
	peers    map[party.Fingerprint]*peer
	version  uint64
	news     chan struct{} // closed and replaced when version grows
	queue    []queued
	mail     chan struct{} // closed and replaced when the queue grows
	ln       Listener
	lnStop   context.CancelFunc
	relisten chan struct{} // capacity 1: the access list changed
	stuck    []error
}

var _ peerport.Link = (*Link)(nil)

type queued struct {
	c   *conn
	h   hash
	env []byte
}

// Start brings the link up: it reads the roster, listens when a peer could be
// admitted, and dials. It returns at once; the first connections come later. The
// caller must Close it. ctx bounds only the start.
func Start(ctx context.Context, cfg Config) (*Link, error) {
	if cfg.Directory == nil || cfg.Tunnel == nil {
		return nil, errors.New("peer link: a directory and a tunnel are required")
	}
	cfg.defaults()
	l := &Link{cfg: cfg, peers: map[party.Fingerprint]*peer{}, news: make(chan struct{}), mail: make(chan struct{}), relisten: make(chan struct{}, 1), version: 1}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	if err := l.Refresh(ctx); err != nil {
		l.Close()
		return nil, err
	}
	l.wg.Add(2)
	go func() { defer l.wg.Done(); l.listenLoop() }()
	go func() { defer l.wg.Done(); l.refreshLoop() }()
	return l, nil
}

// changedLocked announces a new state.
func (l *Link) changedLocked() {
	l.version++
	close(l.news)
	l.news = make(chan struct{})
}

func (l *Link) refreshLoop() {
	t := time.NewTicker(l.cfg.RefreshEvery)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-t.C:
		}
		err := l.Refresh(l.ctx)
		if err != nil && !failing && l.ctx.Err() == nil {
			l.cfg.OnFault(fmt.Errorf("reading the party registry: %w", err))
		}
		failing = err != nil
	}
}

// Refresh implements peerport.Link.
//
// spec: SPO-Xpeerlink-SEC-204
func (l *Link) Refresh(ctx context.Context) error {
	l.refreshing.Lock()
	defer l.refreshing.Unlock()
	r, err := l.cfg.Directory.Roster(ctx)
	if err != nil {
		return err
	}
	var drop []*conn
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return ports.ErrClosed
	}
	now, before, changed := time.Now(), l.allowedLocked(), false
	next := map[party.Fingerprint]peerport.RosterPeer{}
	for _, p := range r.Peers {
		next[p.Party] = p
	}
	for fp, p := range l.peers {
		n, ok := next[fp]
		if ok && l.self == r.Self && n.Listen == p.info.Listen && n.Dial == p.info.Dial {
			if n != p.info {
				p.info, changed = n, true
				p.sess.SetCanDial(n.HasAddress)
				p.poke()
			}
			delete(next, fp)
			continue
		}
		// gone, revoked, or no longer reached under the same keys
		p.cancel()
		if p.conn != nil {
			drop = append(drop, p.conn)
		}
		delete(l.peers, fp)
		changed = true
	}
	rekeyed := l.listen != r.Listen
	l.self, l.listen = r.Self, r.Listen
	for fp, n := range next {
		p := &peer{fp: fp, info: n, sess: domain.New(r.Self, fp, n.HasAddress, l.cfg.Timing, now), wake: make(chan struct{}, 1), tokens: helloBurst, filled: now}
		p.ctx, p.cancel = context.WithCancel(l.ctx)
		l.peers[fp] = p
		changed = true
		l.wg.Add(1)
		go func() { defer l.wg.Done(); l.dialLoop(p) }()
	}
	if changed {
		l.changedLocked()
	}
	allowed, ln, stop := l.allowedLocked(), l.ln, l.lnStop
	l.mu.Unlock()
	for _, c := range drop {
		c.end("the party was revoked or its keys changed", false)
	}
	if slices.Equal(before, allowed) && !rekeyed {
		return nil
	}
	if ln != nil && rekeyed {
		stop() // it listens under a node key that this device no longer has
	} else if ln != nil {
		// Never an engine with an empty list; and one whose list could not be
		// changed must not go on with the old one.
		if len(allowed) == 0 {
			stop()
		} else if err := ln.SetAllowed(allowed); err != nil {
			l.cfg.OnFault(fmt.Errorf("changing the access list: %w", err))
			stop()
		}
	}
	select {
	case l.relisten <- struct{}{}:
	default:
	}
	return nil
}

// allowedLocked is the dial keys the listener admits, sorted.
func (l *Link) allowedLocked() []party.NodeKey {
	var ks []party.NodeKey
	for _, p := range l.peers {
		if p.info.Dial != (party.NodeKey{}) {
			ks = append(ks, p.info.Dial)
		}
	}
	slices.SortFunc(ks, func(a, b party.NodeKey) int { return strings.Compare(string(a[:]), string(b[:])) })
	return ks
}

func (l *Link) allowed() []party.NodeKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowedLocked()
}

// stop closes an engine and waits for it. An engine that does not stop is
// reported at once and by Close.
//
// spec: SPO-Xpeerlink-OUT-203
func (l *Link) stop(what string, e interface{ CloseWithin(time.Duration) error }) bool {
	err := e.CloseWithin(l.cfg.StopTimeout)
	if err == nil {
		return true
	}
	if !errors.Is(err, peerport.ErrTunnelStuck) {
		err = fmt.Errorf("%w: %w", peerport.ErrTunnelStuck, err)
	}
	err = fmt.Errorf("%s: %w", what, err)
	l.mu.Lock()
	l.stuck = append(l.stuck, err)
	l.mu.Unlock()
	l.cfg.OnFault(err)
	return false
}

// ---- listening ------------------------------------------------------------------

// listenLoop keeps a listening engine up while there is somebody to admit.
//
// spec: SPO-Xpeerlink-SEC-203
func (l *Link) listenLoop() {
	wait := l.cfg.Timing.BackoffBase
	said := "" // a fault that lasts is told once: a service would fill its log
	for l.ctx.Err() == nil {
		l.mu.Lock()
		allowed, own := l.allowedLocked(), l.listen
		l.mu.Unlock()
		if len(allowed) == 0 {
			select {
			case <-l.relisten:
			case <-l.ctx.Done():
			}
			continue
		}
		start, cancelStart := context.WithTimeout(l.ctx, l.cfg.ListenTimeout)
		ln, err := l.cfg.Tunnel.Listen(start, allowed)
		cancelStart()
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			if err.Error() != said {
				said = err.Error()
				l.cfg.OnFault(fmt.Errorf("listening for peers: %w", err))
			}
			sleep(l.ctx, wait)
			wait = min(2*wait, l.cfg.Timing.BackoffMax)
			continue
		}
		said = ""
		started := time.Now()
		ctx, cancel := context.WithCancel(l.ctx)
		// Not beside a Refresh: its newer list must not be followed by the one
		// read here, which could still name a party revoked since.
		l.refreshing.Lock()
		l.mu.Lock()
		l.ln, l.lnStop = ln, cancel
		now, rekeyed := l.allowedLocked(), l.listen != own
		l.mu.Unlock()
		if rekeyed {
			cancel()
		} else if !slices.Equal(now, allowed) { // changed while the engine started
			if len(now) == 0 || ln.SetAllowed(now) != nil {
				cancel()
			}
		}
		l.refreshing.Unlock()
		err = l.accept(ctx, ln)
		l.mu.Lock()
		l.ln, l.lnStop = nil, nil
		l.mu.Unlock()
		cancel()
		if !l.stop("the listening tunnel", ln) {
			return // its key may be live: no second engine
		}
		if err != nil && l.ctx.Err() == nil {
			l.cfg.OnFault(fmt.Errorf("the listener ended: %w", err))
			if time.Since(started) > l.cfg.Timing.Settled {
				wait = l.cfg.Timing.BackoffBase
			}
			sleep(l.ctx, wait)
			wait = min(2*wait, l.cfg.Timing.BackoffMax)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// accept serves the listener until ctx ends (nil) or it fails for good.
func (l *Link) accept(ctx context.Context, ln Listener) error {
	sem := make(chan struct{}, maxHandshakes)
	retry := 10 * time.Millisecond
	for {
		s, key, err := ln.Accept(ctx)
		switch {
		case ctx.Err() != nil:
			if err == nil {
				streamport.Abort(s)
			}
			return nil
		case errors.Is(err, streamport.ErrAcceptRetry):
			sleep(ctx, retry)
			retry = min(2*retry, time.Second)
			continue
		case err != nil:
			return err
		}
		retry = 10 * time.Millisecond
		p := l.admit(key)
		if p == nil {
			streamport.Abort(s)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			l.handshakeEnded(p)
			streamport.Abort(s)
			continue
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer func() { <-sem; l.handshakeEnded(p) }()
			l.inbound(p, key, s)
		}()
	}
}

func (l *Link) handshakeEnded(p *peer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p.hands--
}

// admit is the peer that dials under key, if it may have a handshake now. It takes
// one of the peer's places: handshakeEnded gives it back.
//
// spec: SPO-Xpeerlink-SEC-207
func (l *Link) admit(key party.NodeKey) *peer {
	l.mu.Lock()
	defer l.mu.Unlock()
	if key == (party.NodeKey{}) {
		return nil
	}
	for _, p := range l.peers {
		if p.info.Dial != key {
			continue
		}
		now := time.Now()
		p.tokens = min(helloBurst, p.tokens+now.Sub(p.filled).Seconds()/helloEvery.Seconds())
		p.filled = now
		if p.tokens < 1 || p.hands >= maxPeerHandshakes {
			return nil
		}
		p.tokens--
		p.hands++
		return p
	}
	return nil
}

// inbound runs the listener's side of the handshake (SPO-Xpeerlink-SEC-202): the
// dialler's Hello is checked before a byte is sent, and a refused one gets no
// answer.
func (l *Link) inbound(p *peer, key party.NodeKey, s streamport.Stream) {
	ctx, cancel := context.WithTimeout(p.ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, func() { streamport.Abort(s) })()
	l.mu.Lock()
	own := l.listen
	l.mu.Unlock()
	s.SetDeadline(time.Now().Add(l.cfg.HandshakeTimeout))
	_, env, err := readFrame(s, onlyHello)
	if err != nil {
		streamport.Abort(s)
		return
	}
	id, err := l.cfg.Directory.VerifyHello(ctx, env, p.fp, party.LinkHello{Dial: key, Listen: own})
	if err != nil {
		streamport.Abort(s)
		return
	}
	answer, _, err := l.cfg.Directory.Hello(ctx, p.fp, party.LinkHello{Listener: true, Dial: key, Listen: own, Answers: id})
	if err != nil {
		streamport.Abort(s)
		return
	}
	// The connection is offered before the answer goes out, so that a dialler never
	// takes for live a connection this side turned down; the write lock keeps any
	// other frame behind the answer.
	c := l.newConn(p, p.fp, s)
	c.wmu.Lock()
	taken := l.offer(c)
	if taken {
		err = c.writeLocked(frameHello, answer)
	}
	c.wmu.Unlock()
	if !taken {
		streamport.Abort(s)
		return
	}
	if err == nil {
		l.run(c)
	}
}

// ---- dialling -------------------------------------------------------------------

func (l *Link) dialLoop(p *peer) {
	for p.ctx.Err() == nil {
		l.mu.Lock()
		at, ok := p.sess.DialAt()
		l.mu.Unlock()
		var due <-chan time.Time
		var t *time.Timer
		if ok {
			t = time.NewTimer(time.Until(at))
			due = t.C
		}
		dial := false
		select {
		case <-p.ctx.Done():
		case <-p.wake:
		case <-due:
			dial = true
		}
		if t != nil {
			t.Stop()
		}
		if dial && !l.dial(p) {
			return
		}
	}
}

// dial makes one connection and stays until it has ended and its engine has
// stopped. It reports false when the engine did not stop: its key may be live, so
// this peer is not dialled again.
//
// spec: SPO-Xpeerlink-INV-203
func (l *Link) dial(p *peer) bool {
	l.mu.Lock()
	info, self := p.info, l.self
	_, wanted := p.sess.DialAt()
	l.mu.Unlock()
	if !wanted { // the peer's own connection came first
		return true
	}
	fail := func(err error) {
		l.mu.Lock()
		p.sess.DialFailed(err.Error(), time.Now())
		if l.peers[info.Party] == p {
			l.changedLocked()
		}
		l.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(p.ctx, l.cfg.DialTimeout)
	defer cancel()
	d, err := l.cfg.Tunnel.Dialer(ctx, info)
	if err != nil {
		fail(err)
		return true
	}
	c, err := l.outbound(ctx, p, info, self, d)
	if err != nil {
		fail(err)
	} else {
		l.wg.Add(1)
		go func() { defer l.wg.Done(); c.ping() }()
		<-c.done
	}
	return l.stop("the tunnel to "+info.Name, d)
}

// outbound dials and runs the dialler's side of the handshake.
func (l *Link) outbound(ctx context.Context, p *peer, info peerport.RosterPeer, self party.Fingerprint, d Dialer) (*conn, error) {
	s, key, err := d.Dial(ctx)
	if err != nil {
		return nil, err
	}
	bad := func(err error) (*conn, error) { streamport.Abort(s); return nil, err }
	if key != info.Listen {
		return bad(errors.New("the tunnel leads to another node key"))
	}
	hctx, cancel := context.WithTimeout(p.ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(hctx, func() { streamport.Abort(s) })
	defer stop()
	h := party.LinkHello{Dial: d.NodeKey(), Listen: info.Listen}
	env, id, err := l.cfg.Directory.Hello(hctx, info.Party, h)
	if err != nil {
		return bad(err)
	}
	s.SetDeadline(time.Now().Add(l.cfg.HandshakeTimeout))
	if err := writeFrame(s, frameHello, env, l.cfg.HandshakeTimeout, l.cfg.HandshakeTimeout); err != nil {
		return bad(fmt.Errorf("saying hello: %w", err))
	}
	_, answer, err := readFrame(s, onlyHello)
	if err != nil {
		return bad(fmt.Errorf("no answer to the hello (does the peer have this device's card, and is this device still enrolled there?): %w", err))
	}
	h.Listener, h.Answers = true, id
	if _, err := l.cfg.Directory.VerifyHello(hctx, answer, info.Party, h); err != nil {
		return bad(err)
	}
	c := l.newConn(p, self, s)
	if !l.offer(c) {
		return bad(errors.New("the peer's own connection was kept"))
	}
	l.wg.Add(1)
	go func() { defer l.wg.Done(); c.read() }()
	return c, nil
}

// ---- connections ----------------------------------------------------------------

// offer presents an authenticated connection to the peer's session, and closes
// the one it replaces.
func (l *Link) offer(c *conn) bool {
	c.s.SetDeadline(time.Time{})
	l.mu.Lock()
	if l.closed || l.peers[c.p.fp] != c.p {
		l.mu.Unlock()
		return false
	}
	take, _, _ := c.p.sess.Offer(c.id, c.dialler, time.Now())
	if !take {
		l.mu.Unlock()
		return false
	}
	old := c.p.conn
	c.p.conn = c
	c.p.poke()
	l.changedLocked()
	l.mu.Unlock()
	if old != nil {
		old.end("replaced by a newer connection", false)
	}
	return true
}

// run serves an inbound connection until it ends.
func (l *Link) run(c *conn) {
	l.wg.Add(1)
	go func() { defer l.wg.Done(); c.read() }()
	l.wg.Add(1)
	go func() { defer l.wg.Done(); c.ping() }()
}

func (l *Link) connEnded(c *conn, why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queue = slices.DeleteFunc(l.queue, func(q queued) bool { return q.c == c }) // the peer sends them again
	if c.p.conn != c {
		return
	}
	c.p.conn = nil
	c.p.sess.Ended(c.id, why, time.Now())
	c.p.poke()
	if l.peers[c.p.fp] == c.p {
		l.changedLocked()
	}
}

func (l *Link) enqueue(q queued) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.peers[q.c.p.fp] != q.c.p || q.c.p.conn != q.c {
		return
	}
	l.queue = append(l.queue, q)
	close(l.mail)
	l.mail = make(chan struct{})
}

// ---- the port -------------------------------------------------------------------

func (l *Link) presenceLocked() peerport.Presence {
	out := peerport.Presence{Version: l.version}
	for _, p := range l.peers {
		x := peerport.Peer{Party: p.info.Party, Name: p.info.Name, State: p.sess.State(), CanDial: p.info.HasAddress, CanAccept: p.info.Dial != (party.NodeKey{})}
		if id, ok := p.sess.Online(); ok {
			x.Session = uint64(id)
		}
		out.Peers = append(out.Peers, x)
	}
	slices.SortFunc(out.Peers, func(a, b peerport.Peer) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Presence implements peerport.Link.
func (l *Link) Presence() peerport.Presence {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.presenceLocked()
}

// WaitPresence implements peerport.Link.
func (l *Link) WaitPresence(ctx context.Context, seen uint64) (peerport.Presence, error) {
	for {
		l.mu.Lock()
		p, news := l.presenceLocked(), l.news
		l.mu.Unlock()
		switch {
		case ctx.Err() != nil:
			return p, ctx.Err()
		case l.ctx.Err() != nil:
			return p, ports.ErrClosed
		case p.Version > seen:
			return p, nil
		}
		select {
		case <-news:
		case <-ctx.Done():
		case <-l.ctx.Done():
		}
	}
}

// Connect implements peerport.Link.
func (l *Link) Connect(ctx context.Context, to party.Fingerprint) error {
	hurried := false
	for {
		l.mu.Lock()
		p, news := l.peers[to], l.news
		if p == nil {
			l.mu.Unlock()
			if l.ctx.Err() != nil {
				return ports.ErrClosed
			}
			return ports.ErrNoRoute
		}
		st := p.sess.State()
		if !st.Online && !hurried {
			hurried = true
			p.sess.Hurry(time.Now())
			p.poke()
		}
		none := !p.info.HasAddress && p.info.Dial == (party.NodeKey{})
		l.mu.Unlock()
		if st.Online {
			return nil
		}
		if none {
			return peerport.ErrNoCard
		}
		select {
		case <-news:
		case <-l.ctx.Done():
			return ports.ErrClosed
		case <-ctx.Done():
			if st.Why != "" {
				return fmt.Errorf("%w (last try: %s)", ctx.Err(), st.Why)
			}
			return ctx.Err()
		}
	}
}

// Send implements peerport.Link.
func (l *Link) Send(ctx context.Context, to party.Fingerprint, env []byte) error {
	if len(env) == 0 || len(env) > party.MaxEnvelopeBytes {
		return ports.ErrEnvelopeSize
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	closed := l.closed
	var c *conn
	if p := l.peers[to]; p != nil {
		c = p.conn
	}
	l.mu.Unlock()
	switch {
	case closed:
		return ports.ErrClosed
	case c == nil:
		return ports.ErrNoRoute
	}
	return c.deliver(ctx.Done(), ctx.Err, env)
}

// Receive implements peerport.Link.
func (l *Link) Receive(ctx context.Context) (peerport.Delivery, error) {
	for {
		if err := ctx.Err(); err != nil {
			return peerport.Delivery{}, err
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return peerport.Delivery{}, ports.ErrClosed
		}
		if len(l.queue) > 0 {
			q := l.queue[0]
			l.queue[0] = queued{}
			l.queue = l.queue[1:]
			l.mu.Unlock()
			return peerport.NewDelivery(q.c.p.fp, ports.NetworkReceived(q.env),
				func() error { return q.c.answer(frameAck, q.h) }, func() error { return q.c.answer(frameDecline, q.h) }), nil
		}
		mail := l.mail
		l.mu.Unlock()
		select {
		case <-mail:
		case <-ctx.Done():
		case <-l.ctx.Done():
		}
	}
}

// Close implements peerport.Link.
//
// spec: SPO-Xpeerlink-OUT-203
func (l *Link) Close() error {
	l.mu.Lock()
	l.closed = true
	var conns []*conn
	for _, p := range l.peers {
		if p.conn != nil {
			conns = append(conns, p.conn)
		}
	}
	l.mu.Unlock()
	for _, c := range conns { // in order: an acknowledgement just written still arrives
		c.end("this device stopped", true)
	}
	l.cancel()
	l.wg.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.stuck...)
}
