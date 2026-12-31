// Package fakelink is peerport.Link in memory, for the tests of what is built on
// the peer link. A Hub holds the devices; two devices that enrolled each other
// are connected while both are up and the path between them is not cut. There is
// no tunnel, no handshake and no clock. It passes the contract of peerporttest.
//
// It is a test support package: nothing outside tests imports it.
package fakelink

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Hub connects links.
type Hub struct {
	mu    sync.Mutex
	links map[party.Fingerprint]*Link
	cut   map[[2]party.Fingerprint]bool
	ids   uint64
}

// NewHub makes a hub with no device.
func NewHub() *Hub {
	return &Hub{links: map[party.Fingerprint]*Link{}, cut: map[[2]party.Fingerprint]bool{}}
}

func pair(a, b party.Fingerprint) [2]party.Fingerprint {
	if peerlink.Primary(a, b) == a {
		return [2]party.Fingerprint{a, b}
	}
	return [2]party.Fingerprint{b, a}
}

// Link brings a device up. enrolled is its registry: local name to party. Bring
// it up again, with the same fingerprint, after Close to model a restart.
func (h *Hub) Link(self party.Fingerprint, enrolled map[string]party.Fingerprint) *Link {
	l := &Link{hub: h, self: self, peers: map[party.Fingerprint]*peer{}, news: make(chan struct{}), mail: make(chan struct{}), done: make(chan struct{}), version: 1}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.links[self] = l
	l.enrol(enrolled)
	h.reconcile()
	return l
}

// Cut takes the path between two devices away (deliveries that wait for an answer
// fail), or gives it back.
func (h *Hub) Cut(a, b party.Fingerprint, cut bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cut[pair(a, b)] = cut
	h.reconcile()
}

// reconcile makes every session what the hub's state says. Called with mu held.
func (h *Hub) reconcile() {
	for _, l := range h.links {
		changed := false
		for fp, p := range l.peers {
			o := h.links[fp]
			up := !l.closed && o != nil && !o.closed && o.peers[l.self] != nil && !h.cut[pair(l.self, fp)]
			if up && p.far == o {
				continue
			}
			if p.far != nil { // ended, or the far device restarted
				l.drop(p)
				changed = true
			}
			if up {
				h.ids++
				p.far, p.session, p.since = o, h.ids, time.Now()
				changed = true
			}
		}
		if changed {
			l.changed()
		}
	}
}

type peer struct {
	name    string
	far     *Link // nil while offline
	session uint64
	since   time.Time
	waiting map[*item]bool // sent by this side, not answered
	said    *peerlink.Said
}

type item struct {
	from party.Fingerprint
	to   *Link
	env  []byte
	res  chan error // capacity 1
}

// Link is one device.
type Link struct {
	hub  *Hub
	self party.Fingerprint
	// all guarded by hub.mu
	peers   map[party.Fingerprint]*peer
	version uint64
	news    chan struct{}
	queue   []*item
	mail    chan struct{}
	closed  bool
	done    chan struct{}
	// Activity: this device says and takes activities. Set it before the first use.
	Activity bool
}

var (
	_ peerport.Link         = (*Link)(nil)
	_ peerport.ActivityLink = (*Link)(nil)
)

// Tell implements peerport.ActivityLink.
func (l *Link) Tell(to party.Fingerprint, a peerlink.Activity) {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	p := l.peers[to]
	if p == nil || p.far == nil || !l.Activity || !p.far.Activity || !a.Valid() {
		return
	}
	if q := p.far.peers[l.self]; q != nil {
		q.said = &peerlink.Said{Activity: a, At: time.Now()}
	}
}

// Told implements peerport.ActivityLink.
func (l *Link) Told() map[party.Fingerprint]peerlink.Said {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	out := map[party.Fingerprint]peerlink.Said{}
	for fp, p := range l.peers {
		if p.said != nil && p.far != nil {
			out[fp] = *p.said
		}
	}
	return out
}

func (l *Link) changed() {
	l.version++
	close(l.news)
	l.news = make(chan struct{})
}

func (l *Link) enrol(m map[string]party.Fingerprint) {
	keep := map[party.Fingerprint]bool{}
	for name, fp := range m {
		keep[fp] = true
		if p := l.peers[fp]; p != nil {
			p.name = name
			continue
		}
		l.peers[fp] = &peer{name: name, since: time.Now(), waiting: map[*item]bool{}}
	}
	for fp, p := range l.peers {
		if !keep[fp] {
			l.drop(p)
			delete(l.peers, fp)
		}
	}
	l.changed()
}

// drop ends p's connection from this side.
func (l *Link) drop(p *peer) {
	for it := range p.waiting {
		it.res <- fmt.Errorf("%w: the connection ended", peerport.ErrNotAcknowledged)
		it.to.queue = slices.DeleteFunc(it.to.queue, func(x *item) bool { return x == it })
	}
	clear(p.waiting)
	p.far, p.session, p.since, p.said = nil, 0, time.Now(), nil
}

// Enroll replaces the device's registry, as an enrolment or a revocation does.
func (l *Link) Enroll(enrolled map[string]party.Fingerprint) {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	l.enrol(enrolled)
	l.hub.reconcile()
}

func (l *Link) presence() peerport.Presence {
	out := peerport.Presence{Version: l.version}
	for fp, p := range l.peers {
		out.Peers = append(out.Peers, peerport.Peer{Party: fp, Name: p.name, Session: p.session, CanDial: true, CanAccept: true,
			State: peerlink.State{Online: p.far != nil, Since: p.since, DialledByUs: p.far != nil && peerlink.Primary(l.self, fp) == l.self}})
	}
	slices.SortFunc(out.Peers, func(a, b peerport.Peer) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Presence implements peerport.Link.
func (l *Link) Presence() peerport.Presence {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	return l.presence()
}

// WaitPresence implements peerport.Link.
func (l *Link) WaitPresence(ctx context.Context, seen uint64) (peerport.Presence, error) {
	for {
		l.hub.mu.Lock()
		p, news, closed := l.presence(), l.news, l.closed
		l.hub.mu.Unlock()
		switch {
		case ctx.Err() != nil:
			return p, ctx.Err()
		case closed:
			return p, envelopeport.ErrClosed
		case p.Version > seen:
			return p, nil
		}
		select {
		case <-news:
		case <-ctx.Done():
		case <-l.done:
		}
	}
}

// Connect implements peerport.Link.
func (l *Link) Connect(ctx context.Context, to party.Fingerprint) error {
	for {
		l.hub.mu.Lock()
		p, news, closed := l.peers[to], l.news, l.closed
		online := p != nil && p.far != nil
		l.hub.mu.Unlock()
		switch {
		case closed:
			return envelopeport.ErrClosed
		case p == nil:
			return envelopeport.ErrNoRoute
		case online:
			return nil
		}
		select {
		case <-news:
		case <-l.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Send implements peerport.Link.
func (l *Link) Send(ctx context.Context, to party.Fingerprint, env []byte) error {
	if len(env) == 0 || len(env) > party.MaxEnvelopeBytes {
		return envelopeport.ErrEnvelopeSize
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.hub.mu.Lock()
	p := l.peers[to]
	if l.closed || p == nil || p.far == nil {
		closed := l.closed
		l.hub.mu.Unlock()
		if closed {
			return envelopeport.ErrClosed
		}
		return envelopeport.ErrNoRoute
	}
	it := &item{from: l.self, to: p.far, env: append([]byte(nil), env...), res: make(chan error, 1)}
	p.waiting[it] = true
	it.to.queue = append(it.to.queue, it)
	close(it.to.mail)
	it.to.mail = make(chan struct{})
	l.hub.mu.Unlock()
	select {
	case err := <-it.res:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Receive implements peerport.Link.
func (l *Link) Receive(ctx context.Context) (peerport.Delivery, error) {
	for {
		if err := ctx.Err(); err != nil {
			return peerport.Delivery{}, err
		}
		l.hub.mu.Lock()
		if l.closed {
			l.hub.mu.Unlock()
			return peerport.Delivery{}, envelopeport.ErrClosed
		}
		if len(l.queue) > 0 {
			it := l.queue[0]
			l.queue = l.queue[1:]
			l.hub.mu.Unlock()
			return peerport.NewDelivery(it.from, envelopeport.NetworkReceived(it.env),
				func() error { return l.answer(it, nil) },
				func() error {
					return l.answer(it, fmt.Errorf("%w: it could not process it now", peerport.ErrNotAcknowledged))
				}), nil
		}
		mail := l.mail
		l.hub.mu.Unlock()
		select {
		case <-mail:
		case <-ctx.Done():
		case <-l.done:
		}
	}
}

func (l *Link) answer(it *item, err error) error {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	if s := l.hub.links[it.from]; s != nil {
		if p := s.peers[l.self]; p != nil && p.waiting[it] {
			delete(p.waiting, it)
			it.res <- err
			return nil
		}
	}
	return errors.New("the connection ended")
}

// Refresh implements peerport.Link: Enroll already took effect.
func (l *Link) Refresh(context.Context) error { return nil }

// Close implements peerport.Link.
func (l *Link) Close() error {
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.done)
	l.hub.reconcile()
	return nil
}
