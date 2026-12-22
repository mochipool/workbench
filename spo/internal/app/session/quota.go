package session

import (
	"sync"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// What one peer may send. Every envelope costs a transaction, and on a workspace
// kept elsewhere an upload of the whole sealed file; one that changes nothing for
// the operator costs as much. A peer over its share is declined before its
// envelope is opened, so nothing is lost: its device keeps the envelope and offers
// it again, less and less often. The numbers are far above what two operators
// and their devices send each other.
const (
	allBurst  = 256
	allEvery  = 6 * time.Second // one more, up to the burst
	idleBurst = 32
	idleEvery = 2 * time.Minute
)

// bucket is how much of a share is used up, as of at.
type bucket struct {
	used float64
	at   time.Time
}

func (b *bucket) drain(every time.Duration, now time.Time) {
	if !b.at.IsZero() {
		b.used = max(0, b.used-float64(now.Sub(b.at))/float64(every))
	}
	b.at = now
}

// quotas counts per peer of the link, whose device authenticated itself: nobody
// can use up another's share.
//
// spec: SPO-Xmail-SEC-020
type quotas struct {
	mu    sync.Mutex
	peers map[party.Fingerprint]*share
}

type share struct {
	all, idle bucket
	told      bool
}

func (q *quotas) of(p party.Fingerprint, now time.Time) *share {
	if q.peers == nil {
		q.peers = map[party.Fingerprint]*share{}
	}
	s := q.peers[p]
	if s == nil {
		s = &share{}
		q.peers[p] = s
	}
	s.all.drain(allEvery, now)
	s.idle.drain(idleEvery, now)
	return s
}

// over reports whether the peer's next envelope has to wait, and whether that is
// news. An envelope that may pass is counted.
func (q *quotas) over(p party.Fingerprint, now time.Time) (first, wait bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.of(p, now)
	if s.all.used+1 > allBurst || s.idle.used+1 > idleBurst {
		first, s.told = !s.told, true
		return first, true
	}
	s.all.used++
	if s.all.used < allBurst/2 && s.idle.used < idleBurst/2 {
		s.told = false
	}
	return false, false
}

// took counts an envelope that changed nothing.
func (q *quotas) took(p party.Fingerprint, idle bool, now time.Time) {
	if !idle {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.of(p, now).idle.used++
}

// idle reports an envelope after which the operator has nothing more than before.
func idle(h appmail.Handled) bool {
	switch h.Effect {
	case "proof-known", "proof-revoke-noted", "proof-renewal-again", "duplicate", "late-response", "acknowledged", "response-resent", "hello", "hold-no-room":
		return true
	}
	return h.Refused || h.Repeat
}
