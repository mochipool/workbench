package peerlink

import "time"

// Doing is what an operator is doing for a peer, as their own program says it. It is a
// courtesy and never evidence: that somebody signed is shown by the signature alone.
type Doing uint8

const (
	// Nothing ends what was said before.
	Nothing Doing = iota
	// Writing a message to that peer.
	Writing
	// Reading a signing request of that peer, on the screen now.
	Reading
	// Signing it: the operator said yes, and the signature is being made.
	Signing
)

// Activity is all that is said about it. It has no text, no count and no time, and
// About is the message id of the signing request, which the peer made itself; it is zero
// for Writing and Nothing.
//
// spec: SPO-Xpeerlink-SEC-214
type Activity struct {
	Doing Doing
	About [16]byte
}

// Valid reports a known activity that carries what it has to and nothing else.
func (a Activity) Valid() bool {
	switch a.Doing {
	case Nothing, Writing:
		return a.About == [16]byte{}
	case Reading, Signing:
		return a.About != [16]byte{}
	}
	return false
}

const (
	// ActivityEvery is how often an activity that goes on is said again.
	ActivityEvery = 5 * time.Second
	// ActivityLife is how long one is shown after it was last said.
	ActivityLife = 12 * time.Second
)

// Said is an activity and when it arrived, by this computer's own clock.
type Said struct {
	Activity
	At time.Time
}

// Fresh reports that it is still to be shown.
func (s Said) Fresh(now time.Time) bool {
	return s.Doing != Nothing && now.Sub(s.At) < ActivityLife
}
