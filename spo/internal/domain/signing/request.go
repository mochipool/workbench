package signing

import "time"

// RequestState is where a request stands on the device of the signer.
type RequestState string

// The states of a request. Pending goes to Signing when an approval claims it, and to
// Refused; Signing goes to Approved, or back to Pending when nothing was answered.
const (
	RequestPending  RequestState = "pending"
	RequestSigning  RequestState = "signing" // claimed by an approval that has not stored its response
	RequestApproved RequestState = "approved"
	RequestRefused  RequestState = "refused"
)

// ViaFile is the stored name of the one way a request arrives that is no network.
const ViaFile = "file"

// Request is an admitted request, with what was decided for it. A
// refused request is kept without its body, its auxiliary data and its
// purpose: its id, sender, reason and time, and the session and body hash
// that the notice of the session's end is matched against. Ids, hashes and
// fingerprints are in hex, as they are stored.
type Request struct {
	ID         string       `json:"id"` // message id
	From       string       `json:"from"`
	FromName   string       `json:"fromName"`
	Collection string       `json:"collection"`
	Slot       int          `json:"slot"`
	Role       string       `json:"role"`
	KeyHash    string       `json:"keyHash"`
	Operation  string       `json:"operation"`
	BodyHash   string       `json:"bodyHash"`
	Body       []byte       `json:"body,omitempty"`
	Aux        []byte       `json:"aux,omitempty"`
	TTL        uint64       `json:"ttl"`
	Magic      uint32       `json:"magic"`
	Purpose    string       `json:"purpose,omitempty"`
	Via        string       `json:"via"`
	ReceivedAt int64        `json:"receivedAt"`
	Expires    int64        `json:"expires"`
	State      RequestState `json:"state"`
	// Reviewed is the body hash the operator was shown; an approval needs
	// it to equal BodyHash (SPO-Xparty-INV-016).
	Reviewed string `json:"reviewed,omitempty"`
	// SigningSince is the unix time of the claim that put the request in the
	// signing state.
	SigningSince int64  `json:"signingSince,omitempty"`
	Reason       string `json:"reason,omitempty"`
	// Silent: the refusal was kept to ourselves (SPO-Xparty-INV-006).
	Silent bool `json:"silent,omitempty"`
	// Response is the sealed answer, a response or a refusal,
	// kept so that a lost reply can be sent again (SPO-Xparty-INV-017).
	ResponseID string `json:"responseId,omitempty"`
	Response   []byte `json:"response,omitempty"`
	Closed     string `json:"closed,omitempty"` // the outcome it was closed with
	// Unchecked: the request waits like any other, with its body, but this
	// signer's chain view gave no answer when it was checked. It is checked again
	// and cannot be approved before that
	// (SPO-Xparty-INV-201). UncheckedWhy is what the provider said.
	Unchecked    bool   `json:"unchecked,omitempty"`
	UncheckedWhy string `json:"uncheckedWhy,omitempty"`
}

// Undecided: the operator has not answered it.
func (q Request) Undecided() bool { return q.State == RequestPending || q.State == RequestSigning }

// OverNetwork: the request did not arrive by file. A stored via that is
// anything but "file" is a network (SPO-Xparty-PRE-007).
func (q Request) OverNetwork() bool { return q.Via != ViaFile }

// Claimable reports that an approval may take the request: it is pending, or
// it was claimed by an approval that never stored its response and has been in
// the signing state longer than timeout (a crash mid-sign). That is the only
// way out of the signing state other than the approval's own end
// (SPO-Xparty-INV-028).
func (q Request) Claimable(now time.Time, timeout time.Duration) bool {
	return q.State == RequestPending ||
		(q.State == RequestSigning && now.Unix() >= q.SigningSince+int64(timeout/time.Second))
}

// WaitsForCheck: it is still to be compared with the chain, and still matters.
func (q Request) WaitsForCheck(now time.Time) bool {
	return q.Unchecked && q.State == RequestPending && q.Closed == "" && q.Expires >= now.Unix()
}

// MarkUnchecked records that the chain gave no answer, and why.
func (q *Request) MarkUnchecked(why string) { q.Unchecked, q.UncheckedWhy = true, why }

// MarkChecked records that the chain gave its answer.
func (q *Request) MarkChecked() { q.Unchecked, q.UncheckedWhy = false, "" }

// MarkReviewed records that the operator was shown the body of the request
// (SPO-Xparty-INV-016).
func (q *Request) MarkReviewed() { q.Reviewed = q.BodyHash }

// ReviewedAs reports that the operator was shown that body, and that it is the
// request's.
func (q Request) ReviewedAs(hash string) bool { return q.Reviewed == hash && q.BodyHash == hash }

// Refuse ends the request on arrival and drops what a refused request is not kept
// with (SPO-Xparty-INV-022).
func (q *Request) Refuse(reason string, silent bool) {
	q.Body, q.Aux, q.Purpose, q.Operation = nil, nil, "", ""
	q.State, q.Reason, q.Silent = RequestRefused, reason, silent
	q.MarkChecked()
}

// Claim marks the request as being signed since now. It refuses one that is closed,
// that is not claimable or whose body was not reviewed.
//
// spec: SPO-Xparty-INV-028
func (q *Request) Claim(now time.Time, timeout time.Duration) bool {
	if q.Closed != "" || !q.Claimable(now, timeout) || !q.ReviewedAs(q.BodyHash) {
		return false
	}
	q.State, q.SigningSince = RequestSigning, now.Unix()
	return true
}

// ClaimedAt reports that the claim made at that time still holds the request: no
// other approval took over.
func (q Request) ClaimedAt(since int64) bool {
	return q.State == RequestSigning && q.SigningSince == since
}

// Release puts a request back that a claim ended without an answer.
func (q *Request) Release(since int64) bool {
	if !q.ClaimedAt(since) {
		return false
	}
	q.State, q.SigningSince = RequestPending, 0
	return true
}

// Approve stores the sealed answer of the claim made at that time.
//
// spec: SPO-Xparty-INV-028
func (q *Request) Approve(since int64, id string, sealed []byte) bool {
	if !q.ClaimedAt(since) {
		return false
	}
	q.State, q.SigningSince, q.ResponseID, q.Response = RequestApproved, 0, id, sealed
	return true
}

// Answer keeps the sealed refusal of a request that was refused on arrival.
func (q *Request) Answer(id string, sealed []byte) { q.ResponseID, q.Response = id, sealed }

// Decline stores the operator's refusal and its sealed answer. It refuses a request
// that is closed or not claimable.
func (q *Request) Decline(now time.Time, timeout time.Duration, reason, id string, sealed []byte) bool {
	if q.Closed != "" || !q.Claimable(now, timeout) {
		return false
	}
	q.State, q.Reason, q.ResponseID, q.Response = RequestRefused, reason, id, sealed
	return true
}

// Reopen makes a request undecided again whose answer never left. It refuses one that
// is closed or expired, or is kept without its body.
func (q *Request) Reopen(now time.Time) bool {
	if q.Closed != "" || len(q.Body) == 0 || q.Expires < now.Unix() {
		return false
	}
	q.State, q.Reason, q.Reviewed, q.SigningSince, q.ResponseID, q.Response = RequestPending, "", "", 0, "", nil
	return true
}

// Close records the outcome it was closed with. The first one stays (SPO-Xparty-INV-036).
func (q *Request) Close(outcome string) {
	if q.Closed == "" {
		q.Closed = outcome
	}
}

// Inbox is the requests a signer holds.
type Inbox struct {
	Requests []Request `json:"requests"`
}

func (b *Inbox) first(is func(Request) bool) *Request {
	for i := range b.Requests {
		if is(b.Requests[i]) {
			return &b.Requests[i]
		}
	}
	return nil
}

// ByID is the request with that message id, or nil.
func (b *Inbox) ByID(id string) *Request {
	return b.first(func(q Request) bool { return q.ID == id })
}

// ByResponse is the request with that answer, or nil.
func (b *Inbox) ByResponse(id string) *Request {
	return b.first(func(q Request) bool { return q.ResponseID == id })
}

// PendingFrom counts the undecided requests of one sender
// (SPO-Xparty-INV-022).
func (b *Inbox) PendingFrom(from string) int {
	n := 0
	for _, q := range b.Requests {
		if q.From == from && q.Undecided() {
			n++
		}
	}
	return n
}

// UncheckedFrom counts the undecided requests of one sender that could not be checked,
// and the bytes they hold.
//
// spec: SPO-Xparty-INV-201
func (b *Inbox) UncheckedFrom(from string) (n, size int) {
	for _, q := range b.Requests {
		if q.From == from && q.Unchecked && q.Undecided() {
			n++
			size += len(q.Body) + len(q.Aux)
		}
	}
	return n, size
}

// About tells whether that sender asked for anything of a session, and whether one of
// those requests was for that body.
//
// spec: SPO-Xparty-INV-015
func (b *Inbox) About(session, from, bodyHash string) (known, named bool) {
	for _, q := range b.Requests {
		if q.Collection == session && q.From == from {
			known, named = true, named || q.BodyHash == bodyHash
		}
	}
	return known, named
}

// CloseSession closes the requests of a sender for a session that ended.
func (b *Inbox) CloseSession(session, from, outcome string) {
	for i := range b.Requests {
		if q := &b.Requests[i]; q.Collection == session && q.From == from {
			q.Close(outcome)
		}
	}
}

// CloseUndecided closes what waits for a decision, of a sender or, for nil, of all, and
// says how many that were.
//
// spec: SPO-Xparty-INV-033
func (b *Inbox) CloseUndecided(from *string, outcome string) int {
	n := 0
	for i := range b.Requests {
		if q := &b.Requests[i]; (from == nil || q.From == *from) && q.Closed == "" && q.Undecided() {
			q.Close(outcome)
			n++
		}
	}
	return n
}

// Prune drops what can no longer matter. A refused request is dropped when its
// envelope expires: a later duplicate is refused by the window check, and the
// replay log holds the id until then. Every other request is kept a day past
// its expiry. Refused entries per sender are capped at maxRefused,
// oldest first, so a flood of short-lived refused requests leaves bounded
// state.
//
// spec: SPO-Xparty-INV-029
func (b *Inbox) Prune(now time.Time, maxRefused int) {
	refused := map[string]int{}
	kept := b.Requests[:0]
	for _, q := range b.Requests {
		limit := q.Expires + 86400
		if q.State == RequestRefused {
			limit = q.Expires
		}
		if limit < now.Unix() {
			continue
		}
		if q.State == RequestRefused {
			refused[q.From]++
		}
		kept = append(kept, q)
	}
	b.Requests = kept
	kept = b.Requests[:0]
	for _, q := range b.Requests {
		if q.State == RequestRefused && refused[q.From] > maxRefused {
			refused[q.From]--
			continue
		}
		kept = append(kept, q)
	}
	b.Requests = kept
}
