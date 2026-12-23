// Package s3stand is an in-process S3 stand-in for tests, honest and hostile
// (ADR 0015 work package 3). It serves on 127.0.0.1 through net/http/httptest,
// over TLS with the test certificate (or plain http for the loopback opt-in),
// and is never linked by a release binary (the architecture test
// TestNoReleaseBinaryLinksTheS3StandIn says so).
//
// Honest mode implements the S3 semantics ADR 0015 relies on. Each is stated
// where it is implemented with its source: (doc) the AWS S3 user guide or API
// reference page named, (memory) recalled and not checked here. The fixed
// points:
//
//   - Strong read-after-write and list-after-write consistency (doc: S3 user
//     guide, "Amazon S3 data consistency model"): every request sees every
//     write that was answered before it.
//   - Conditional writes (doc: "How to prevent object overwrites with
//     conditional writes"): If-None-Match: * over a live object is 412;
//     If-Match with another ETag is 412; If-Match on a missing object, or one
//     whose current version is a delete marker, is 404 NoSuchKey.
//   - Versioning (doc: "Retaining multiple versions of objects with S3
//     Versioning", "Deleting object versions"): a put adds a version; a simple
//     delete adds a delete marker and removes nothing; a delete by version id
//     removes exactly that version. In an unversioned bucket a put replaces and
//     a delete removes.
//   - Object Lock (doc: "Locking objects with Object Lock"): a version with a
//     retain-until date in the future cannot be deleted by version id; in
//     governance mode a principal allowed to bypass can, with the
//     x-amz-bypass-governance-retention header; compliance mode has no bypass;
//     a simple delete still adds a delete marker; retention never prevents a
//     new version. Object Lock parameters need Content-MD5 or an
//     x-amz-checksum header (memory).
//   - ETag = quoted lower-case hex MD5 of the body for a plain single-part put
//     (memory; the ADR's lease does not depend on it beyond "different bytes,
//     different ETag").
//   - x-amz-checksum-sha256 is checked against the body and a mismatch is 400
//     BadDigest (doc: "Checking object integrity"; the error code is memory).
//   - Signature Version 4 is verified by a second implementation written here,
//     independent of platform/sigv4, so a signing bug in the client is caught;
//     a request time more than 15 minutes from the server's clock is 403
//     RequestTimeTooSkewed (memory).
//   - ListObjectsV2 and ListObjectVersions with pagination: keys in order;
//     versions of one key newest first; delete markers apart from versions.
//   - A bucket policy emulation: a principal limited to a key prefix, the deny
//     of a simple delete on named key patterns (ADR 0015 decision 3), and the
//     deny of a put without a conditional header.
//
// Hostile modes are switched per test with Inject (a Fault per request kind and
// key prefix) and the Admin methods (what a foreign principal or the store's
// operator does). Every request is recorded with its conditions (Records,
// UnconditionalPuts), so an adapter test can assert that no unconditional
// write was made where the ADR forbids one.
//
// Where the honest mode is laxer than S3, or its fidelity is not known. Tests
// must not rely on a row marked "laxer": a client that passes only because of
// it is wrong against a real store.
//
//	behaviour                                    stand-in                                  S3
//	two racing conditional writes                serialised: never 409 unless injected     may answer 409 ConditionalRequestConflict (doc) — laxer
//	retention headers on GET/HEAD                returned unless Principal.NoGetRetention  only with s3:GetObjectRetention (memory)
//	GET/HEAD of a missing key                    404, or 403 with Principal.NoList         403 without s3:ListBucket (doc: GetObject)
//	wrong region in the credential scope         403 AuthorizationHeaderMalformed          unknown (memory: 400)
//	a session token that is not the principal's  403 InvalidToken                          unknown (memory: 400)
//	expired token                                400 ExpiredToken                          memory
//	Object Lock without versioning               AddBucket panics                          impossible (doc)
//	version-id-marker that names no version      400 InvalidArgument                       memory
//	ETag                                         MD5 of the body, or opaque per write      not MD5 under SSE-KMS or multipart (memory)
//	                                             with Bucket.OpaqueETag
//	HEAD error                                   status only, no body                      the same (doc: HEAD has no body)
//	versioning suspended                         Bucket.Suspended: "null" version replaced memory
package s3stand

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Region is the region the stand-in signs for.
const Region = "us-test-1"

// MaxBody is the largest request body the stand-in reads.
const MaxBody = 16 << 20

// The operation names of a Record and a Fault.
const (
	OpPut           = "put"
	OpGet           = "get"
	OpHead          = "head"
	OpDelete        = "delete"
	OpDeleteVersion = "delete-version"
	OpList          = "list"
	OpListVersions  = "list-versions"
	OpVersioning    = "get-versioning"
	OpObjectLock    = "get-object-lock"
)

// Principal is one set of credentials and what the policy lets it do.
type Principal struct {
	AccessKeyID string
	Secret      string
	Token       string
	// Expires, when set, makes the token expire (403 ExpiredToken after it).
	Expires time.Time
	// Prefix limits every key and listing prefix to it ("" for none).
	Prefix string
	// MayBypassGovernance grants s3:BypassGovernanceRetention (the ADR's policy
	// denies it to everyone; tests of governance mode turn it on).
	MayBypassGovernance bool
	// NoList withholds s3:ListBucket: listings are denied, and a GET or HEAD of a
	// missing key answers 403 AccessDenied, not 404 (doc: GetObject, "If you
	// don't have the s3:ListBucket permission, Amazon S3 returns ... 403").
	NoList bool
	// NoGetRetention withholds s3:GetObjectRetention: a GET or HEAD carries no
	// Object Lock headers (memory).
	NoGetRetention bool
}

// Bucket is one bucket's configuration. Change it only before requests, or
// under Server.Do.
type Bucket struct {
	Name      string
	Versioned bool
	// Suspended (with Versioned) is a bucket whose versioning was enabled and
	// then suspended: it reports "Suspended", keeps its older versions, and a put
	// or a simple delete replaces the version whose id is "null" (memory).
	Suspended  bool
	ObjectLock bool // needs Versioned and not Suspended, as in S3; AddBucket panics otherwise
	// DefaultMode ("COMPLIANCE" or "GOVERNANCE") and DefaultDays are the default
	// retention rule GetObjectLockConfiguration reports; no rule when the mode is
	// empty. It is reported only: a put gets no retention from it.
	DefaultMode string
	DefaultDays int
	// OpaqueETag gives each write an ETag that is not the MD5 of the body and
	// differs per write, as SSE-KMS does (memory).
	OpaqueETag bool
	// DenySimpleDelete are key patterns ('*' matches any run of characters, '/'
	// included, as in IAM) on which a delete without a version id is denied for
	// every principal (ADR 0015 decision 3, B1).
	DenySimpleDelete []string
	// RequireConditionalPut denies a put without If-None-Match or If-Match.
	RequireConditionalPut bool

	// The properties of a store the allow-list would refuse, each a way to fail
	// the self-test: IgnoreConditional ignores If-None-Match and If-Match (Garage
	// 2.1.0 does); IgnoreIfNoneMatch ignores that one alone;
	// ConstantETag gives every object the same ETag; IgnoreRetention lets a
	// locked version be deleted; HideRetention does not report retention on a
	// head or a get; ReportVersioningOff and ReportLockOff misreport the bucket.
	IgnoreConditional   bool
	IgnoreIfNoneMatch   bool
	ConstantETag        bool
	IgnoreRetention     bool
	HideRetention       bool
	ReportVersioningOff bool
	ReportLockOff       bool

	// MinIOVersions makes the version listing MinIO's (RELEASE.2025-10-15): a
	// delete marker has an empty ETag and the size 0, and the key marker of the
	// next page carries a hint.
	MinIOVersions bool

	// CloseAfterRefusal ends the connection after a refused put without saying so
	// (no "Connection: close"), as MinIO does: a client that sends its next request
	// there gets no answer to it.
	CloseAfterRefusal bool

	objects map[string]*history
}

type version struct {
	id       string
	body     []byte
	etag     string
	marker   bool
	mode     string
	until    time.Time
	modified time.Time
	checksum string // base64 SHA-256 the client sent, if any
}

type history struct{ versions []*version } // oldest first; the last is current

func (h *history) current() *version {
	if h == nil || len(h.versions) == 0 {
		return nil
	}
	return h.versions[len(h.versions)-1]
}

func (h *history) live() *version {
	if v := h.current(); v != nil && !v.marker {
		return v
	}
	return nil
}

// FaultKind is a hostile behaviour.
type FaultKind int

const (
	// FaultLoseResponse commits the write, then drops the connection.
	FaultLoseResponse FaultKind = iota + 1
	// FaultApplyLate waits Delay (whatever the client does), then commits and answers.
	FaultApplyLate
	// FaultApplyTwice commits the write twice (the second time unconditionally).
	FaultApplyTwice
	// FaultStatus answers Status with Code and applies nothing.
	FaultStatus
	// FaultWrongETag commits and answers with an ETag that is not the object's.
	FaultWrongETag
	// FaultAcceptBadChecksum skips the checksum check and stores the body with
	// its first byte flipped, answering success (a store that lies).
	FaultAcceptBadChecksum
	// FaultCorruptInTransit flips the first byte of the body before the store sees it.
	FaultCorruptInTransit
	// FaultStallBeforeHeaders answers nothing for Delay or until the client goes.
	FaultStallBeforeHeaders
	// FaultStallMidBody sends the headers and half of the body, then stalls.
	FaultStallMidBody
	// FaultTruncateBody sends the full Content-Length and half of the body, then closes.
	FaultTruncateBody
	// FaultClaimLength sends a Content-Length of Size and a few bytes, then closes.
	FaultClaimLength
	// FaultOversizeBody sends, without a Content-Length, Size bytes of filler
	// after the real body (a finite stream).
	FaultOversizeBody
	// FaultRawBody answers 200 with Body as the document (hostile XML).
	FaultRawBody
	// FaultRedirect answers 307 with Location.
	FaultRedirect
	// FaultStaleList answers a listing from the snapshot of the last Snapshot call.
	FaultStaleList
	// FaultStaleGet answers a GET from the snapshot of the last Snapshot call: an
	// old object with its own old ETag, while writes see the current one.
	FaultStaleGet
	// FaultOmitKey leaves out of a listing the keys that start with Key.
	FaultOmitKey
	// FaultRepeatKey starts every listing page after the first with the last key
	// of the page before.
	FaultRepeatKey
	// FaultSlowBody sends the body one byte every Delay.
	FaultSlowBody
	// FaultCommitThenStatus applies the request, then answers Status with Code
	// (a proxy's 5xx after the backend committed).
	FaultCommitThenStatus
	// FaultWrongVersionID applies the request and answers with a version id
	// that is not the one stored.
	FaultWrongVersionID
	// FaultWrongChecksum applies the request and answers with a SHA-256 checksum
	// header that is not the body's.
	FaultWrongChecksum
	// FaultLieIsLatest marks every entry of a version listing IsLatest.
	FaultLieIsLatest
	// FaultDrop closes the connection and applies nothing.
	FaultDrop
	// FaultSlowChunked sends the body without a Content-Length, one byte every
	// Delay.
	FaultSlowChunked
)

// Fault is one hostile behaviour for the requests it matches.
type Fault struct {
	Kind     FaultKind
	Op       string // "" matches every operation
	Key      string // a key prefix ("" matches every key); for FaultOmitKey, the keys left out
	Count    int    // times it fires; 0 is for ever
	Skip     int    // the matching requests let through before it fires
	Status   int
	Code     string
	Delay    time.Duration
	Location string
	Body     []byte
	Size     int64
	fired    int
	passed   int
}

// Record is one request as the stand-in saw it.
type Record struct {
	Seq            int
	Op             string
	Principal      string
	Bucket, Key    string
	VersionID      string
	Query          string
	IfMatch        string
	IfNoneMatch    string
	LockMode       string
	LockUntil      string
	ChecksumSHA256 string
	Bypass         bool
	Status         int
	Fault          FaultKind
	Authorization  string // the header as sent
	Range          string
}

// Conditional reports whether a put carried If-None-Match or If-Match.
func (r Record) Conditional() bool { return r.IfMatch != "" || r.IfNoneMatch != "" }

// Server is the stand-in.
type Server struct {
	*httptest.Server

	mu         sync.Mutex
	buckets    map[string]*Bucket
	principals map[string]*Principal
	clock      func() time.Time
	faults     []*Fault
	records    []*Record
	seq        int
	snapshot   map[string]map[string]*history
}

// New starts a stand-in over TLS on 127.0.0.1.
func New() *Server {
	s := newServer()
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	return s
}

// NewPlain starts a stand-in over plain http on 127.0.0.1 (the loopback opt-in).
func NewPlain() *Server {
	s := newServer()
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

func newServer() *Server {
	return &Server{buckets: map[string]*Bucket{}, principals: map[string]*Principal{}, clock: time.Now}
}

// RootCAs is a pool holding the test certificate.
func (s *Server) RootCAs() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	return p
}

// AddBucket creates a bucket. It panics on a configuration S3 cannot have:
// Object Lock without versioning or with versioning suspended, or suspended
// versioning that was never enabled.
func (s *Server) AddBucket(b *Bucket) *Bucket {
	if (b.ObjectLock && (!b.Versioned || b.Suspended)) || (b.Suspended && !b.Versioned) {
		panic("s3stand: Object Lock needs versioning enabled, and suspended versioning needs Versioned")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b.objects = map[string]*history{}
	s.buckets[b.Name] = b
	return b
}

// AddPrincipal registers credentials.
func (s *Server) AddPrincipal(p *Principal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.principals[p.AccessKeyID] = p
}

// SetClock replaces the server's clock (retention, skew, dates).
func (s *Server) SetClock(f func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock = f
}

// Do runs f under the server's lock (to change a bucket's flags mid-test).
func (s *Server) Do(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Inject adds a fault; the earliest matching fault fires first. A
// FaultStaleList without an earlier Snapshot panics: it would serve live data
// and the test would pass for the wrong reason.
func (s *Server) Inject(f Fault) *Fault {
	s.mu.Lock()
	defer s.mu.Unlock()
	if (f.Kind == FaultStaleList || f.Kind == FaultStaleGet) && s.snapshot == nil {
		panic("s3stand: FaultStaleList and FaultStaleGet need a Snapshot first")
	}
	p := &f
	s.faults = append(s.faults, p)
	return p
}

// ClearFaults removes every fault.
func (s *Server) ClearFaults() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = nil
}

// Fired is how often f fired.
func (s *Server) Fired(f *Fault) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return f.fired
}

// Snapshot keeps the current state of every bucket for FaultStaleList and
// FaultStaleGet.
func (s *Server) Snapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshot = map[string]map[string]*history{}
	for n, b := range s.buckets {
		m := map[string]*history{}
		for k, h := range b.objects {
			m[k] = &history{versions: append([]*version(nil), h.versions...)}
		}
		s.snapshot[n] = m
	}
}

// Records returns a copy of every request seen.
func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, len(s.records))
	for i, r := range s.records {
		out[i] = *r
	}
	return out
}

// UnconditionalPuts returns the puts that carried neither If-None-Match nor If-Match.
func (s *Server) UnconditionalPuts() []Record {
	var out []Record
	for _, r := range s.Records() {
		if r.Op == OpPut && !r.Conditional() {
			out = append(out, r)
		}
	}
	return out
}

// VersionInfo is one version as the admin view shows it.
type VersionInfo struct {
	ID           string
	Body         []byte
	ETag         string
	DeleteMarker bool
	Mode         string
	Until        time.Time
}

// Versions lists a key's versions, oldest first.
func (s *Server) Versions(bucket, key string) []VersionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []VersionInfo
	for _, v := range s.buckets[bucket].objects[key].versionsOrNil() {
		out = append(out, VersionInfo{ID: v.id, Body: bytes.Clone(v.body), ETag: v.etag, DeleteMarker: v.marker, Mode: v.mode, Until: v.until})
	}
	return out
}

func (h *history) versionsOrNil() []*version {
	if h == nil {
		return nil
	}
	return h.versions
}

// Current returns the bytes of a key's live current version.
func (s *Server) Current(bucket, key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.buckets[bucket].objects[key].live(); v != nil {
		return bytes.Clone(v.body), true
	}
	return nil, false
}

// AdminDeleteMarker adds a delete marker over key, as a foreign principal's
// simple delete would: retention does not prevent it (doc: Object Lock).
func (s *Server) AdminDeleteMarker(bucket, key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucket]
	return s.commitLocked(b, key, &version{marker: true}).id
}

// AdminPutVersion writes body as a new current version of key, bypassing the
// policy and the conditions: a lower version written on top of a tombstone.
func (s *Server) AdminPutVersion(bucket, key string, body []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucket]
	return s.commitLocked(b, key, &version{body: bytes.Clone(body)}).id
}

// AdminRestoreVersion copies an older version's bytes as a new current version
// (how an older version is restored in S3: a copy, the old one stays).
func (s *Server) AdminRestoreVersion(bucket, key, versionID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucket]
	for _, v := range b.objects[key].versionsOrNil() {
		if v.id == versionID && !v.marker {
			return s.commitLocked(b, key, &version{body: bytes.Clone(v.body)}).id, nil
		}
	}
	return "", errors.New("no such version")
}

// AdminRollback removes every version of key newer than versionID ("" removes
// all), as an operator with delete rights would; a version under compliance
// retention cannot be removed, and the rollback stops there with an error.
func (s *Server) AdminRollback(bucket, key, versionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucket]
	h := b.objects[key]
	if h == nil {
		return nil
	}
	now := s.clock()
	for len(h.versions) > 0 {
		v := h.current()
		if v.id == versionID {
			break
		}
		if v.mode == "COMPLIANCE" && v.until.After(now) && !b.IgnoreRetention {
			return errors.New("a version under compliance retention cannot be removed")
		}
		h.versions = h.versions[:len(h.versions)-1]
	}
	if len(h.versions) == 0 {
		delete(b.objects, key)
	}
	return nil
}

func (s *Server) newVersionID(b *Bucket) string {
	if !b.Versioned || b.Suspended {
		return "null"
	}
	s.seq++
	return fmt.Sprintf("v%012d", s.seq)
}

// commitLocked appends (versioned) or replaces (unversioned; the "null"
// version of a suspended bucket) the current version.
func (s *Server) commitLocked(b *Bucket, key string, v *version) *version {
	v.id = s.newVersionID(b)
	v.modified = s.clock()
	if !v.marker {
		sum := md5.Sum(v.body)
		v.etag = `"` + hex.EncodeToString(sum[:]) + `"`
		if b.OpaqueETag {
			s.seq++
			o := sha256.Sum256(append([]byte(strconv.Itoa(s.seq)+"\x00"), v.body...))
			v.etag = `"` + hex.EncodeToString(o[:16]) + `-1"`
		}
		if b.ConstantETag {
			v.etag = `"0123456789abcdef0123456789abcdef"`
		}
	}
	h := b.objects[key]
	if h == nil {
		h = &history{}
		b.objects[key] = h
	}
	if b.Versioned && b.Suspended {
		kept := h.versions[:0:0]
		for _, x := range h.versions {
			if x.id != "null" {
				kept = append(kept, x)
			}
		}
		h.versions = append(kept, v)
	} else if b.Versioned {
		h.versions = append(h.versions, v)
	} else if v.marker {
		delete(b.objects, key)
	} else {
		h.versions = []*version{v}
	}
	return v
}

// statusWriter keeps the status for the record.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>`)
	_ = xml.EscapeText(&b, []byte(code))
	b.WriteString(`</Code><Message>`)
	_ = xml.EscapeText(&b, []byte(code))
	b.WriteString(`</Message></Error>`)
	_, _ = w.Write(b.Bytes())
}

// route splits a request into bucket and key: path-style on 127.0.0.1, ::1 and
// example.com; virtual-host style otherwise (the first label is the bucket).
func route(r *http.Request) (bucket, key string) {
	host := r.Host
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	switch host {
	case "127.0.0.1", "[::1]", "example.com":
		bucket, key, _ = strings.Cut(p, "/")
		return bucket, key
	}
	bucket, _, _ = strings.Cut(host, ".")
	return bucket, p
}

func (s *Server) take(op, key string) *Fault {
	for _, f := range s.faults {
		if f.Kind == FaultOmitKey || f.Kind == FaultRepeatKey || f.Kind == FaultStaleList || f.Kind == FaultLieIsLatest {
			continue // listing modes are looked up by listFaults
		}
		if (f.Op == "" || f.Op == op) && strings.HasPrefix(key, f.Key) && (f.Count == 0 || f.fired < f.Count) {
			if f.passed < f.Skip {
				f.passed++
				continue
			}
			f.fired++
			return f
		}
	}
	return nil
}

func (s *Server) listFaults(op string) (omit []string, repeat, stale, lieLatest bool) {
	for _, f := range s.faults {
		if (f.Op != "" && f.Op != op) || (f.Count != 0 && f.fired >= f.Count) {
			continue
		}
		switch f.Kind {
		case FaultLieIsLatest:
			lieLatest = true
			f.fired++
		case FaultOmitKey:
			omit = append(omit, f.Key)
			f.fired++
		case FaultRepeatKey:
			repeat = true
			f.fired++
		case FaultStaleList:
			stale = true
			f.fired++
		}
	}
	return
}

func opOf(r *http.Request, key string) string {
	q := r.URL.Query()
	switch {
	case key == "" && r.Method == http.MethodGet && q.Has("versioning"):
		return OpVersioning
	case key == "" && r.Method == http.MethodGet && q.Has("object-lock"):
		return OpObjectLock
	case key == "" && r.Method == http.MethodGet && q.Has("versions"):
		return OpListVersions
	case key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2":
		return OpList
	case key != "" && r.Method == http.MethodPut:
		return OpPut
	case key != "" && r.Method == http.MethodGet:
		return OpGet
	case key != "" && r.Method == http.MethodHead:
		return OpHead
	case key != "" && r.Method == http.MethodDelete && q.Get("versionId") != "":
		return OpDeleteVersion
	case key != "" && r.Method == http.MethodDelete:
		return OpDelete
	}
	return ""
}

func (s *Server) serve(rw http.ResponseWriter, r *http.Request) {
	w := &statusWriter{ResponseWriter: rw}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(body) > MaxBody {
		writeError(w, http.StatusBadRequest, "EntityTooLarge")
		return
	}
	bucketName, key := route(r)
	op := opOf(r, key)
	rec := &Record{Op: op, Bucket: bucketName, Key: key, VersionID: r.URL.Query().Get("versionId"), Query: r.URL.RawQuery,
		IfMatch: r.Header.Get("If-Match"), IfNoneMatch: r.Header.Get("If-None-Match"),
		LockMode: r.Header.Get("X-Amz-Object-Lock-Mode"), LockUntil: r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"),
		ChecksumSHA256: r.Header.Get("X-Amz-Checksum-Sha256"), Authorization: r.Header.Get("Authorization"), Range: r.Header.Get("Range"), Bypass: r.Header.Get("X-Amz-Bypass-Governance-Retention") == "true"}
	s.mu.Lock()
	s.seq++
	rec.Seq = s.seq
	s.records = append(s.records, rec)
	p, st, code := s.verifyLocked(r, body)
	if p != nil {
		rec.Principal = p.AccessKeyID
	}
	f := s.take(op, key)
	if f != nil {
		rec.Fault = f.Kind
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		rec.Status = w.status
		s.mu.Unlock()
	}()
	if st != 0 {
		writeError(w, st, code)
		return
	}
	if f != nil {
		switch f.Kind {
		case FaultStatus:
			writeError(w, f.Status, f.Code)
			return
		case FaultDrop:
			if hj, ok := rw.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					_ = c.Close()
					w.status = -1
				}
			}
			return
		case FaultRedirect:
			w.Header().Set("Location", f.Location)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		case FaultStallBeforeHeaders:
			wait(r, f.Delay)
			writeError(w, http.StatusServiceUnavailable, "SlowDown")
			return
		case FaultRawBody:
			w.Header().Set("Content-Type", "application/xml")
			w.Header().Set("Content-Length", strconv.Itoa(len(f.Body)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(f.Body)
			return
		case FaultCorruptInTransit, FaultAcceptBadChecksum:
			if len(body) > 0 {
				body = bytes.Clone(body)
				body[0] ^= 0xff
			}
		case FaultApplyLate:
			time.Sleep(f.Delay) // whatever the client does: the write lands late
		}
	}
	var out response
	s.mu.Lock()
	b := s.buckets[bucketName]
	denied := ""
	if b != nil {
		denied = s.policy(p, b, op, key, r)
	}
	switch {
	case b == nil:
		out = response{status: http.StatusNotFound, code: "NoSuchBucket"}
	case denied != "":
		out = response{status: http.StatusForbidden, code: denied}
	default:
		out = s.dispatchLocked(b, op, key, r, body, f, p)
	}
	hangUp := b != nil && b.CloseAfterRefusal && op == OpPut && out.status/100 == 4
	s.mu.Unlock()
	if hj, ok := rw.(http.Hijacker); ok && hangUp {
		if c, _, err := hj.Hijack(); err == nil {
			defer c.Close()
			w.status = out.status
			doc := "<Error><Code>" + esc(out.code) + "</Code></Error>"
			fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: application/xml\r\nContent-Length: %d\r\n\r\n%s", out.status, http.StatusText(out.status), len(doc), doc)
			_, _ = c.Read(make([]byte, 1)) // until the client uses it again, or drops it
			return
		}
	}
	s.write(w, rw, r, out, f)
}

func (s *Server) dispatchLocked(b *Bucket, op, key string, r *http.Request, body []byte, f *Fault, p *Principal) (out response) {
	switch op {
	case OpPut:
		out = s.putLocked(b, key, r, body, f)
		if f != nil && f.Kind == FaultApplyTwice && out.status == http.StatusOK {
			s.commitLocked(b, key, &version{body: bytes.Clone(body)})
		}
	case OpGet, OpHead:
		if f != nil && f.Kind == FaultStaleGet {
			old := *b
			old.objects = s.snapshot[b.Name]
			b = &old
		}
		out = s.getLocked(b, key, r, op == OpHead, p)
	case OpDelete, OpDeleteVersion:
		out = s.deleteLocked(b, key, r, p)
	case OpList:
		out = s.listLocked(b, r)
	case OpListVersions:
		out = s.listVersionsLocked(b, r)
	case OpVersioning:
		st := "Enabled"
		if b.Suspended {
			st = "Suspended"
		}
		if !b.Versioned || b.ReportVersioningOff {
			st = ""
		}
		out = response{status: http.StatusOK, body: []byte(`<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` + statusElem(st) + `</VersioningConfiguration>`)}
	case OpObjectLock:
		if !b.ObjectLock || b.ReportLockOff {
			out = response{status: http.StatusNotFound, code: "ObjectLockConfigurationNotFoundError"}
		} else {
			rule := ""
			if b.DefaultMode != "" {
				rule = "<Rule><DefaultRetention><Mode>" + b.DefaultMode + "</Mode><Days>" + strconv.Itoa(b.DefaultDays) + "</Days></DefaultRetention></Rule>"
			}
			out = response{status: http.StatusOK, body: []byte(`<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled>` + rule + `</ObjectLockConfiguration>`)}
		}
	default:
		out = response{status: http.StatusNotImplemented, code: "NotImplemented"}
	}
	return out
}

func statusElem(st string) string {
	if st == "" {
		return ""
	}
	return "<Status>" + st + "</Status>"
}

// wait sleeps d or until the client goes.
func wait(r *http.Request, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	}
}

type response struct {
	status int
	code   string
	header map[string]string
	body   []byte
	head   bool
}

// write sends out, with the faults that act on the response.
func (s *Server) write(w *statusWriter, raw http.ResponseWriter, r *http.Request, out response, f *Fault) {
	if out.code != "" {
		for k, v := range out.header {
			w.Header().Set(k, v)
		}
		writeError(w, out.status, out.code)
		return
	}
	for k, v := range out.header {
		w.Header().Set(k, v)
	}
	kind := FaultKind(0)
	if f != nil {
		kind = f.Kind
	}
	switch kind {
	case FaultLoseResponse:
		if hj, ok := raw.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
				w.status = -1
				return
			}
		}
	case FaultWrongETag:
		w.Header().Set("ETag", `"ffffffffffffffffffffffffffffffff"`)
	case FaultWrongVersionID:
		w.Header().Set("X-Amz-Version-Id", "vffffffffffff")
	case FaultWrongChecksum:
		w.Header().Set("X-Amz-Checksum-Sha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	case FaultCommitThenStatus:
		if out.status/100 == 2 {
			for k := range out.header {
				w.Header().Del(k)
			}
			writeError(w, f.Status, f.Code)
			return
		}
	case FaultTruncateBody, FaultStallMidBody:
		w.Header().Set("Content-Length", strconv.Itoa(len(out.body)))
		w.WriteHeader(out.status)
		_, _ = w.Write(out.body[:len(out.body)/2])
		w.Flush()
		if kind == FaultStallMidBody {
			wait(r, f.Delay)
		}
		if hj, ok := raw.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
		return
	case FaultClaimLength:
		w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
		w.WriteHeader(out.status)
		_, _ = w.Write(out.body[:min(len(out.body), 4)])
		w.Flush()
		if hj, ok := raw.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
		return
	case FaultOversizeBody:
		w.Header().Del("Content-Length")
		w.WriteHeader(out.status)
		_, _ = w.Write(out.body)
		filler := bytes.Repeat([]byte("x"), 32<<10)
		for n := int64(0); n < f.Size; n += int64(len(filler)) {
			if _, err := w.Write(filler[:min(int64(len(filler)), f.Size-n)]); err != nil {
				return
			}
		}
		return
	case FaultSlowBody, FaultSlowChunked:
		if kind == FaultSlowBody {
			w.Header().Set("Content-Length", strconv.Itoa(len(out.body)))
		}
		w.WriteHeader(out.status)
		for i := range out.body {
			if _, err := w.Write(out.body[i : i+1]); err != nil {
				return
			}
			w.Flush()
			wait(r, f.Delay)
			if r.Context().Err() != nil {
				return
			}
		}
		return
	}
	if !out.head {
		w.Header().Set("Content-Length", strconv.Itoa(len(out.body)))
	}
	w.WriteHeader(out.status)
	if !out.head {
		_, _ = w.Write(out.body)
	}
}

// policy emulates the bucket policy and the principal's rights; "" allows.
func (s *Server) policy(p *Principal, b *Bucket, op, key string, r *http.Request) string {
	if p.NoList && (op == OpList || op == OpListVersions) {
		return "AccessDenied"
	}
	if p.Prefix != "" {
		k := key
		if op == OpList || op == OpListVersions {
			k = r.URL.Query().Get("prefix")
		}
		if (op != OpVersioning && op != OpObjectLock) && !strings.HasPrefix(k, p.Prefix) {
			return "AccessDenied"
		}
	}
	switch op {
	case OpPut:
		if b.RequireConditionalPut && r.Header.Get("If-None-Match") == "" && r.Header.Get("If-Match") == "" {
			return "AccessDenied"
		}
	case OpDelete:
		for _, pat := range b.DenySimpleDelete {
			if globMatch(pat, key) {
				return "AccessDenied"
			}
		}
	}
	return ""
}

// globMatch matches '*' against any run of characters, '/' included (IAM).
func globMatch(pat, s string) bool {
	if pat == "" {
		return s == ""
	}
	if pat[0] == '*' {
		for i := 0; i <= len(s); i++ {
			if globMatch(pat[1:], s[i:]) {
				return true
			}
		}
		return false
	}
	return s != "" && s[0] == pat[0] && globMatch(pat[1:], s[1:])
}

func (s *Server) putLocked(b *Bucket, key string, r *http.Request, body []byte, f *Fault) response {
	cur := b.objects[key].current()
	live := b.objects[key].live()
	inm, im := r.Header.Get("If-None-Match"), r.Header.Get("If-Match")
	if !b.IgnoreConditional {
		if inm != "" && !b.IgnoreIfNoneMatch {
			if inm != "*" {
				return response{status: http.StatusNotImplemented, code: "NotImplemented"}
			}
			if live != nil {
				return response{status: http.StatusPreconditionFailed, code: "PreconditionFailed"}
			}
		}
		if im != "" {
			if live == nil {
				// doc: If-Match on a missing key, or one whose current version is a
				// delete marker, is 404 NoSuchKey
				h := map[string]string{}
				if cur != nil && cur.marker {
					h["X-Amz-Delete-Marker"] = "true"
				}
				return response{status: http.StatusNotFound, code: "NoSuchKey", header: h}
			}
			if im != live.etag {
				return response{status: http.StatusPreconditionFailed, code: "PreconditionFailed"}
			}
		}
	}
	sum := r.Header.Get("X-Amz-Checksum-Sha256")
	if sum != "" && (f == nil || f.Kind != FaultAcceptBadChecksum) {
		got := sha256.Sum256(body)
		if base64.StdEncoding.EncodeToString(got[:]) != sum {
			return response{status: http.StatusBadRequest, code: "BadDigest"}
		}
	}
	if md := r.Header.Get("Content-Md5"); md != "" {
		got := md5.Sum(body)
		if base64.StdEncoding.EncodeToString(got[:]) != md {
			return response{status: http.StatusBadRequest, code: "BadDigest"}
		}
	}
	v := &version{body: bytes.Clone(body), checksum: sum}
	mode, until := r.Header.Get("X-Amz-Object-Lock-Mode"), r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
	if mode != "" || until != "" {
		if !b.ObjectLock {
			return response{status: http.StatusBadRequest, code: "InvalidRequest"}
		}
		if sum == "" && r.Header.Get("Content-Md5") == "" {
			return response{status: http.StatusBadRequest, code: "InvalidRequest"} // memory: a checksum is required with Object Lock parameters
		}
		t, err := time.Parse(time.RFC3339Nano, until)
		if err != nil || (mode != "COMPLIANCE" && mode != "GOVERNANCE") || !t.After(s.clock()) {
			return response{status: http.StatusBadRequest, code: "InvalidArgument"}
		}
		v.mode, v.until = mode, t.UTC()
	}
	v = s.commitLocked(b, key, v)
	h := map[string]string{"ETag": v.etag}
	if b.Versioned {
		h["X-Amz-Version-Id"] = v.id
	}
	if sum != "" {
		h["X-Amz-Checksum-Sha256"] = sum
	}
	return response{status: http.StatusOK, header: h}
}

func (s *Server) getLocked(b *Bucket, key string, r *http.Request, head bool, p *Principal) response {
	h := b.objects[key]
	var v *version
	if vid := r.URL.Query().Get("versionId"); vid != "" {
		for _, x := range h.versionsOrNil() {
			if x.id == vid {
				v = x
			}
		}
		if v == nil {
			return response{status: http.StatusNotFound, code: "NoSuchVersion", head: head}
		}
		if v.marker {
			return response{status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", head: head, header: map[string]string{"X-Amz-Delete-Marker": "true", "X-Amz-Version-Id": v.id}}
		}
	} else {
		v = h.current()
		if v == nil && p.NoList {
			return response{status: http.StatusForbidden, code: "AccessDenied", head: head}
		}
		if v == nil {
			return response{status: http.StatusNotFound, code: "NoSuchKey", head: head}
		}
		if v.marker {
			return response{status: http.StatusNotFound, code: "NoSuchKey", head: head, header: map[string]string{"X-Amz-Delete-Marker": "true", "X-Amz-Version-Id": v.id}}
		}
	}
	hd := map[string]string{"ETag": v.etag, "Last-Modified": v.modified.UTC().Format(http.TimeFormat)}
	if b.Versioned {
		hd["X-Amz-Version-Id"] = v.id
	}
	if v.mode != "" && !b.HideRetention && !p.NoGetRetention {
		hd["X-Amz-Object-Lock-Mode"] = v.mode
		hd["X-Amz-Object-Lock-Retain-Until-Date"] = v.until.Format(time.RFC3339)
	}
	if v.checksum != "" && r.Header.Get("X-Amz-Checksum-Mode") == "ENABLED" {
		hd["X-Amz-Checksum-Sha256"] = v.checksum
	}
	if head {
		hd["Content-Length"] = strconv.Itoa(len(v.body))
		return response{status: http.StatusOK, header: hd, head: true}
	}
	// only the open-ended form the client sends (RFC 9110 section 14: an offset
	// at or beyond the end is 416 InvalidRange)
	if rg := r.Header.Get("Range"); rg != "" {
		off, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"))
		if err != nil || off < 0 {
			return response{status: http.StatusBadRequest, code: "InvalidArgument"}
		}
		if off >= len(v.body) {
			return response{status: http.StatusRequestedRangeNotSatisfiable, code: "InvalidRange"}
		}
		hd["Content-Range"] = fmt.Sprintf("bytes %d-%d/%d", off, len(v.body)-1, len(v.body))
		return response{status: http.StatusPartialContent, header: hd, body: v.body[off:]}
	}
	return response{status: http.StatusOK, header: hd, body: v.body}
}

func (s *Server) deleteLocked(b *Bucket, key string, r *http.Request, p *Principal) response {
	vid := r.URL.Query().Get("versionId")
	if vid == "" {
		if !b.Versioned {
			delete(b.objects, key)
			return response{status: http.StatusNoContent}
		}
		// doc: a simple delete in a versioned bucket adds a delete marker, even over a locked version
		m := s.commitLocked(b, key, &version{marker: true})
		return response{status: http.StatusNoContent, header: map[string]string{"X-Amz-Delete-Marker": "true", "X-Amz-Version-Id": m.id}}
	}
	h := b.objects[key]
	for i, v := range h.versionsOrNil() {
		if v.id != vid {
			continue
		}
		if v.mode != "" && v.until.After(s.clock()) && !b.IgnoreRetention {
			bypass := v.mode == "GOVERNANCE" && p.MayBypassGovernance && r.Header.Get("X-Amz-Bypass-Governance-Retention") == "true"
			if !bypass {
				return response{status: http.StatusForbidden, code: "AccessDenied"}
			}
		}
		h.versions = append(h.versions[:i:i], h.versions[i+1:]...)
		if len(h.versions) == 0 {
			delete(b.objects, key)
		}
		hd := map[string]string{"X-Amz-Version-Id": v.id}
		if v.marker {
			hd["X-Amz-Delete-Marker"] = "true"
		}
		return response{status: http.StatusNoContent, header: hd}
	}
	return response{status: http.StatusNoContent}
}

func maxKeysOf(r *http.Request) (int, bool) {
	n := 1000
	if v := r.URL.Query().Get("max-keys"); v != "" {
		x, err := strconv.Atoi(v)
		if err != nil || x < 0 {
			return 0, false
		}
		n = min(x, 1000)
	}
	return n, true
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// objectsFor is the bucket's objects, or its snapshot for a stale listing; ok
// is false for a stale listing of a bucket the snapshot does not hold (a
// misuse: answered 500 StandInMisuse, never with live data).
func (s *Server) objectsFor(b *Bucket, stale bool) (map[string]*history, bool) {
	if !stale {
		return b.objects, true
	}
	m, ok := s.snapshot[b.Name]
	return m, ok
}

func sortedKeys(m map[string]*history, prefix string) []string {
	var ks []string
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

func omitted(k string, omit []string) bool {
	for _, o := range omit {
		if strings.HasPrefix(k, o) {
			return true
		}
	}
	return false
}

func (s *Server) listLocked(b *Bucket, r *http.Request) response {
	q := r.URL.Query()
	prefix := q.Get("prefix")
	n, ok := maxKeysOf(r)
	if !ok {
		return response{status: http.StatusBadRequest, code: "InvalidArgument"}
	}
	after := ""
	if t := q.Get("continuation-token"); t != "" {
		d, err := base64.RawURLEncoding.DecodeString(t)
		if err != nil {
			return response{status: http.StatusBadRequest, code: "InvalidArgument"}
		}
		after = string(d)
	}
	omit, repeat, stale, _ := s.listFaults(OpList)
	objs, ok := s.objectsFor(b, stale)
	if !ok {
		return response{status: http.StatusInternalServerError, code: "StandInMisuse"}
	}
	var page []string
	if repeat && after != "" {
		if objs[after].live() != nil {
			page = append(page, after)
		}
	}
	truncated := false
	for _, k := range sortedKeys(objs, prefix) {
		if k <= after || objs[k].live() == nil || omitted(k, omit) {
			continue
		}
		if len(page) >= n {
			truncated = true
			break
		}
		page = append(page, k)
	}
	var x bytes.Buffer
	x.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>` + esc(b.Name) + `</Name><Prefix>` + esc(prefix) + `</Prefix>`)
	fmt.Fprintf(&x, "<KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys><IsTruncated>%t</IsTruncated>", len(page), n, truncated)
	if truncated {
		x.WriteString("<NextContinuationToken>" + base64.RawURLEncoding.EncodeToString([]byte(page[len(page)-1])) + "</NextContinuationToken>")
	}
	for _, k := range page {
		v := objs[k].live()
		fmt.Fprintf(&x, "<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>%s</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Contents>",
			esc(k), v.modified.UTC().Format("2006-01-02T15:04:05.000Z"), esc(v.etag), len(v.body))
	}
	x.WriteString("</ListBucketResult>")
	return response{status: http.StatusOK, body: x.Bytes()}
}

func (s *Server) listVersionsLocked(b *Bucket, r *http.Request) response {
	q := r.URL.Query()
	prefix, km, vm := q.Get("prefix"), q.Get("key-marker"), q.Get("version-id-marker")
	n, ok := maxKeysOf(r)
	if !ok {
		return response{status: http.StatusBadRequest, code: "InvalidArgument"}
	}
	omit, repeat, stale, lieLatest := s.listFaults(OpListVersions)
	objs, okSnap := s.objectsFor(b, stale)
	if !okSnap {
		return response{status: http.StatusInternalServerError, code: "StandInMisuse"}
	}
	type ent struct {
		key string
		v   *version
		cur bool
	}
	var all []ent
	for _, k := range sortedKeys(objs, prefix) {
		if omitted(k, omit) {
			continue
		}
		vs := objs[k].versions
		for i := len(vs) - 1; i >= 0; i-- { // newest first
			all = append(all, ent{k, vs[i], i == len(vs)-1})
		}
	}
	if km != "" && vm != "" {
		found := false
		for _, e := range all {
			found = found || (e.key == km && e.v.id == vm)
		}
		if !found {
			// memory: a version-id-marker that names no version of the key-marker is refused
			return response{status: http.StatusBadRequest, code: "InvalidArgument"}
		}
	}
	if lieLatest {
		for i := range all {
			all[i].cur = true
		}
	}
	start := 0
	if km != "" {
		start = len(all)
		for i, e := range all {
			if e.key > km || (e.key == km && vm != "" && i > 0 && all[i-1].key == km && all[i-1].v.id == vm) {
				start = i
				break
			}
		}
		if repeat && start > 0 {
			start--
		}
	}
	end := min(len(all), start+n)
	page := all[start:end]
	truncated := end < len(all)
	var x bytes.Buffer
	x.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>` + esc(b.Name) + `</Name><Prefix>` + esc(prefix) + `</Prefix>`)
	fmt.Fprintf(&x, "<MaxKeys>%d</MaxKeys><IsTruncated>%t</IsTruncated>", n, truncated)
	if truncated && len(page) > 0 {
		last := page[len(page)-1]
		hint := ""
		if b.MinIOVersions {
			hint = "[minio_cache:v2,return:]"
		}
		x.WriteString("<NextKeyMarker>" + esc(last.key+hint) + "</NextKeyMarker><NextVersionIdMarker>" + esc(last.v.id) + "</NextVersionIdMarker>")
	}
	for _, e := range page {
		lm := e.v.modified.UTC().Format("2006-01-02T15:04:05.000Z")
		if e.v.marker {
			more := ""
			if b.MinIOVersions {
				more = "<ETag></ETag><Size>0</Size>"
			}
			fmt.Fprintf(&x, "<DeleteMarker><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%t</IsLatest><LastModified>%s</LastModified>%s</DeleteMarker>", esc(e.key), esc(e.v.id), e.cur, lm, more)
			continue
		}
		fmt.Fprintf(&x, "<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%t</IsLatest><LastModified>%s</LastModified><ETag>%s</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Version>",
			esc(e.key), esc(e.v.id), e.cur, lm, esc(e.v.etag), len(e.v.body))
	}
	x.WriteString("</ListVersionsResult>")
	return response{status: http.StatusOK, body: x.Bytes()}
}

// The second Signature Version 4: written for the stand-in from the published
// description, sharing no code with platform/sigv4, so that a bug in one is
// not hidden by the same bug in the other.

func refEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func refQuery(raw string) string {
	if raw == "" {
		return ""
	}
	var pairs [][2]string
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			return "\x00invalid"
		}
		pairs = append(pairs, [2]string{refEncode(dk, false), refEncode(dv, false)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] == pairs[j][0] {
			return pairs[i][1] < pairs[j][1]
		}
		return pairs[i][0] < pairs[j][0]
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p[0] + "=" + p[1]
	}
	return strings.Join(parts, "&")
}

func mac(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// verifyLocked checks the signature; it returns the principal, or a status and
// an error code.
func (s *Server) verifyLocked(r *http.Request, body []byte) (*Principal, int, string) {
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	if !ok {
		return nil, http.StatusForbidden, "AccessDenied"
	}
	fields := map[string]string{}
	for _, f := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(f), "=")
		fields[k] = v
	}
	cred := strings.Split(fields["Credential"], "/")
	if len(cred) != 5 || cred[2] != Region || cred[3] != "s3" || cred[4] != "aws4_request" {
		return nil, http.StatusForbidden, "AuthorizationHeaderMalformed"
	}
	p := s.principals[cred[0]]
	if p == nil {
		return nil, http.StatusForbidden, "InvalidAccessKeyId"
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil || at.Format("20060102") != cred[1] {
		return p, http.StatusForbidden, "AccessDenied"
	}
	now := s.clock()
	if d := now.Sub(at); d > 15*time.Minute || d < -15*time.Minute {
		return p, http.StatusForbidden, "RequestTimeTooSkewed"
	}
	// the token must be the principal's exactly: none for a principal without
	// one (a long-term key sent with any token is refused)
	if r.Header.Get("X-Amz-Security-Token") != p.Token {
		return p, http.StatusForbidden, "InvalidToken"
	}
	if !p.Expires.IsZero() && !now.Before(p.Expires) {
		return p, http.StatusBadRequest, "ExpiredToken"
	}
	sum := sha256.Sum256(body)
	if r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
		return p, http.StatusBadRequest, "XAmzContentSHA256Mismatch"
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	has := map[string]bool{}
	for _, h := range signed {
		has[h] = true
	}
	if !has["host"] || !has["x-amz-date"] || !has["x-amz-content-sha256"] || !sort.StringsAreSorted(signed) {
		return p, http.StatusForbidden, "SignatureDoesNotMatch"
	}
	for name := range r.Header {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-amz-") && !has[l] {
			return p, http.StatusForbidden, "SignatureDoesNotMatch" // every x-amz-* header must be signed
		}
	}
	want, ok := RefSign(RefRequest{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Host: r.Host,
		Header: r.Header, SignedHeaders: signed, PayloadHash: r.Header.Get("X-Amz-Content-Sha256"),
		AmzDate: r.Header.Get("X-Amz-Date"), Region: cred[2], Service: cred[3], Secret: p.Secret})
	if !ok || !hmac.Equal([]byte(want), []byte(fields["Signature"])) {
		return p, http.StatusForbidden, "SignatureDoesNotMatch"
	}
	return p, 0, ""
}

// RefRequest is the input of RefSign: a request as it arrives.
type RefRequest struct {
	Method        string
	EscapedPath   string // the canonical URI as sent
	RawQuery      string
	Host          string
	Header        http.Header // canonical names, as net/http keeps them
	SignedHeaders []string    // lower case, sorted
	PayloadHash   string
	AmzDate       string // 20060102T150405Z
	Region        string
	Service       string
	Secret        string
}

// RefSign is the stand-in's own Signature Version 4: the lower-case hex
// signature of in, written from the published description and sharing no code
// with platform/sigv4. ok is false when a signed header is absent. Tests use it
// to derive vectors where no published figure exists.
func RefSign(in RefRequest) (sig string, ok bool) {
	var canon strings.Builder
	canon.WriteString(in.Method + "\n" + in.EscapedPath + "\n" + refQuery(in.RawQuery) + "\n")
	for _, h := range in.SignedHeaders {
		val := in.Host
		if h != "host" {
			vals := append([]string(nil), in.Header.Values(h)...)
			if len(vals) == 0 {
				return "", false
			}
			for i, v := range vals {
				vals[i] = strings.Join(strings.Fields(v), " ")
			}
			val = strings.Join(vals, ",")
		}
		canon.WriteString(h + ":" + val + "\n")
	}
	canon.WriteString("\n" + strings.Join(in.SignedHeaders, ";") + "\n" + in.PayloadHash)
	ch := sha256.Sum256([]byte(canon.String()))
	if len(in.AmzDate) < 8 {
		return "", false
	}
	day := in.AmzDate[:8]
	scope := day + "/" + in.Region + "/" + in.Service + "/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + in.AmzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	k := mac([]byte("AWS4"+in.Secret), day)
	k = mac(k, in.Region)
	k = mac(k, in.Service)
	k = mac(k, "aws4_request")
	return hex.EncodeToString(mac(k, sts)), true
}
