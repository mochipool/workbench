package s3

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/ports/objectport"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

const (
	testKeyID  = "ASIATESTONLY000000"
	testSecret = "test-secret-never-printed"
	testToken  = "test-session-token"
)

// newSrv is a stand-in with a bucket that meets the backup rules and one
// principal with a session token.
func newSrv(t *testing.T) (*s3stand.Server, *s3stand.Bucket) {
	t.Helper()
	srv := s3stand.New()
	t.Cleanup(srv.Close)
	b := srv.AddBucket(&s3stand.Bucket{Name: "bkt", Versioned: true, ObjectLock: true, DefaultMode: "COMPLIANCE", DefaultDays: 30, RequireConditionalPut: true})
	srv.AddPrincipal(&s3stand.Principal{AccessKeyID: testKeyID, Secret: testSecret, Token: testToken})
	return srv, b
}

func caFile(t *testing.T, srv *s3stand.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// envOf is the environment of a test: the stand-in's endpoint and certificate,
// and short-lived credentials, changed by over.
func envOf(t *testing.T, srv *s3stand.Server, over map[string]string) Option {
	t.Helper()
	m := map[string]string{
		"AWS_REGION": s3stand.Region, "AWS_ENDPOINT_URL_S3": srv.URL, "AWS_CA_BUNDLE": caFile(t, srv),
		"AWS_ACCESS_KEY_ID": testKeyID, "AWS_SECRET_ACCESS_KEY": testSecret, "AWS_SESSION_TOKEN": testToken,
		"AWS_CREDENTIAL_EXPIRATION": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	for k, v := range over {
		m[k] = v
	}
	return WithGetenv(func(k string) string { return m[k] })
}

func newStore(t *testing.T, srv *s3stand.Server, over map[string]string, prefix string, opts ...Option) *Store {
	t.Helper()
	s, err := New(context.Background(), "bkt", prefix, append([]Option{envOf(t, srv, over)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(s *Store, name, data string) error {
	return s.Put(context.Background(), name, strings.NewReader(data), int64(len(data)))
}

func count(srv *s3stand.Server, op string) int {
	n := 0
	for _, r := range srv.Records() {
		if r.Op == op {
			n++
		}
	}
	return n
}

func object(srv *s3stand.Server, key string) (string, bool) {
	b, ok := srv.Current("bkt", key)
	return string(b), ok
}

func readAll(t *testing.T, s *Store, name string) string {
	t.Helper()
	r, err := s.Get(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// spec: SPO-Xbackup-IF-001, SPO-Xbackup-IF-002
func TestS3PutGetHasList(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "pfx")
	ctx := context.Background()
	for _, n := range []string{"b/1", "b/2", "b/3", "c/4"} {
		if err := put(s, n, "data-"+n); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := object(srv, "pfx/b/1"); !ok {
		t.Fatalf("%+v", srv.Records())
	}
	if got := readAll(t, s, "b/2"); got != "data-b/2" {
		t.Fatalf("%q", got)
	}
	if ok, err := s.Has(ctx, "b/1"); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.Has(ctx, "zz"); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if _, err := s.Get(ctx, "zz"); !errors.Is(err, objectport.ErrObjectNotFound) {
		t.Fatalf("%v", err)
	}
	l, err := s.List(ctx, "b/")
	if err != nil || len(l) != 3 || l[0].Name != "b/1" || l[2].Name != "b/3" || l[0].Size != int64(len("data-b/1")) {
		t.Fatalf("%+v %v", l, err)
	}
	// across a page of 1000
	for i := range 1001 {
		srv.AdminPutVersion("bkt", "pfx/m/"+strings.Repeat("0", 4)+string(rune('a'+i/100))+string(rune('a'+i%100/10))+string(rune('a'+i%10)), []byte("x"))
	}
	if l, err := s.List(ctx, "m/"); err != nil || len(l) != 1001 {
		t.Fatalf("%d %v", len(l), err)
	}
}

// A name another writer chose, outside the client's alphabet, is listed (the
// use case shows it as unrecognised) and does not fail the listing.
//
// spec: SPO-Xbackup-SEC-014
func TestS3ListShowsForeignNames(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	srv.AdminPutVersion("bkt", "backups/aa/evil name=+.spo", []byte("x"))
	l, err := s.List(context.Background(), "backups/aa/")
	if err != nil || len(l) != 1 || l[0].Name != "backups/aa/evil name=+.spo" {
		t.Fatalf("%+v %v", l, err)
	}
}

// spec: SPO-Xbackup-IF-001
func TestS3ConditionalPutIdempotentAndDifferentRefused(t *testing.T) {
	for _, status := range []int{412, 409} {
		srv, _ := newSrv(t)
		s := newStore(t, srv, nil, "")
		if err := put(s, "a/x", "first"); err != nil {
			t.Fatal(err)
		}
		again := func(data string) error {
			if status == 409 {
				srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Count: 1, Status: 409, Code: "ConditionalRequestConflict"})
			}
			return put(s, "a/x", data)
		}
		if err := again("first"); err != nil {
			t.Fatalf("status %d: an identical re-put failed: %v", status, err)
		}
		if err := again("second"); !errors.Is(err, objectport.ErrObjectExists) {
			t.Fatalf("status %d: different bytes: %v", status, err)
		}
		if b, _ := object(srv, "a/x"); b != "first" {
			t.Fatalf("the object became %q", b)
		}
	}
}

// The conditional header and the checksum are really sent on every write.
//
// spec: SPO-Xbackup-IF-001, SPO-Xbackup-SEC-006
func TestS3PutSendsIfNoneMatch(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	put(s, "a", "x")
	put(s, "a", "x")
	put(s, "b", "y")
	if count(srv, s3stand.OpPut) != 3 || len(srv.UnconditionalPuts()) != 0 {
		t.Fatalf("%+v", srv.Records())
	}
	for _, r := range srv.Records() {
		if r.Op == s3stand.OpPut && (r.IfNoneMatch != "*" || r.ChecksumSHA256 == "") {
			t.Fatalf("%+v", r)
		}
	}
}

// spec: SPO-Xbackup-SEC-004
func TestS3RefusesStaticCredentials(t *testing.T) {
	srv, _ := newSrv(t)
	for name, over := range map[string]map[string]string{
		"static":               {"AWS_SESSION_TOKEN": "", "AWS_CREDENTIAL_EXPIRATION": ""},
		"static with expiry":   {"AWS_SESSION_TOKEN": ""},
		"token with no expiry": {"AWS_CREDENTIAL_EXPIRATION": ""},
	} {
		s := newStore(t, srv, over, "")
		err := put(s, "a", "x")
		if !errors.Is(err, ErrStaticCredentials) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range []string{"SSO", "IAM Roles Anywhere", "IRSA", "Workload Identity", "static access keys", "AWS_CREDENTIAL_EXPIRATION", "AWS_WEB_IDENTITY_TOKEN_FILE", "export-credentials"} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the message does not name %q: %v", name, w, err)
			}
		}
		if strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), testKeyID) || strings.Contains(err.Error(), testToken) {
			t.Errorf("the error shows a credential: %v", err)
		}
		p, err := s.Check(context.Background())
		if err != nil || p.ShortLivedCredentials {
			t.Errorf("%s: Check: %+v %v", name, p, err)
		}
		if _, err := s.Get(context.Background(), "a"); !errors.Is(err, ErrStaticCredentials) {
			t.Errorf("%s: Get: %v", name, err)
		}
		if len(srv.Records()) != 0 {
			t.Fatalf("%s: a request was sent with refused credentials", name)
		}
	}
}

// spec: SPO-Xbackup-SEC-004
func TestS3AcceptsExpiringCredentials(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	if err := put(s, "a", "x"); err != nil {
		t.Fatal(err)
	}
	r := srv.Records()[0]
	if r.Principal != testKeyID || strings.Contains(r.Authorization, testSecret) {
		t.Errorf("%+v", r)
	}
}

// spec: SPO-Xbackup-IF-003
func TestS3Probe(t *testing.T) {
	cases := []struct {
		name   string
		set    func(*s3stand.Bucket)
		versOn bool
		mode   string
		ret    bool
	}{
		{"compliance with retention", func(*s3stand.Bucket) {}, true, "COMPLIANCE", true},
		{"governance", func(b *s3stand.Bucket) { b.DefaultMode = "GOVERNANCE" }, true, "GOVERNANCE", true},
		{"lock without default rule", func(b *s3stand.Bucket) { b.DefaultMode = "" }, true, "", false},
		{"rule with no period", func(b *s3stand.Bucket) { b.DefaultDays = 0 }, true, "COMPLIANCE", false},
		{"no lock", func(b *s3stand.Bucket) { b.ReportLockOff = true }, true, "", false},
		{"no versioning", func(b *s3stand.Bucket) { b.ReportVersioningOff = true }, false, "COMPLIANCE", true},
		{"suspended", func(b *s3stand.Bucket) { b.Suspended = true }, false, "COMPLIANCE", true},
	}
	for _, c := range cases {
		srv, b := newSrv(t)
		srv.Do(func() { c.set(b) })
		p, err := newStore(t, srv, nil, "").Check(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if p.Kind != objectport.SinkS3 || p.Versioning != c.versOn || p.ObjectLockMode != c.mode || p.ObjectLockDefaultRetention != c.ret || !p.ShortLivedCredentials {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
}

func TestS3SizeMismatchIsRefused(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	if err := s.Put(context.Background(), "a", bytes.NewReader([]byte("abcdef")), 3); err == nil {
		t.Fatal("a reader longer than its size was accepted")
	}
	if err := s.Put(context.Background(), "b", bytes.NewReader([]byte("ab")), 3); err == nil {
		t.Fatal("a reader shorter than its size was accepted")
	}
	if len(srv.Records()) != 0 {
		t.Fatal("a request was sent")
	}
}

// A file larger than the client's bounded operations take goes and comes back
// whole.
func TestS3LargeObjectRoundTrip(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	data := strings.Repeat("0123456789abcdef", (s3client.MaxGetBytes-1<<20)/16)
	if err := put(s, "a/big", data); err != nil {
		t.Fatal(err)
	}
	if readAll(t, s, "a/big") != data {
		t.Fatal("the bytes differ")
	}
}

func TestS3RefusesBadNames(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "")
	for _, n := range []string{"../x", "/x", "a//b", "", "a b"} {
		if err := put(s, n, "x"); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if _, err := New(context.Background(), "bkt", "a b", envOf(t, srv, nil)); err == nil || !strings.Contains(err.Error(), "prefix") {
		t.Errorf("a prefix outside the alphabet: %v", err)
	}
	if _, err := New(context.Background(), "", "", envOf(t, srv, nil)); err == nil {
		t.Error("an empty bucket")
	}
	if _, err := New(context.Background(), "bkt", "", envOf(t, srv, map[string]string{"AWS_REGION": ""})); err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
		t.Errorf("no region: %v", err)
	}
	if len(srv.Records()) != 0 {
		t.Fatal("a request was sent")
	}
}

// The response is lost after the store kept the object: with a retry the second
// attempt gets 412 and the compare-hash path ends in success; with no retry the
// re-run does. One object either way.
//
// spec: SPO-Xbackup-OUT-007
func TestS3ResponseLostAfterStore(t *testing.T) {
	for _, kind := range []s3stand.FaultKind{s3stand.FaultLoseResponse, s3stand.FaultCommitThenStatus} {
		lost := s3stand.Fault{Kind: kind, Op: s3stand.OpPut, Count: 1, Status: 503, Code: "SlowDown"}
		srv, _ := newSrv(t)
		srv.Inject(lost)
		if err := put(newStore(t, srv, nil, ""), "a/x", "payload"); err != nil {
			t.Fatalf("with retry: %v", err)
		}
		if len(srv.Versions("bkt", "a/x")) != 1 || count(srv, s3stand.OpPut) != 2 {
			t.Fatalf("%+v", srv.Records())
		}
		srv2, _ := newSrv(t)
		srv2.Inject(lost)
		s2 := newStore(t, srv2, nil, "", WithMaxAttempts(1))
		if err := put(s2, "a/x", "payload"); !errors.Is(err, s3client.ErrOutcomeUnknown) {
			t.Fatalf("a lost response was not reported as an unknown outcome: %v", err)
		}
		if err := put(s2, "a/x", "payload"); err != nil {
			t.Fatalf("re-run: %v", err)
		}
		if len(srv2.Versions("bkt", "a/x")) != 1 {
			t.Fatal("two versions")
		}
	}
}

// A store that never answers a write is never a success, whether it kept the
// object or not, and however the silence looks.
//
// spec: SPO-Xbackup-INV-001, SPO-Xbackup-SEC-010
func TestS3AnUnansweredPutIsNotSuccess(t *testing.T) {
	for name, f := range map[string]s3stand.Fault{
		"dropped":        {Kind: s3stand.FaultDrop},
		"kept, then cut": {Kind: s3stand.FaultLoseResponse},
		"silent":         {Kind: s3stand.FaultStallBeforeHeaders, Delay: 30 * time.Second},
	} {
		srv, _ := newSrv(t)
		f.Op = s3stand.OpPut
		srv.Inject(f)
		if f.Kind == s3stand.FaultLoseResponse {
			// every retry is answered 412 and the read-back is silent too
			srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpGet})
		}
		s := newStore(t, srv, nil, "", WithStallTimeout(300*time.Millisecond))
		start := time.Now()
		err := put(s, "a/x", "payload")
		if err == nil {
			t.Fatalf("%s: reported as done", name)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("%s: took %v", name, d)
		}
	}
}

// A connection broken before or in the middle of the body leaves no object.
//
// spec: SPO-Xbackup-INV-001
func TestS3BrokenConnectionLeavesNoObject(t *testing.T) {
	srv, _ := newSrv(t)
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Count: 1})
	s := newStore(t, srv, nil, "", WithMaxAttempts(1))
	data := strings.Repeat("0123456789", 5000)
	if err := put(s, "a/x", data); err == nil {
		t.Fatal("accepted")
	}
	if _, ok := object(srv, "a/x"); ok {
		t.Fatal("an object")
	}
	// the sender breaks in the middle of the body (the hashing pass reads whole)
	if err := s.Put(context.Background(), "a/y", &breaks{r: strings.NewReader(data)}, int64(len(data))); err == nil {
		t.Fatal("accepted")
	}
	if _, ok := object(srv, "a/y"); ok {
		t.Fatal("a partial object")
	}
	if err := put(s, "a/x", data); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	// with the standard retry the same fault ends in success, one object
	srv2, _ := newSrv(t)
	srv2.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Count: 1})
	if err := put(newStore(t, srv2, nil, ""), "a/x", data); err != nil || len(srv2.Versions("bkt", "a/x")) != 1 {
		t.Fatalf("with retry: %v", err)
	}
}

// breaks gives the whole body to the first pass and fails half way through the next.
type breaks struct {
	r           *strings.Reader
	passes, got int
}

func (b *breaks) Seek(off int64, whence int) (int64, error) {
	if off == 0 && whence == io.SeekStart {
		b.passes++
		b.got = 0
	}
	return b.r.Seek(off, whence)
}

func (b *breaks) Read(p []byte) (int, error) {
	if b.passes > 1 && b.got > int(b.r.Size())/2 {
		return 0, errors.New("broken")
	}
	n, err := b.r.Read(p[:min(len(p), 4096)])
	b.got += n
	return n, err
}

// A body corrupted in transit is rejected by the store through the SHA-256
// checksum the adapter sends; nothing is stored.
//
// spec: SPO-Xbackup-SEC-006
func TestS3ChecksumRejectsACorruptedBody(t *testing.T) {
	srv, _ := newSrv(t)
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultCorruptInTransit, Op: s3stand.OpPut, Count: 1})
	if err := put(newStore(t, srv, nil, ""), "a/x", "payload"); !errors.Is(err, s3client.ErrBadDigest) {
		t.Fatalf("a corrupted body: %v", err)
	}
	if _, ok := object(srv, "a/x"); ok {
		t.Fatal("stored")
	}
}

// A read-back that fails, and a download cut in the middle that is resumed with
// a range request.
//
// spec: SPO-Xbackup-IF-004, SPO-Xbackup-OUT-009
func TestS3ReadBackFailureAndRangeResume(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "", WithMaxAttempts(1))
	data := strings.Repeat("abcdefghij", 1000)
	put(s, "a/x", data)
	ctx := context.Background()
	// (Go's transport itself retries an idempotent GET once on a reused connection)
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpGet, Count: 5})
	if _, err := s.Get(ctx, "a/x"); err == nil {
		t.Fatal("a dropped read-back succeeded")
	}
	srv.ClearFaults()
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultTruncateBody, Op: s3stand.OpGet, Count: 1})
	rc, err := s.Get(ctx, "a/x")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err == nil || len(got) == 0 || len(got) >= len(data) {
		t.Fatalf("a cut download: %d bytes, %v", len(got), err)
	}
	rc, err = s.GetRange(ctx, "a/x", int64(len(got)))
	if err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || string(got)+string(rest) != data {
		t.Fatalf("resumed: %v", err)
	}
	if _, err := s.GetRange(ctx, "a/x", int64(len(data))); !errors.Is(err, objectport.ErrRangeNotSatisfiable) {
		t.Fatalf("%v", err)
	}
	if _, err := s.GetRange(ctx, "a/zz", 1); !errors.Is(err, objectport.ErrObjectNotFound) {
		t.Fatalf("%v", err)
	}
	// a store that ignores the range and answers the whole object
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultRawBody, Op: s3stand.OpGet, Count: 1, Body: []byte(data)})
	if _, err := s.GetRange(ctx, "a/x", 10); !errors.Is(err, s3client.ErrBadResponse) {
		t.Fatalf("a whole object for a range: %v", err)
	}
}

// A stalled transfer is abandoned within the time limit.
//
// spec: SPO-Xbackup-SEC-010
func TestS3StalledDownloadIsBounded(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "", WithMaxAttempts(1), WithStallTimeout(300*time.Millisecond))
	put(s, "a/x", strings.Repeat("abcdefghij", 1000))
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultStallMidBody, Op: s3stand.OpGet, Count: 1, Delay: 30 * time.Second})
	start := time.Now()
	rc, err := s.Get(context.Background(), "a/x")
	if err == nil {
		_, err = io.ReadAll(rc)
		rc.Close()
	}
	if !errors.Is(err, ErrStalled) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

// Attempts are bounded: a store that always drops the connection ends after
// MaxAttempts requests.
//
// spec: SPO-Xbackup-SEC-010
func TestS3RetriesAreBounded(t *testing.T) {
	srv, _ := newSrv(t)
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut})
	if err := put(newStore(t, srv, nil, ""), "a/x", "payload"); !errors.Is(err, s3client.ErrOutcomeUnknown) {
		t.Fatalf("%v", err)
	}
	if n := count(srv, s3stand.OpPut); n != MaxAttempts {
		t.Fatalf("%d attempts, want %d", n, MaxAttempts)
	}
}

// Expired credentials give a message that names re-authentication.
//
// spec: SPO-Xbackup-SEC-009
func TestS3ExpiredCredentialsNameReauthentication(t *testing.T) {
	srv, _ := newSrv(t)
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Status: 400, Code: "ExpiredToken"})
	s := newStore(t, srv, nil, "")
	err := put(s, "a/x", "x")
	if !errors.Is(err, ErrCredentialsExpired) || !strings.Contains(err.Error(), "re-authenticate") {
		t.Fatalf("%v", err)
	}
	if _, err := s.Get(context.Background(), "a/x"); !errors.Is(err, ErrCredentialsExpired) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Has(context.Background(), "a/x"); err == nil {
		t.Fatal("head with expired credentials succeeded")
	}
	// an expiry that has passed: refused here, nothing sent
	before := len(srv.Records())
	s2 := newStore(t, srv, map[string]string{"AWS_CREDENTIAL_EXPIRATION": "2001-01-01T00:00:00Z"}, "")
	if err := put(s2, "a/x", "x"); !errors.Is(err, ErrCredentialsExpired) || len(srv.Records()) != before {
		t.Fatalf("%v", err)
	}
	s3 := newStore(t, srv, map[string]string{"AWS_CREDENTIAL_EXPIRATION": "tomorrow"}, "")
	if err := put(s3, "a/x", "x"); err == nil || !strings.Contains(err.Error(), "RFC 3339") || len(srv.Records()) != before {
		t.Fatalf("%v", err)
	}
}

// What the AWS SDK's chain also read is not read now: the shared files, their
// credential_process (never run), profiles and the metadata endpoints. The
// message names the supported sources.
//
// spec: SPO-Xbackup-SEC-004
func TestS3ReadsNoOtherCredentialSource(t *testing.T) {
	srv, _ := newSrv(t)
	tmp := t.TempDir()
	ran := filepath.Join(tmp, "ran")
	script := filepath.Join(tmp, "creds.sh")
	os.WriteFile(script, []byte("#!/bin/sh\ntouch "+ran+"\n"), 0o700)
	cfg := filepath.Join(tmp, "config")
	os.WriteFile(cfg, []byte("[default]\nregion = "+s3stand.Region+"\ncredential_process = "+script+"\n"), 0o600)
	creds := filepath.Join(tmp, "credentials")
	os.WriteFile(creds, []byte("[default]\naws_access_key_id = AKIASHAREDFILE\naws_secret_access_key = shared-file-secret\n"), 0o600)
	t.Setenv("HOME", tmp)
	s := newStore(t, srv, map[string]string{
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_CREDENTIAL_EXPIRATION": "",
		"AWS_CONFIG_FILE": cfg, "AWS_SHARED_CREDENTIALS_FILE": creds, "AWS_PROFILE": "default",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1:9/", "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/r",
	}, "")
	_, err := s.Check(context.Background())
	if !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("%v", err)
	}
	for _, w := range []string{"AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "credential_process", "SSO", "EC2 instance roles"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the message does not name %q: %v", w, err)
		}
	}
	if err := put(s, "a/x", "x"); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(ran); err == nil || len(srv.Records()) != 0 {
		t.Fatal("the script ran or a request was sent")
	}
}

// F7: a plain-http endpoint is refused, from either variable. There is no
// option that allows it.
//
// spec: SPO-Xbackup-SEC-011
func TestS3RefusesAPlainHTTPEndpoint(t *testing.T) {
	srv, _ := newSrv(t)
	for _, over := range []map[string]string{
		{"AWS_ENDPOINT_URL_S3": "http://127.0.0.1:9"},
		{"AWS_ENDPOINT_URL_S3": "", "AWS_ENDPOINT_URL": "http://127.0.0.1:9"},
		{"AWS_ENDPOINT_URL_S3": "http://s3.example.invalid"},
	} {
		if _, err := New(context.Background(), "bkt", "", envOf(t, srv, over)); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%v: %v", over, err)
		}
	}
	for _, over := range []map[string]string{
		{"AWS_ENDPOINT_URL_S3": "https://s3.example.invalid"},
		{"AWS_ENDPOINT_URL_S3": ""},
		{"AWS_ENDPOINT_URL_S3": "", "AWS_REGION": "eu-west-1"},
	} {
		if over["AWS_ENDPOINT_URL_S3"] == "" && over["AWS_REGION"] == "" {
			over["AWS_REGION"] = "us-east-1"
		}
		if _, err := New(context.Background(), "bkt", "", envOf(t, srv, over)); err != nil {
			t.Fatalf("%v: %v", over, err)
		}
	}
	for _, v := range []string{"AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"} {
		if _, err := New(context.Background(), "bkt", "", envOf(t, srv, map[string]string{v: "true"})); err == nil {
			t.Fatalf("%s was silently ignored", v)
		}
	}
}

// F8: credentials that expire more than 12 hours ahead are refused, with the
// limit in the message; the environment can assert any expiry it likes.
//
// spec: SPO-Xbackup-SEC-004
func TestS3RefusesCredentialsThatExpireTooFarAhead(t *testing.T) {
	srv, _ := newSrv(t)
	at := func(d time.Duration) map[string]string {
		return map[string]string{"AWS_CREDENTIAL_EXPIRATION": time.Now().Add(d).UTC().Format(time.RFC3339)}
	}
	s := newStore(t, srv, at(13*time.Hour), "")
	err := put(s, "a", "x")
	if !errors.Is(err, ErrCredentialsTooLong) || !strings.Contains(err.Error(), "12 hours") {
		t.Fatalf("%v", err)
	}
	if p, err := s.Check(context.Background()); err != nil || p.ShortLivedCredentials {
		t.Fatalf("%+v %v", p, err)
	}
	if len(srv.Records()) != 0 {
		t.Fatal("a request was sent")
	}
	if err := put(newStore(t, srv, at(11*time.Hour), ""), "a", "x"); err != nil {
		t.Fatalf("11 hours: %v", err)
	}
}

// F9: a transfer that keeps moving a trickle never trips the stall timer; the
// deadline derived from the size and a minimum rate ends it.
//
// spec: SPO-Xbackup-SEC-010
func TestS3TrickleIsCutOffByTheTotalDeadline(t *testing.T) {
	srv, _ := newSrv(t)
	// 2000 bytes at a minimum of 2000 B/s: one second, plus 100 ms allowance
	s := newStore(t, srv, nil, "", WithMaxAttempts(1), WithStallTimeout(5*time.Second), WithTransferLimits(2000, 100*time.Millisecond))
	data := strings.Repeat("0123456789", 200)
	if err := put(s, "a/x", data); err != nil {
		t.Fatal(err)
	}
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultSlowBody, Op: s3stand.OpGet, Count: 1, Delay: 30 * time.Millisecond})
	start := time.Now()
	rc, err := s.Get(context.Background(), "a/x")
	if err == nil {
		_, err = io.ReadAll(rc)
		rc.Close()
	}
	if !errors.Is(err, ErrTooSlow) {
		t.Fatalf("%v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("took %v", d)
	}
}

// G1: the deadline never comes from what the sink claims. A response that
// claims more than the expected size (or the cap) is refused at once, whatever
// the claim (a terabyte, MaxInt64); a body with no Content-Length is bounded by
// the cap; the arithmetic does not overflow.
//
// spec: SPO-Xbackup-SEC-010
func TestS3DeadlineDoesNotTrustTheSinksContentLength(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "", WithMaxAttempts(1), WithStallTimeout(5*time.Second))
	data := strings.Repeat("0123456789", 200)
	put(s, "a/x", data)
	lie := func(n int64) {
		srv.Inject(s3stand.Fault{Kind: s3stand.FaultClaimLength, Op: s3stand.OpGet, Count: 1, Size: n})
	}
	for _, claim := range []int64{1 << 40, math.MaxInt64} {
		lie(claim)
		start := time.Now()
		_, err := s.Get(context.Background(), "a/x")
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("claim %d: %v", claim, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("claim %d: refused after %v, not at once", claim, time.Since(start))
		}
	}
	// the caller's expected size is the bound: 100 bytes expected, 2000 claimed
	lie(2000)
	if _, err := s.Get(objectport.WithExpectedSize(context.Background(), 100), "a/x"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected size: %v", err)
	}
	// an honest length that is larger than expected is refused too
	if _, err := s.Get(objectport.WithExpectedSize(context.Background(), 100), "a/x"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("a 2000 byte object with 100 expected: %v", err)
	}
	// no Content-Length at all: the cap still bounds the bytes and the time
	s2 := newStore(t, srv, nil, "", WithMaxAttempts(1), WithStallTimeout(5*time.Second), WithTransferLimits(2000, 100*time.Millisecond), WithMaxTransfer(2000))
	read := func() error {
		rc, err := s2.Get(context.Background(), "a/x")
		if err != nil {
			return err
		}
		defer rc.Close()
		_, err = io.ReadAll(rc)
		return err
	}
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultOversizeBody, Op: s3stand.OpGet, Count: 1, Size: 1 << 20})
	if err := read(); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("an endless body: %v", err)
	}
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultSlowChunked, Op: s3stand.OpGet, Count: 1, Delay: 30 * time.Millisecond})
	start := time.Now()
	if err := read(); !errors.Is(err, ErrTooSlow) || time.Since(start) > 4*time.Second {
		t.Fatalf("no content length: %v after %v", err, time.Since(start))
	}
	// the arithmetic
	if d := s.limit(math.MaxInt64); d <= 0 || d < s.limit(1<<30) {
		t.Fatalf("limit(MaxInt64) = %v", d)
	}
	if d := s.limit(1 << 40); d <= 0 {
		t.Fatalf("limit(1 TiB) = %v", d)
	}
}

// G3: with a CA bundle configured the wait for a response header is bounded all
// the same, on every kind of request.
//
// spec: SPO-Xbackup-SEC-010
func TestS3TimeoutsApplyWithACABundle(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, nil, "", WithMaxAttempts(1), WithStallTimeout(300*time.Millisecond))
	if err := put(s, "a/x", "x"); err != nil { // the handshake used the bundle
		t.Fatal(err)
	}
	srv.Inject(s3stand.Fault{Kind: s3stand.FaultStallBeforeHeaders, Delay: 30 * time.Second})
	ctx := context.Background()
	start := time.Now()
	if _, err := s.Get(ctx, "a/x"); err == nil {
		t.Error("get")
	}
	if _, err := s.Has(ctx, "a/x"); err == nil {
		t.Error("has")
	}
	if _, err := s.Check(ctx); err == nil {
		t.Error("check")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}
