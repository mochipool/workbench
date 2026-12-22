// Package s3 is a backup sink on an S3 bucket (ADR 0012 decisions 4, 5 and 9),
// on the standard library: the requests are adapters/objstore/s3client's.
//
// Credentials are short-lived only and come from the environment or from a web
// identity (creds.go). The region is AWS_REGION or AWS_DEFAULT_REGION; the
// endpoint is the region's public one unless AWS_ENDPOINT_URL_S3 or
// AWS_ENDPOINT_URL names another; AWS_CA_BUNDLE replaces the system roots; the
// proxy is the standard HTTPS_PROXY. Nothing here prints or logs a credential.
//
// Construction makes no network call: credentials are fetched on first use.
package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/platform/stsweb"
	"github.com/mochipool/workbench/spo/internal/ports/objectport"
)

// ErrStaticCredentials is returned for credentials that do not expire or have
// no session token.
var ErrStaticCredentials = errors.New("the AWS credentials are not short-lived: static access keys, in a file or an environment variable, are not accepted for a backup bucket. Use AWS SSO (IAM Identity Center), IAM Roles Anywhere, IRSA or GKE-style Workload Identity federation so that the credentials expire; " + sources)

// ErrCredentialsExpired is returned when the credentials have expired.
var ErrCredentialsExpired = errors.New("the AWS credentials have expired or were rejected as expired: re-authenticate (for example run aws sso login and export the new credentials, or start a new role session) and run the command again")

// ErrCredentialsTooLong is returned for credentials that expire more than
// MaxCredentialLife ahead: a provider can assert any expiry, and a far-future
// one is no more short-lived than a static key.
var ErrCredentialsTooLong = errors.New("the AWS credentials expire more than 12 hours ahead, which is not short-lived: use credentials that expire within 12 hours (AWS SSO, IAM Roles Anywhere, IRSA or Workload Identity give such sessions)")

// ErrAmbiguousSTS: a web identity with AWS_ENDPOINT_URL and no STS variable.
var ErrAmbiguousSTS = errors.New("where the web identity token goes is not clear: AWS_ENDPOINT_URL is set and AWS_ENDPOINT_URL_STS is not, and the token is not sent to the general endpoint; set AWS_ENDPOINT_URL_STS to your STS (the region's public one is https://sts.<region>.amazonaws.com), or name the store with AWS_ENDPOINT_URL_S3 and unset AWS_ENDPOINT_URL")

// ErrInsecureEndpoint is returned for an endpoint that is not https.
var ErrInsecureEndpoint = errors.New("the S3 endpoint is not https: a backup is not sent to a plain-http endpoint (check AWS_ENDPOINT_URL and AWS_ENDPOINT_URL_S3)")

// ErrTooSlow is returned when a transfer exceeds the total deadline derived from
// its size.
var ErrTooSlow = errors.New("the transfer is too slow: it did not finish within the total deadline for its size")

// ErrResponseTooLarge is returned when a response claims more bytes than the
// caller expected (or than the adapter's cap): it is refused before any body is
// read, whatever the claim.
var ErrResponseTooLarge = errors.New("the sink's response is larger than expected: refused")

// ErrStalled is returned when a transfer moves no data for the stall timeout.
var ErrStalled = errors.New("the transfer stalled: no data moved within the time limit")

// The limits: a request is attempted at most MaxAttempts times; a transfer that
// moves no data for DefaultStallTimeout is abandoned (a transfer that keeps
// moving is not limited by that, it can be a gigabyte); a call that moves no
// object body is limited to twice that.
const (
	MaxAttempts         = s3client.DefaultMaxAttempts
	MaxCredentialLife   = s3client.MaxCredentialLife
	DefaultMinRate      = 64 << 10 // bytes per second; with the allowance, the total deadline of a transfer
	DefaultAllowance    = time.Minute
	DefaultMaxTransfer  = 1 << 30 // the cap of a read whose size the caller did not give
	DefaultStallTimeout = time.Minute
	// MaxListObjects is the most objects one listing returns.
	MaxListObjects = 100_000
	dialTimeout    = 10 * time.Second
)

// Store is a bucket (and key prefix) used as a sink. It implements
// objectport.ObjectWriter, ObjectReader, ObjectLister and SinkProbe.
type Store struct {
	c      *s3client.Client
	prefix string
	stall  time.Duration
	rate   int64
	allow  time.Duration
	cap    int64
}

var (
	_ objectport.ObjectWriter      = (*Store)(nil)
	_ objectport.ObjectReader      = (*Store)(nil)
	_ objectport.ObjectLister      = (*Store)(nil)
	_ objectport.ObjectRangeReader = (*Store)(nil)
	_ objectport.SinkProbe         = (*Store)(nil)
)

type options struct {
	getenv   func(string) string
	creds    s3client.Provider
	attempts int
	stall    time.Duration
	rate     int64
	allow    time.Duration
	maxXfer  int64
}

// WithMaxTransfer sets the cap of a read when the caller gave no expected size
// (default DefaultMaxTransfer).
func WithMaxTransfer(n int64) Option { return func(o *options) { o.maxXfer = n } }

// WithTransferLimits sets the minimum rate (bytes per second) and the fixed
// allowance that give a transfer its total deadline: allowance + size/rate.
func WithTransferLimits(minRate int64, allowance time.Duration) Option {
	return func(o *options) { o.rate, o.allow = minRate, allowance }
}

// WithMaxAttempts sets the attempts of a request (default MaxAttempts).
func WithMaxAttempts(n int) Option { return func(o *options) { o.attempts = n } }

// WithStallTimeout sets how long a transfer may move no data (default DefaultStallTimeout).
func WithStallTimeout(d time.Duration) Option { return func(o *options) { o.stall = d } }

// Option changes how New builds the client.
type Option func(*options)

// WithGetenv replaces the process environment. It is for tests; the commands
// never use it.
func WithGetenv(f func(string) string) Option { return func(o *options) { o.getenv = f } }

// WithCredentials replaces the credential sources. It is for tests; the
// commands never use it. The short-lived rules apply to what it gives.
func WithCredentials(p s3client.Provider) Option { return func(o *options) { o.creds = p } }

// New builds a sink for bucket and the key prefix (which may be empty). It does
// not contact AWS.
func New(_ context.Context, bucket, prefix string, opts ...Option) (*Store, error) {
	if bucket == "" {
		return nil, errors.New("the S3 bucket name is empty")
	}
	o := options{getenv: os.Getenv, attempts: MaxAttempts, stall: DefaultStallTimeout, rate: DefaultMinRate, allow: DefaultAllowance, maxXfer: DefaultMaxTransfer}
	for _, f := range opts {
		f(&o)
	}
	prefix = strings.Trim(prefix, "/")
	if prefix != "" {
		if !s3client.ValidKey(prefix) {
			return nil, errors.New("the S3 key prefix may hold only letters, digits, '.', '_', '-' and '/', with no empty, \".\" or \"..\" component")
		}
		prefix += "/"
	}
	region := o.getenv("AWS_REGION")
	if region == "" {
		region = o.getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		return nil, errors.New("no AWS region is configured: set AWS_REGION or AWS_DEFAULT_REGION (the shared AWS configuration file is not read)")
	}
	for _, v := range []string{"AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"} {
		if strings.EqualFold(o.getenv(v), "true") {
			return nil, fmt.Errorf("%s is not supported: name the endpoint in AWS_ENDPOINT_URL_S3 instead", v)
		}
	}
	// an endpoint of the service's own variable comes before the general one
	endpointOf := func(service string) string {
		if strings.EqualFold(o.getenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"), "true") {
			return ""
		}
		if v := o.getenv("AWS_ENDPOINT_URL_" + service); v != "" {
			return v
		}
		return o.getenv("AWS_ENDPOINT_URL")
	}
	endpoint := endpointOf("S3")
	custom := endpoint != ""
	if !custom {
		var err error
		if endpoint, err = stsweb.RegionEndpoint("s3", region); err != nil {
			return nil, fmt.Errorf("cannot name the S3 endpoint of the region: %w", err)
		}
	}
	if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" {
		return nil, ErrInsecureEndpoint
	}
	roots, err := caBundle(o.getenv("AWS_CA_BUNDLE"))
	if err != nil {
		return nil, err
	}
	creds := o.creds
	if creds == nil {
		// The web identity token goes to STS alone: AWS_ENDPOINT_URL is
		// usually set for a compatible store and does not say where STS is.
		sts := func() (string, error) {
			if strings.EqualFold(o.getenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"), "true") {
				return "", nil
			}
			v := o.getenv("AWS_ENDPOINT_URL_STS")
			if v == "" && o.getenv("AWS_ENDPOINT_URL") != "" {
				return "", ErrAmbiguousSTS
			}
			return v, nil
		}
		if creds, err = credentialsFrom(o.getenv, region, sts, roots); err != nil {
			return nil, err
		}
	}
	c, err := s3client.New(s3client.Config{
		Endpoint: endpoint, Region: region, Bucket: bucket, Credentials: creds, RootCAs: roots,
		// a custom endpoint is usually not a virtual-hosted name, and a dotted
		// bucket as a host label does not match the wildcard certificate
		PathStyle:             custom || strings.Contains(bucket, "."),
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: o.stall,
		MaxAttempts:           o.attempts,
	})
	if err != nil {
		return nil, fmt.Errorf("cannot configure the S3 sink: %w", err)
	}
	return &Store{c: c, prefix: prefix, stall: o.stall, rate: o.rate, allow: o.allow, cap: o.maxXfer}, nil
}

// Client is the client the sink's requests go through, for the conditional
// writes objectport.ObjectWriter does not have. Prefix is the key prefix without its
// trailing slash.
func (s *Store) Client() *s3client.Client { return s.c }

// CheckConditionalWrites asks the bucket whether it honours the conditional
// writes a single writer rests on (s3client.CheckConditionalWrites).
func (s *Store) CheckConditionalWrites(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return s3client.CheckConditionalWrites(ctx, s.c, s.prefix)
}

// Prefix is the key prefix without its trailing slash ("" for none).
func (s *Store) Prefix() string { return strings.TrimSuffix(s.prefix, "/") }

// caBundle is the roots of the PEM file named, nil (the system's) for no name.
func caBundle(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read AWS_CA_BUNDLE: %w", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("AWS_CA_BUNDLE %s holds no PEM certificate", path)
	}
	return p, nil
}

// limit is the total deadline of a transfer of n bytes: the allowance plus n at
// the minimum rate. The division is done first and the seconds are clamped, so
// no n overflows.
func (s *Store) limit(n int64) time.Duration {
	rate := s.rate
	if rate <= 0 {
		rate = DefaultMinRate
	}
	if n < 0 {
		n = 0
	}
	secs := n / rate
	const maxSecs = 1 << 32 // about 136 years
	if secs > maxSecs {
		secs = maxSecs
	}
	frac := time.Duration(n%rate) * time.Second / time.Duration(rate)
	return s.allow + time.Duration(secs)*time.Second + frac
}

func (s *Store) key(name string) (string, error) {
	if err := objectport.ValidObjectName(name); err != nil {
		return "", err
	}
	return s.prefix + name, nil
}

// watch cancels a context when no data has moved for d.
type watch struct {
	cancel context.CancelCauseFunc
	t      *time.Timer
	d      time.Duration
	dl     *time.Timer // the total deadline of the transfer, when its size is known
}

// deadline bounds the whole transfer, however steadily it moves.
func (w *watch) deadline(d time.Duration) {
	if w.dl != nil {
		w.dl.Stop()
	}
	w.dl = time.AfterFunc(d, func() { w.cancel(ErrTooSlow) })
}

func newWatch(ctx context.Context, d time.Duration) (context.Context, *watch) {
	ctx, cancel := context.WithCancelCause(ctx)
	w := &watch{cancel: cancel, d: d}
	w.t = time.AfterFunc(d, func() { cancel(ErrStalled) })
	return ctx, w
}

func (w *watch) touch() { w.t.Reset(w.d) }
func (w *watch) stop() {
	w.t.Stop()
	if w.dl != nil {
		w.dl.Stop()
	}
	w.cancel(context.Canceled)
}

// request gives a transfer the deadline the client demands of every request. It
// only backstops the watch, which cuts first.
func (s *Store) request(ctx context.Context, n int64) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, s.limit(n)+MaxAttempts*s.stall, ErrTooSlow)
}

// touchBody keeps a body seekable and reports every read as progress.
type touchBody struct {
	io.ReadSeeker
	w *watch
}

func (b touchBody) Read(p []byte) (int, error) { b.w.touch(); return b.ReadSeeker.Read(p) }

// touchReadCloser reports reads as progress and stops the watch on Close.
type touchReadCloser struct {
	rc     io.ReadCloser
	w      *watch
	ctx    context.Context
	cancel context.CancelFunc
}

func (r *touchReadCloser) Read(p []byte) (int, error) {
	r.w.touch()
	n, err := r.rc.Read(p)
	// An end that comes after the transfer was cut is not the end of the object: a
	// server that sees the connection close may still end a body without a stated
	// length in good order, and that end can win the race.
	if err == io.EOF && r.ctx.Err() != nil {
		return n, context.Cause(r.ctx)
	}
	if err != nil && err != io.EOF {
		if cause := context.Cause(r.ctx); errors.Is(cause, ErrStalled) || errors.Is(cause, ErrTooSlow) {
			err = cause
		} else if errors.Is(err, s3client.ErrTooLarge) {
			err = ErrResponseTooLarge
		}
	}
	return n, err
}

func (r *touchReadCloser) Close() error {
	err := r.rc.Close()
	r.w.stop()
	r.cancel()
	return err
}

// wrap names a refused or expired credential, a stall or an oversized answer
// in the error of a call.
func (s *Store) wrap(ctx context.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, s3client.ErrStaticCredentials):
		return ErrStaticCredentials
	case errors.Is(err, s3client.ErrCredentialsTooLong):
		return ErrCredentialsTooLong
	case errors.Is(err, s3client.ErrCredentialsExpired):
		return ErrCredentialsExpired
	case errors.Is(context.Cause(ctx), ErrStalled):
		return fmt.Errorf("%w (%s)", ErrStalled, s.stall)
	case errors.Is(context.Cause(ctx), ErrTooSlow):
		return ErrTooSlow
	case errors.Is(err, s3client.ErrTooLarge):
		return ErrResponseTooLarge
	}
	var se *s3client.StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case "ExpiredToken", "ExpiredTokenException", "TokenRefreshRequired", "RequestExpired":
			return fmt.Errorf("%w (%s)", ErrCredentialsExpired, se.Code)
		}
	}
	return err
}

// Put creates the object name with If-None-Match: *. See objectport.ObjectWriter.
// On a 412 or 409 it compares the SHA-256 of the existing object with the
// body: equal is success, different is objectport.ErrObjectExists. A put that got no
// answer on any attempt is an error (the object may or may not be there). A
// body that is not an io.ReadSeeker is held in memory.
func (s *Store) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	key, err := s.key(name)
	if err != nil {
		return err
	}
	body, ok := r.(io.ReadSeeker)
	if !ok {
		b, err := io.ReadAll(io.LimitReader(r, size+1))
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(body, size+1))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("the reader gave %d bytes where %d were declared", n, size)
	}
	sum := h.Sum(nil)
	wctx, w := newWatch(ctx, s.stall)
	defer w.stop()
	w.deadline(s.limit(size))
	pctx, cancel := s.request(wctx, size)
	defer cancel()
	_, err = s.c.PutStream(pctx, s3client.PutStreamInput{Key: key, Body: touchBody{body, w}, Size: size, SHA256: sum})
	if err == nil {
		return nil
	}
	if errors.Is(err, s3client.ErrPreconditionFailed) || errors.Is(err, s3client.ErrConflict) {
		return s.sameAsExisting(ctx, name, size, sum)
	}
	return fmt.Errorf("put %s: %w", name, s.wrap(pctx, err))
}

func (s *Store) sameAsExisting(ctx context.Context, name string, size int64, sum []byte) error {
	rc, err := s.get(objectport.WithExpectedSize(ctx, size), name, false, 0)
	if err != nil {
		return fmt.Errorf("the object exists but cannot be read back to compare: %w", err)
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, size+1))
	if err != nil {
		return fmt.Errorf("the object exists but cannot be read back to compare: %w", err)
	}
	if n != size || !bytes.Equal(h.Sum(nil), sum) {
		return objectport.ErrObjectExists
	}
	return nil
}

// Get opens the object name.
func (s *Store) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	return s.get(ctx, name, false, 0)
}

// GetRange opens the object name from offset to its end (an HTTP Range
// request). An offset at or beyond the end is objectport.ErrRangeNotSatisfiable.
func (s *Store) GetRange(ctx context.Context, name string, offset int64) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, errors.New("negative offset")
	}
	return s.get(ctx, name, true, offset)
}

func (s *Store) get(ctx context.Context, name string, ranged bool, offset int64) (io.ReadCloser, error) {
	key, err := s.key(name)
	if err != nil {
		return nil, err
	}
	// the bound of this read: what the caller expects, else the cap. The deadline
	// is armed from it before the request and never comes from the sink's claim.
	bound := s.cap
	if e, ok := objectport.ExpectedSize(ctx); ok {
		bound = e
	}
	bound = min(max(bound, 1), s3client.MaxStreamBytes)
	wctx, w := newWatch(ctx, s.stall)
	w.deadline(s.limit(bound))
	rctx, cancel := s.request(wctx, bound)
	rc, n, err := s.c.Open(rctx, s3client.OpenInput{Key: key, Ranged: ranged, Offset: offset, MaxBytes: bound})
	if err != nil {
		cerr := s.wrap(rctx, err)
		w.stop()
		cancel()
		var se *s3client.StatusError
		switch {
		case errors.Is(err, s3client.ErrNotFound):
			return nil, objectport.ErrObjectNotFound
		case ranged && errors.As(err, &se) && se.Status == http.StatusRequestedRangeNotSatisfiable:
			return nil, objectport.ErrRangeNotSatisfiable
		}
		return nil, fmt.Errorf("get %s: %w", name, cerr)
	}
	if n < 0 {
		n = bound
	}
	w.deadline(s.limit(n))
	return &touchReadCloser{rc: rc, w: w, ctx: rctx, cancel: cancel}, nil
}

// Has reports whether the object name exists.
func (s *Store) Has(ctx context.Context, name string) (bool, error) {
	key, err := s.key(name)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.stall)
	defer cancel()
	_, err = s.c.Head(ctx, key, "")
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, s3client.ErrNotFound):
		return false, nil
	}
	return false, fmt.Errorf("head %s: %w", name, s.wrap(ctx, err))
}

// List returns the objects whose names start with prefix, in key order. The
// names are what the bucket holds, whoever wrote them.
func (s *Store) List(ctx context.Context, prefix string) ([]objectport.ObjectInfo, error) {
	if t := strings.TrimSuffix(prefix, "/"); t != "" {
		if err := objectport.ValidObjectName(t); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.stall)
	defer cancel()
	objs, err := s.c.ListAllNames(ctx, s.prefix+prefix, MaxListObjects)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", prefix, s.wrap(ctx, err))
	}
	var out []objectport.ObjectInfo
	for _, o := range objs {
		out = append(out, objectport.ObjectInfo{Name: strings.TrimPrefix(o.Key, s.prefix), Size: o.Size})
	}
	return out, nil
}

// Check reports what the bucket and the credentials are. Credentials that are
// not short-lived are reported as such without any request to the bucket.
func (s *Store) Check(ctx context.Context) (objectport.SinkProperties, error) {
	props := objectport.SinkProperties{Kind: objectport.SinkS3}
	ctx, cancel := context.WithTimeout(ctx, 4*s.stall)
	defer cancel()
	if err := s.c.CheckCredentials(ctx); err != nil {
		if errors.Is(err, s3client.ErrStaticCredentials) || errors.Is(err, s3client.ErrCredentialsTooLong) {
			return props, nil
		}
		return props, fmt.Errorf("cannot get AWS credentials: %w", s.wrap(ctx, err))
	}
	props.ShortLivedCredentials = true
	v, err := s.c.Versioning(ctx)
	if err != nil {
		return props, fmt.Errorf("cannot read the bucket's versioning: %w", s.wrap(ctx, err))
	}
	props.Versioning = v == "Enabled"
	l, err := s.c.ObjectLockConfiguration(ctx)
	if err != nil {
		return props, fmt.Errorf("cannot read the bucket's Object Lock configuration: %w", s.wrap(ctx, err))
	}
	if l.Enabled {
		props.ObjectLockMode = l.DefaultMode
		props.ObjectLockDefaultRetention = l.DefaultDays > 0 || l.DefaultYears > 0
	}
	return props, nil
}
