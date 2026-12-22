// Package s3real points the tests that ask for a real S3 service at the one the
// environment names. Everything else in the suite runs against test/s3stand; what
// these tests are for is how an independent server differs from it.
//
//	SPO_TEST_S3_ENDPOINT    https://host[:port], or http:// to a loopback address
//	SPO_TEST_S3_ACCESS_KEY  the access key
//	SPO_TEST_S3_SECRET_KEY  its secret
//	SPO_TEST_S3_BUCKET      a bucket for tests; made when it is absent on a loopback server
//	SPO_TEST_S3_REGION      the region to sign for (us-east-1 when unset)
//
// and, each optional:
//
//	SPO_TEST_S3_SESSION_TOKEN  the token of the access key, as a role or an SSO
//	                           session gives it; AWS needs it, as the program takes
//	                           short-lived credentials only
//	SPO_TEST_S3_CA_BUNDLE      a PEM file that replaces the system roots
//	SPO_TEST_S3_LOCK_BUCKET    a bucket with versioning and Object Lock, for the
//	                           strict checks of a backup sink; its objects cannot be
//	                           removed before their retention ends
//	SPO_TEST_S3_DOMAIN         the domain of virtual-host addressing (behind the front
//	                           it must be example.com, the name its certificate has)
//
// The program talks to https only. For a plain http server on this computer the
// package therefore stands a TLS front before it, on 127.0.0.1, which changes no
// byte of the traffic and can cut a connection when a test asks for it.
//
// Every test works under a random prefix and removes it at its end.
package s3real

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/platform/sigv4"
)

// The variables.
const (
	EnvEndpoint  = "SPO_TEST_S3_ENDPOINT"
	EnvAccessKey = "SPO_TEST_S3_ACCESS_KEY"
	EnvSecretKey = "SPO_TEST_S3_SECRET_KEY"
	EnvBucket    = "SPO_TEST_S3_BUCKET"
	EnvRegion    = "SPO_TEST_S3_REGION"

	EnvToken      = "SPO_TEST_S3_SESSION_TOKEN"
	EnvCABundle   = "SPO_TEST_S3_CA_BUNDLE"
	EnvLockBucket = "SPO_TEST_S3_LOCK_BUCKET"
	EnvDomain     = "SPO_TEST_S3_DOMAIN"
)

// envPrefix is set for a child process of a test: the prefix of the test, which the
// child does not remove.
const envPrefix = "SPO_TEST_S3_CHILD_PREFIX"

// noToken stands for a session token on a server that has none to give: the
// program sends no request without one, and such a server ignores the header.
const noToken = "this-server-gives-no-session-token"

// Server is the service under test, as the program reaches it.
type Server struct {
	Endpoint string // https always
	Region   string
	Bucket   string
	// Prefix is this test's own, without a slash at its end.
	Prefix string
	Front  *Front // nil when the endpoint is https itself
	Domain string // of virtual-host addressing, "" when not configured
	// TokenIsReal is false when the server gave no session token, so that the one
	// sent means nothing to it.
	TokenIsReal bool

	keyID, secret, token string
	expires              time.Time
	caFile               string
	roots                *x509.CertPool
	local                bool
	backend              string // the endpoint as configured
}

// Open is the service of the environment. The test is skipped when none is named,
// and fails when it is named in part.
func Open(t testing.TB) *Server {
	t.Helper()
	ep := os.Getenv(EnvEndpoint)
	if ep == "" {
		t.Skip("no real S3 service is configured: set " + strings.Join([]string{EnvEndpoint, EnvAccessKey, EnvSecretKey, EnvBucket, EnvRegion}, ", ") + " (docs/development/real-service-tests.md)")
	}
	for _, v := range []string{EnvAccessKey, EnvSecretKey, EnvBucket} {
		if os.Getenv(v) == "" {
			t.Fatalf("%s is set and %s is not", EnvEndpoint, v)
		}
	}
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" || strings.Trim(u.Path, "/") != "" {
		t.Fatalf("%s must be a scheme and a host", EnvEndpoint)
	}
	ip := net.ParseIP(u.Hostname())
	s := &Server{Endpoint: "https://" + u.Host, Region: os.Getenv(EnvRegion), Bucket: os.Getenv(EnvBucket), Domain: os.Getenv(EnvDomain),
		keyID: os.Getenv(EnvAccessKey), secret: os.Getenv(EnvSecretKey), token: os.Getenv(EnvToken),
		caFile: os.Getenv(EnvCABundle), local: u.Hostname() == "localhost" || ip != nil && ip.IsLoopback(), backend: u.Scheme + "://" + u.Host}
	if s.Region == "" {
		s.Region = "us-east-1"
	}
	s.expires = time.Now().Add(time.Hour)
	switch u.Scheme {
	case "http":
		if !s.local {
			t.Fatalf("%s: plain http only to this computer: the requests carry credentials", EnvEndpoint)
		}
		s.Front = newFront(t, u.Host)
		s.Endpoint = "https://" + s.Front.addr
		s.caFile = filepath.Join(t.TempDir(), "front-ca.pem")
		if err := os.WriteFile(s.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Front.cert.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
	case "https":
	default:
		t.Fatalf("%s must be https, or http to a loopback address", EnvEndpoint)
	}
	if s.caFile != "" {
		b, err := os.ReadFile(s.caFile)
		s.roots = x509.NewCertPool()
		if err != nil || !s.roots.AppendCertsFromPEM(b) {
			t.Fatalf("no certificate in %s: %v", s.caFile, err)
		}
	}
	s.TokenIsReal = s.token != ""
	if !s.TokenIsReal {
		if !s.local {
			t.Fatalf("%s is needed: the program takes short-lived credentials only", EnvToken)
		}
		if err := s.assumeRole(); err != nil {
			t.Logf("the server gives no session token (%v); one it does not know is sent", err)
			s.token = noToken
		}
	}
	if s.Prefix = os.Getenv(envPrefix); s.Prefix != "" {
		return s
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	s.Prefix = "spo-test/" + hex.EncodeToString(id[:])
	if s.local {
		s.makeBucket(t, s.Bucket, false)
	}
	t.Cleanup(func() { s.sweep(t) })
	return s
}

// LockBucket is a bucket with versioning, Object Lock and a default COMPLIANCE
// rule: the one configured, or one made on a loopback server. The test is skipped
// when there is none. What is put there stays for a day at least.
func (s *Server) LockBucket(t testing.TB) string {
	t.Helper()
	if b := os.Getenv(EnvLockBucket); b != "" {
		return b
	}
	if !s.local {
		t.Skip("no bucket with Object Lock is configured: set " + EnvLockBucket)
	}
	name := s.Bucket + "-lock"
	s.makeBucket(t, name, true)
	rule := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	if st, body, err := s.admin(http.MethodPut, "/"+name, "object-lock=", "s3", nil, []byte(rule)); err != nil || st/100 != 2 {
		t.Skipf("this server has no Object Lock: %d %s %v", st, code(body), err)
	}
	return name
}

// Env is the environment of a program that uses the service: what an operator
// exports, and nothing of the tests.
func (s *Server) Env() map[string]string {
	return map[string]string{
		"AWS_REGION": s.Region, "AWS_DEFAULT_REGION": "", "AWS_ENDPOINT_URL": s.Endpoint, "AWS_ENDPOINT_URL_S3": "", "AWS_CA_BUNDLE": s.caFile,
		"AWS_ACCESS_KEY_ID": s.keyID, "AWS_SECRET_ACCESS_KEY": s.secret, "AWS_SESSION_TOKEN": s.token,
		"AWS_CREDENTIAL_EXPIRATION":   s.expires.UTC().Format(time.RFC3339),
		"AWS_WEB_IDENTITY_TOKEN_FILE": "", "AWS_ROLE_ARN": "", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "", "AWS_USE_FIPS_ENDPOINT": "", "AWS_USE_DUALSTACK_ENDPOINT": "",
	}
}

// ChildEnv makes Open in a child process give this Server, as KEY=VALUE.
func (s *Server) ChildEnv() []string {
	return []string{EnvEndpoint + "=" + s.Endpoint, EnvAccessKey + "=" + s.keyID, EnvSecretKey + "=" + s.secret, EnvBucket + "=" + s.Bucket,
		EnvRegion + "=" + s.Region, EnvToken + "=" + s.token, EnvCABundle + "=" + s.caFile, envPrefix + "=" + s.Prefix}
}

// Retrieve implements s3client.Provider.
func (s *Server) Retrieve(context.Context) (s3client.Credentials, error) {
	return s3client.Credentials{AccessKeyID: s.keyID, Secret: []byte(s.secret), SessionToken: s.token, Expires: s.expires}, nil
}

// Config is a client of bucket, with path-style addressing as the program uses it
// for a named endpoint.
func (s *Server) Config(bucket string) s3client.Config {
	return s3client.Config{Endpoint: s.Endpoint, Region: s.Region, Bucket: bucket, PathStyle: true, Credentials: s, RootCAs: s.roots}
}

// Direct changes a Config to reach a plain server on this computer without the front.
func (s *Server) Direct(c *s3client.Config) {
	if s.Front != nil {
		c.Endpoint, c.AllowLoopbackHTTP, c.RootCAs = s.backend, true, nil
	}
}

// Client is New(Config(bucket)), closed at the end of the test.
func (s *Server) Client(t testing.TB, bucket string, change ...func(*s3client.Config)) *s3client.Client {
	t.Helper()
	cfg := s.Config(bucket)
	for _, f := range change {
		f(&cfg)
	}
	c, err := s3client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// Overwrite replaces an object whatever it holds, as whoever controls the bucket
// can; the program has no such request. It returns the status and the error code.
func (s *Server) Overwrite(bucket, key string, body []byte) (int, string, error) {
	st, b, err := s.admin(http.MethodPut, "/"+bucket+"/"+key, "", "s3", nil, body)
	return st, code(b), err
}

// Raw sends a signed request of the test's own making, with headers and a clock
// of its choice, and returns the status, the header and the body.
func (s *Server) Raw(method, path, query string, header map[string]string, body []byte) (int, http.Header, []byte, error) {
	return s.send(method, path, query, "s3", time.Now(), header, body)
}

func (s *Server) admin(method, path, query, service string, header map[string]string, body []byte) (int, []byte, error) {
	st, _, b, err := s.send(method, path, query, service, time.Now(), header, body)
	return st, b, err
}

func (s *Server) send(method, path, query, service string, at time.Time, header map[string]string, body []byte) (int, http.Header, []byte, error) {
	h := sha256.Sum256(body)
	hdr := map[string]string{"x-amz-content-sha256": hex.EncodeToString(h[:])}
	for k, v := range header {
		hdr[k] = v
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil {
		return 0, nil, nil, err
	}
	auth, date, err := sigv4.Sign(sigv4.Request{Method: method, Host: u.Host, Path: path, Query: query, Headers: hdr, PayloadHash: hdr["x-amz-content-sha256"],
		Region: s.Region, Service: service, Time: at, KeyID: s.keyID, Token: s.token}, func(f func([]byte) error) error { return f([]byte(s.secret)) })
	if err != nil {
		return 0, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.Endpoint+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.URL.RawQuery = query
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Amz-Date", date)
	if s.token != "" {
		req.Header.Set("X-Amz-Security-Token", s.token)
	}
	req.Header.Set("Authorization", auth)
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.roots}, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, b, err
}

func code(body []byte) string {
	var e struct{ Code string }
	_ = xml.Unmarshal(body, &e)
	return e.Code
}

// assumeRole asks a server on this computer for a short-lived set, in the way that
// MinIO and LocalStack offer it.
func (s *Server) assumeRole() error {
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "DurationSeconds": {"3600"},
		"RoleArn": {"arn:aws:iam::000000000000:role/spo-test"}, "RoleSessionName": {"spo-test"}}.Encode()
	st, body, err := s.admin(http.MethodPost, "/", "", "sts", map[string]string{"content-type": "application/x-www-form-urlencoded"}, []byte(form))
	if err != nil {
		return err
	}
	var a struct {
		Result struct {
			Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(body, &a); err != nil || st != http.StatusOK || a.Result.Credentials.SessionToken == "" {
		return fmt.Errorf("AssumeRole answers %d %s", st, code(body))
	}
	c := a.Result.Credentials
	s.keyID, s.secret, s.token, s.TokenIsReal = c.AccessKeyId, c.SecretAccessKey, c.SessionToken, true
	return nil
}

func (s *Server) makeBucket(t testing.TB, name string, lock bool) {
	t.Helper()
	var hdr map[string]string
	if lock {
		hdr = map[string]string{"x-amz-bucket-object-lock-enabled": "true"}
	}
	st, body, err := s.admin(http.MethodHead, "/"+name, "", "s3", nil, nil)
	if err == nil && st == http.StatusOK {
		return
	}
	st, body, err = s.admin(http.MethodPut, "/"+name, "", "s3", hdr, nil)
	if err != nil || (st != http.StatusOK && st != http.StatusConflict) {
		t.Fatalf("the test bucket %s is not there and cannot be made: %d %s %v", name, st, code(body), err)
	}
}

// sweep removes what the test left under its prefix.
func (s *Server) sweep(t testing.TB) {
	if s.Front != nil {
		s.Front.Heal()
	}
	c, err := s3client.New(s.Config(s.Bucket))
	if err != nil {
		t.Error(err)
		return
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l, err := c.ListAllNames(ctx, s.Prefix+"/", 100_000)
	if err != nil {
		t.Logf("the objects under %s could not be listed for removal: %v", s.Prefix, err)
		return
	}
	for _, o := range l {
		if _, err := c.Delete(ctx, o.Key); err != nil {
			t.Logf("%s was not removed: %v", o.Key, err)
		}
	}
}

// Front ends TLS before a plain server and passes the bytes on unchanged.
type Front struct {
	addr, to string
	cert     *x509.Certificate
	lose     atomic.Int64
	refuse   atomic.Bool
	mu       sync.Mutex
	open     map[net.Conn]bool
}

func newFront(t testing.TB, to string) *Front {
	t.Helper()
	h := httptest.NewTLSServer(http.NotFoundHandler()) // for its certificate
	cert, crt := h.TLS.Certificates[0], h.Certificate()
	h.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	f := &Front{addr: l.Addr().String(), to: to, cert: crt, open: map[net.Conn]bool{}}
	t.Cleanup(func() { l.Close(); f.cut() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.pass(c)
		}
	}()
	return f
}

func (f *Front) track(c net.Conn, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if on {
		f.open[c] = true
	} else {
		delete(f.open, c)
	}
}

func (f *Front) cut() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.open {
		c.Close()
	}
}

func (f *Front) pass(c net.Conn) {
	f.track(c, true)
	defer func() { f.track(c, false); c.Close() }()
	if f.refuse.Load() {
		return
	}
	b, err := net.Dial("tcp", f.to)
	if err != nil {
		return
	}
	defer b.Close()
	go func() { _, _ = io.Copy(b, c); b.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := b.Read(buf)
		if n > 0 {
			if f.lose.Load() > 0 && f.lose.Add(-1) >= 0 {
				return // the server did what it was asked; the answer is lost
			}
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// LoseAnswers cuts the connection instead of passing on the next n answers, after
// the server has given them.
func (f *Front) LoseAnswers(n int) { f.lose.Store(int64(n)) }

// Unreachable cuts every connection and takes no new one, until Heal.
func (f *Front) Unreachable() { f.refuse.Store(true); f.cut() }

// Heal ends LoseAnswers and Unreachable.
func (f *Front) Heal() { f.lose.Store(0); f.refuse.Store(false) }
