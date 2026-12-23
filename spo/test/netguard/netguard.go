// Package netguard keeps a test process off the network: an attempt to reach a
// host that is not this computer fails, is printed with the host, and fails the
// package's tests, whatever the test made of the error.
//
// It is put in place by TestMain (Run) and changes no code of the program under
// test. It catches, in this process:
//
//   - a host name looked up with net.DefaultResolver, which every dialer of the
//     program uses;
//   - a request sent through the proxy of the environment, which covers the child
//     processes a test starts (curl of the upstream scripts, the re-run test
//     binary) as far as they honour the proxy variables;
//   - an IP address dialed by http.DefaultTransport.
//
// Names reserved never to resolve (.invalid, .example, .test) stay ordinary
// lookup failures: tests use them to mean an unreachable host.
package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// LiveVariables name the environment variables with which an operator of the
// test suite asks for the real services; with one of them set nothing is guarded.
var LiveVariables = []string{"SPO_PARITY_NETWORK", "SPO_PARITY_RECORD_AIRGAP"}

// EndpointVariables name the variables in which an operator gives the address of
// one real service for an opt-in test. The host of that address, and no other,
// is let through the guard; everything else stays refused. For SPO_TEST_S3_ENDPOINT
// the names under the host are let through too: a bucket may be one.
var EndpointVariables = []string{"SPO_TEST_VAULT_ADDR", "SPO_TEST_KMS_ENDPOINT", "SPO_TEST_STS_ENDPOINT", "SPO_TEST_OGMIOS_URL", s3Endpoint}

const s3Endpoint = "SPO_TEST_S3_ENDPOINT"

func hostIn(variable string) string {
	u, err := url.Parse(os.Getenv(variable))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// configured reports that host is the host of an address in EndpointVariables.
func configured(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, v := range EndpointVariables {
		h := hostIn(v)
		if h != "" && (h == host || v == s3Endpoint && net.ParseIP(h) == nil && strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}

var (
	mu       sync.Mutex
	attempts []string
)

// ErrNetwork is what an attempt to leave this computer fails with.
var ErrNetwork = errors.New("netguard: a test must not reach the network; use a stand-in")

func record(what string) {
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(attempts, what) {
		attempts = append(attempts, what)
		fmt.Fprintln(os.Stderr, "netguard: a test tried to reach "+what)
	}
}

// Attempts lists what was refused so far.
func Attempts() []string {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(attempts)
}

// Local reports that host is this computer, or a name that can reach nothing.
func Local(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if host == "" || host == "localhost" {
		return true
	}
	for _, s := range []string{".localhost", ".invalid", ".example", ".test"} {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Run is the body of a TestMain: it guards the process, runs the tests and
// returns the exit code, which is not 0 when anything tried to leave.
func Run(m *testing.M) int {
	for _, v := range LiveVariables {
		if os.Getenv(v) != "" {
			return m.Run()
		}
	}
	if err := Install(); err != nil {
		fmt.Fprintln(os.Stderr, "netguard:", err)
		return 2
	}
	code := m.Run()
	if a := Attempts(); len(a) != 0 {
		fmt.Fprintf(os.Stderr, "FAIL netguard: %d attempt(s) to reach the network: %s\n", len(a), strings.Join(a, ", "))
		if code == 0 {
			code = 1
		}
	}
	return code
}

// Install guards this process for its lifetime.
func Install() error {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, server string) (net.Conn, error) {
		return &dnsConn{ctx: ctx, server: server}, nil
	}}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		dial := (&net.Dialer{Timeout: 30 * time.Second}).DialContext
		t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err == nil && !Local(host) && !configured(host) {
				record(address)
				return nil, ErrNetwork
			}
			return dial(ctx, network, address)
		}
	}
	return proxy()
}

// proxy starts a proxy on loopback that refuses everything and names it in the
// proxy variables. Loopback hosts are not sent to a proxy.
func proxy() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Hostname()
		if r.Method == http.MethodConnect {
			host, _, _ = net.SplitHostPort(r.Host)
		}
		if !Local(host) {
			record(host)
		}
		http.Error(w, ErrNetwork.Error(), http.StatusForbidden)
	})}
	go srv.Serve(l)
	self := "http://" + l.Addr().String()
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		os.Setenv(v, self)
	}
	direct := "localhost,127.0.0.1,::1"
	if h := hostIn(s3Endpoint); h != "" { // the S3 client honours the proxy variables
		direct += "," + h
	}
	for _, v := range []string{"NO_PROXY", "no_proxy"} {
		os.Setenv(v, direct)
	}
	return nil
}

// dnsConn stands where the resolver would reach a name server: it reads the name
// asked for, records it and fails, except for the host of a configured endpoint,
// which it asks the name server for over TCP (the framing is the same).
type dnsConn struct {
	ctx    context.Context
	server string
	real   net.Conn
}

func (c *dnsConn) Write(b []byte) (int, error) {
	// the Go resolver frames a query with its length on a conn that is not a
	// PacketConn; the header is 12 bytes, then the labels of the name
	if len(b) > 14 && int(binary.BigEndian.Uint16(b)) == len(b)-2 {
		var labels []string
		for q := b[14:]; len(q) > 0 && q[0] > 0 && int(q[0]) < len(q); q = q[1+int(q[0]):] {
			labels = append(labels, string(q[1:1+int(q[0])]))
		}
		name := strings.Join(labels, ".")
		if configured(name) {
			if c.real == nil {
				conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(c.ctx, "tcp", c.server)
				if err != nil {
					return 0, err
				}
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				c.real = conn
			}
			return c.real.Write(b)
		}
		if !Local(name) {
			record(name)
		}
	}
	return 0, ErrNetwork
}

func (c *dnsConn) Read(b []byte) (int, error) {
	if c.real != nil {
		return c.real.Read(b)
	}
	return 0, ErrNetwork
}

func (c *dnsConn) Close() error {
	if c.real != nil {
		return c.real.Close()
	}
	return nil
}
func (*dnsConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*dnsConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*dnsConn) SetDeadline(time.Time) error      { return nil }
func (*dnsConn) SetReadDeadline(time.Time) error  { return nil }
func (*dnsConn) SetWriteDeadline(time.Time) error { return nil }
