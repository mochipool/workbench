// Package httpfetch downloads the published pool metadata and anchor documents
// with the standard library only. It talks to servers the operator does not
// run, at URLs the chain chose, so it is narrow on purpose: HTTPS only (plain
// HTTP to the loopback only for a Fetcher built with OperatorHost), GET, no
// credentials, no cookies, a short redirect chain that stays on HTTPS, a dialer
// that reaches public addresses only (any address for a Fetcher built with
// OperatorHost), a total time limit, a size limit on what it reads, no text of
// an answer that is not 200 in an error, and a fixed generic User-Agent that
// names no version, host or user.
package httpfetch

import (
	"github.com/mochipool/workbench/spo/internal/ports/chainport"

	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Limits of a fetch.
const (
	// UserAgent is sent on every request.
	UserAgent = "spo"
	// MaxRedirects is the longest redirect chain followed.
	MaxRedirects = 3
	// Timeout is the total time of one fetch, redirects included.
	Timeout = 20 * time.Second
)

// Refusals.
var (
	// ErrScheme: the URL is not https (or, for a Fetcher with OperatorHost,
	// http to the loopback).
	ErrScheme = errors.New("only https URLs are fetched")
	// ErrCredentials: the URL carries a user name or password.
	ErrCredentials = errors.New("the URL carries credentials; none are sent")
	// ErrTooLarge: the response is longer than the limit.
	ErrTooLarge = errors.New("the response is larger than the limit")
	// ErrRedirect: the redirect chain is too long or leaves https.
	ErrRedirect = errors.New("redirect refused")
	// ErrLocalAddress: the host of a URL the chain chose is, or resolves to, an
	// address of this machine or of a private network.
	ErrLocalAddress = errors.New("a URL the chain names is fetched only from a public address")
)

// Fetcher implements chainport.MetadataFetcher.
type Fetcher struct {
	// Limit is the most bytes accepted. A longer answer is an error, never a
	// silently cut document that would hash differently.
	Limit int64
	// TLS replaces the TLS configuration of the transport; tests use it to trust
	// a local certificate. Nil means the system's roots. There is no proxy.
	TLS *tls.Config
	// OperatorHost says that the URLs are ones the operator configured (the IPFS
	// gateway of config.toml), not ones the chain or a provider chose: plain http is
	// allowed on the first hop to localhost or a loopback address, and the dialer
	// connects to any address, a local IPFS node or one on the operator's own
	// network included. It is off by default: a URL the chain chose must not
	// reach the services of the operator's own machine or network
	// (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996). A test that serves on the
	// loopback sets it.
	OperatorHost bool
}

var _ chainport.MetadataFetcher = Fetcher{}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// check refuses a URL that is not https; plain http only on the first hop to the
// loopback, and only when the Fetcher allows it.
//
// spec: SPO-Xhosts-SEC-994
func (f Fetcher) check(u *url.URL, first bool) error {
	if u.User != nil {
		return ErrCredentials
	}
	ok := false
	switch u.Scheme {
	case "https":
		ok = true
	case "http":
		ok = f.OperatorHost && first && loopback(u.Hostname())
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrScheme, u.Scheme+"://"+u.Host)
	}
	if u.Hostname() == "" {
		return errors.New("the URL has no host")
	}
	return nil
}

// The address ranges that are not on the public internet, beyond those the
// standard library names.
var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")     // "this network": 0.0.0.0 reaches this machine
	sharedCGNAT = netip.MustParsePrefix("100.64.0.0/10") // carrier-grade NAT, the tailnet's addresses
	siteLocal   = netip.MustParsePrefix("fec0::/10")     // the deprecated private range of IPv6
	broadcast   = netip.MustParseAddr("255.255.255.255") // limited broadcast
)

// localKind says what kind of local or private address a is, or "" for a public
// one. An IPv4 address written in IPv6 form (::ffff:a.b.c.d) is judged as the
// IPv4 address.
//
// spec: SPO-Xhosts-SEC-996
func localKind(a netip.Addr) string {
	a = a.WithZone("").Unmap()
	switch {
	case !a.IsValid():
		return "an address that cannot be read"
	case a.IsLoopback():
		return "a loopback address"
	case a.IsUnspecified() || thisNetwork.Contains(a):
		return "an unspecified address"
	case a.IsPrivate() && a.Is4():
		return "a private address"
	case a.IsPrivate():
		return "a unique-local address"
	case siteLocal.Contains(a):
		return "a site-local address"
	case a.IsLinkLocalUnicast():
		return "a link-local address"
	case a.IsMulticast():
		return "a multicast address"
	case a == broadcast:
		return "a broadcast address"
	case sharedCGNAT.Contains(a):
		return "a shared address (100.64.0.0/10)"
	}
	return ""
}

// refusedAddress is the error of the dialer's control: the address it was about
// to connect to, after any name was resolved, and its kind.
type refusedAddress struct {
	ip   netip.Addr
	kind string
}

func (e *refusedAddress) Error() string { return e.ip.String() + " is " + e.kind }

// judge says why the dialer must not connect to an address, or "" to let it.
type judge func(netip.AddrPort) string

// publicOnly is the judge of a URL the chain chose.
func publicOnly(ap netip.AddrPort) string { return localKind(ap.Addr()) }

// transport is the transport of one fetch: no proxy, no reuse of a connection,
// and for a URL the chain chose a dialer that reaches public addresses only.
func (f Fetcher) transport() *http.Transport {
	if f.OperatorHost {
		return newTransport(f.TLS, nil)
	}
	return newTransport(f.TLS, publicOnly)
}

// newTransport builds a transport whose dialer asks j about every address it
// tries, after the name is resolved, so a redirect or a name that resolves to a
// refused address is refused as well as an address literal. Nil j lets every
// address through.
func newTransport(tlsc *tls.Config, j judge) *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if j != nil {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return &refusedAddress{kind: "an address that cannot be read"}
			}
			if k := j(ap); k != "" {
				return &refusedAddress{ip: ap.Addr(), kind: k}
			}
			return nil
		}
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		var r *refusedAddress
		if errors.As(err, &r) {
			host, _, _ := net.SplitHostPort(addr)
			said := fmt.Sprintf("%q resolves to %s, %s", host, r.ip, r.kind)
			if a, perr := netip.ParseAddr(host); perr == nil && a.WithZone("").Unmap() == r.ip.WithZone("").Unmap() {
				said = fmt.Sprintf("%q is %s", host, r.kind)
			}
			return nil, fmt.Errorf("%w: %s; nothing was sent to it", ErrLocalAddress, said)
		}
		return c, err
	}
	return &http.Transport{Proxy: nil, DialContext: dial, TLSClientConfig: tlsc, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
}

// Fetch downloads the document at rawURL.
func (f Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	return f.fetch(ctx, rawURL, f.transport())
}

// fetch is Fetch over the transport given; Fetch always gives the one its
// Fetcher calls for.
func (f Fetcher) fetch(ctx context.Context, rawURL string, tr http.RoundTripper) ([]byte, error) {
	if f.Limit <= 0 {
		return nil, errors.New("httpfetch: no size limit is set")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("the URL is not valid: %w", errors.Unwrap(err))
	}
	if err := f.check(u, true); err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   Timeout,
		Jar:       nil, // no cookies
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("%w: more than %d redirects", ErrRedirect, MaxRedirects)
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("%w: to %s", ErrRedirect, req.URL.Scheme+"://"+req.URL.Host)
			}
			return f.check(req.URL, false)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is already known to the caller
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Only the status code: the body of the answer, and the reason phrase the
		// server chose, are never quoted, so a fetch at a URL the chain chose
		// cannot carry an answer of a private service to the terminal
		// (SPO-Xhosts-SEC-995).
		return nil, errors.New(strings.TrimSpace(fmt.Sprintf("the server answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.Limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > f.Limit {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, f.Limit)
	}
	return body, nil
}
