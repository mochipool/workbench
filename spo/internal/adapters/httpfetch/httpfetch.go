// Package httpfetch downloads the published pool metadata and anchor documents
// with the standard library only. It talks to servers the operator does not
// run, at URLs the chain chose, so it is narrow on purpose: HTTPS only (plain
// HTTP to the loopback only for a Fetcher built with LoopbackHTTP), GET, no
// credentials, no cookies, a short redirect chain that stays on HTTPS, a total
// time limit, a size limit on what it reads, no text of an answer that is not
// 200 in an error, and a fixed generic User-Agent that names no version, host
// or user.
package httpfetch

import (
	"github.com/mochipool/workbench/spo/internal/ports/chainport"

	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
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
	// ErrScheme: the URL is not https (or, for a Fetcher with LoopbackHTTP,
	// http to the loopback).
	ErrScheme = errors.New("only https URLs are fetched")
	// ErrCredentials: the URL carries a user name or password.
	ErrCredentials = errors.New("the URL carries credentials; none are sent")
	// ErrTooLarge: the response is longer than the limit.
	ErrTooLarge = errors.New("the response is larger than the limit")
	// ErrRedirect: the redirect chain is too long or leaves https.
	ErrRedirect = errors.New("redirect refused")
)

// Fetcher implements chainport.MetadataFetcher.
type Fetcher struct {
	// Limit is the most bytes accepted. A longer answer is an error, never a
	// silently cut document that would hash differently.
	Limit int64
	// Transport replaces the default transport; tests use it to trust a
	// local certificate. Nil means a plain transport with no proxy.
	Transport http.RoundTripper
	// LoopbackHTTP allows plain http on the first hop to localhost or a loopback
	// address. It is off by default: a URL that the chain or a provider chose
	// must not reach the services of the operator's own machine
	// (SPO-Xhosts-SEC-994). Only a URL the operator typed (the IPFS gateway of
	// spo.toml) and tests set it.
	LoopbackHTTP bool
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
		ok = f.LoopbackHTTP && first && loopback(u.Hostname())
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrScheme, u.Scheme+"://"+u.Host)
	}
	if u.Hostname() == "" {
		return errors.New("the URL has no host")
	}
	return nil
}

// Fetch downloads the document at rawURL.
func (f Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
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
	tr := f.Transport
	if tr == nil {
		tr = &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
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
