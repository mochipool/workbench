// Package tickerlist asks a ticker-protection service, the one the operator
// named, whether a pool ticker is free. The service is a third party and its
// answer is hostile input: GET only, a short time limit, a small size limit, no
// redirect to another host, and a strict reading of one of two forms. It is sent
// the ticker and nothing else.
//
// The answer of a service is one of:
//   - the text OK: free (the contract upstream's scripts rely on);
//   - {"ticker":"<asked>","pool":null} or {"ticker":"<asked>","pool":"pool1..."};
//   - any other single line of text: not confirmed free, with the line.
package tickerlist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/platform/strictjson"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// Limits.
const (
	// Timeout is the time of one question, redirects included.
	Timeout = 10 * time.Second
	// MaxBody is the most bytes read.
	MaxBody = 4096
	// MaxLine is the longest line of text that is repeated to the operator.
	MaxLine = 200
	// MaxRedirects is the longest redirect chain followed.
	MaxRedirects = 3
	// maxTicker bounds what is sent; a ticker has 3 to 5 characters.
	maxTicker = 32
	// UserAgent is sent on every request.
	UserAgent = "spo"
)

// ErrAnswer: the service answered something that is none of the forms.
var ErrAnswer = errors.New("the answer is not one spo understands")

// Config builds a Client.
type Config struct {
	// URL is asked with ?ticker=... added to the query it has. https, or http to
	// this computer; no credentials, no fragment.
	URL string
	// HTTPClient is used for requests; nil means a default client. Its redirect
	// policy is replaced.
	HTTPClient *http.Client
	// Timeout overrides the time limit; zero keeps it.
	Timeout time.Duration
}

// Client implements chainport.TickerProtectionChecker.
type Client struct {
	url     *url.URL
	hc      *http.Client
	timeout time.Duration
}

var _ chainport.TickerProtectionChecker = (*Client)(nil)

// New validates the configuration.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("tickerlist: the URL is not a valid absolute URL")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, errors.New("tickerlist: the URL must carry no credentials and no fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !endpoint.PlainHTTP(cfg.URL)) {
		return nil, errors.New("tickerlist: only https URLs are used (http only to this computer)")
	}
	c := &Client{url: u, timeout: cfg.Timeout}
	if c.timeout <= 0 {
		c.timeout = Timeout
	}
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.Jar = nil
	// The host the operator chose is the only one that learns the ticker.
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > MaxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != u.Scheme || req.URL.Host != u.Host {
			return errors.New("redirect to another host refused")
		}
		return nil
	}
	c.hc = &hc
	return c, nil
}

// Service implements chainport.TickerProtectionChecker: the host.
func (c *Client) Service() string { return c.url.Host }

// CheckTicker implements chainport.TickerProtectionChecker.
//
// spec: SPO-Xhosts-IF-542, SPO-Xhosts-SEC-543, SPO-05c-SEC-002
func (c *Client) CheckTicker(ctx context.Context, ticker string) (chainport.TickerAnswer, error) {
	var none chainport.TickerAnswer
	if ticker == "" || len(ticker) > maxTicker {
		return none, errors.New("not a ticker that can be asked about")
	}
	u := *c.url
	q := u.Query()
	q.Set("ticker", ticker)
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return none, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL may hold what the operator put in its query
		}
		// Bytes of the server may be inside the error.
		return none, fmt.Errorf("%s is not reachable: %s", c.url.Host, strconv.Quote(clip(err.Error())))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("%s answered HTTP %d", c.url.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return none, fmt.Errorf("%s: the answer could not be read", c.url.Host)
	}
	if len(body) > MaxBody {
		return none, fmt.Errorf("%w: it is larger than %d bytes", ErrAnswer, MaxBody)
	}
	return parse(body, ticker)
}

func clip(s string) string {
	if len(s) > MaxLine {
		return strings.ToValidUTF8(s[:MaxLine], "") + "..."
	}
	return s
}

func parse(body []byte, ticker string) (chainport.TickerAnswer, error) {
	var none chainport.TickerAnswer
	text := bytes.TrimSpace(body)
	switch {
	case len(text) == 0:
		return none, fmt.Errorf("%w: it is empty", ErrAnswer)
	case string(text) == "OK":
		return none, nil
	case text[0] == '{':
		var a struct {
			Ticker string          `json:"ticker"`
			Pool   json.RawMessage `json:"pool"`
		}
		if err := strictjson.Unmarshal(text, &a); err != nil || a.Ticker != ticker || a.Pool == nil {
			return none, fmt.Errorf("%w: it is not {\"ticker\":...,\"pool\":...} for the ticker asked", ErrAnswer)
		}
		if string(a.Pool) == "null" {
			return none, nil
		}
		var id string
		if err := json.Unmarshal(a.Pool, &id); err != nil {
			return none, fmt.Errorf("%w: pool is not a pool id", ErrAnswer)
		}
		p, err := chain.ParsePoolBech32(id)
		if err != nil {
			return none, fmt.Errorf("%w: pool is not a pool id", ErrAnswer)
		}
		return chainport.TickerAnswer{Reserved: true, Pool: p.Bech32()}, nil
	// A page (a login wall, a wrong URL) is not an answer about a ticker.
	case text[0] == '<' || text[0] == '[' || len(text) > MaxLine || !utf8.Valid(text) || bytes.ContainsAny(text, "\r\n\x00"):
		return none, ErrAnswer
	}
	return chainport.TickerAnswer{Reserved: true, Said: string(text)}, nil
}
