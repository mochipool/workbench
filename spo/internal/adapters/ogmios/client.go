// Package ogmios is an in-process client of Ogmios v6 (https://ogmios.dev):
// JSON-RPC 2.0, one request per HTTPS POST (and a WebSocket to follow the chain),
// with the standard library only. It implements the chain reader ports Ogmios can
// answer truthfully. The endpoint is the operator's: an Ogmios hosted by Demeter, or a self-hosted one. The
// adapter is named for the protocol; Demeter is a preset of the command that
// configures it (ADR 0016 decision 7).
//
// It is the second, independent source of ADR 0006: the reads of the "harmful
// if false" class are cross-checked against it. Ogmios answers from the ledger
// state of the node behind it, so a well-formed answer that lacks what was
// asked for is a statement ("not in the ledger state"), as it is from the node
// itself; every failure, malformed or unrelated answer is Unknown, never None
// (hazard H1).
//
// Before the first read or submission the client asks the endpoint for its
// Shelley genesis and refuses every operation when the network magic is not the
// workspace's (ErrWrongNetwork).
//
// # Not implemented, because Ogmios does not say
//
//   - the retirement of a pool: the stake pool view has no retiring epoch, so
//     PoolState answers PoolStatusUnstated and there is no PoolInfoReader;
//   - the last enacted governance action of a purpose, asset holders,
//     transaction metadata, the time of a pool's last update, the era's name;
//   - a transaction by its id: TxStatus rests on unspent outputs (see there), and
//     its depth on the blocks a wait reads as they arrive, over a WebSocket at the
//     same address (follow.go);
//   - the tally inputs (default vote of each pool): not one query.
//
// # Not confirmed against a live service
//
// No Demeter or other Ogmios was reachable when this was written (issue #42
// tracks the live run). The shapes are those of the published TypeScript schema
// (@cardano-ogmios/schema 6.14.0, compared with 7.0.0); the fixtures in testdata
// are hand-written from it. What stays an assumption is listed in
// docs/development/ogmios-unconfirmed.md.
//
// # Privacy and secrets
//
// Every query tells the endpoint's operator which addresses, pools and DReps
// the workspace is interested in (concern N4). The API key is a Secret record,
// sent as the "dmtr-api-key" header and nowhere else. No redirect is followed:
// Go drops only the standard credential headers on a redirect to another host,
// not this one.
package ogmios

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
)

const (
	defaultTimeout     = 30 * time.Second
	defaultLongTimeout = 120 * time.Second
	defaultMaxBody     = 32 << 20
	bodyPrefixLen      = 120
	// rpcTextLen bounds the text of a JSON-RPC error: a ledger rejection says
	// in its data what is wrong, so it is longer than a body prefix.
	rpcTextLen = 400
	// maxAttempts bounds the retry of idempotent reads after a transport
	// failure, as in the Koios adapter. An HTTP status or a JSON-RPC error is
	// never retried and submission never is.
	maxAttempts = 2
	// keyHeader is the header Demeter reads the API key from.
	keyHeader = "dmtr-api-key"
)

// ErrWrongNetwork: the endpoint serves another network than the workspace's.
var ErrWrongNetwork = errors.New("the Ogmios endpoint serves another network than this workspace")

// Config builds a Client.
type Config struct {
	// URL is the endpoint requests are posted to. It must be https unless the
	// host is loopback, and must carry no credentials, query or fragment.
	URL string
	// Network names the network for Source(), for example "preview".
	Network string
	// NetworkMagic is the magic of the workspace's network. Required: the
	// endpoint's genesis must state the same.
	NetworkMagic uint32
	// Token is the API key, sent as the "dmtr-api-key" header and nowhere
	// else; nil sends none. The Client does not take ownership.
	Token *secret.Buffer
	// HTTPClient is used for requests; nil means a default client. Its
	// redirect policy is replaced (none is followed).
	HTTPClient *http.Client
	// Timeout per request (default 30 s); LongTimeout for UTxO lists,
	// evaluation and submission (default 120 s).
	Timeout     time.Duration
	LongTimeout time.Duration
	// MaxBody is the response size limit in bytes (default 32 MiB).
	MaxBody int64
}

// Client implements the chain reader ports over Ogmios.
type Client struct {
	url     string
	source  chain.Source
	magic   uint32
	token   *secret.Buffer
	hc      *http.Client
	timeout time.Duration
	long    time.Duration
	maxBody int64
	lastID  atomic.Uint64

	// The answer of the network check: made once, by the first operation. A
	// mismatch is remembered too; a failure to ask is not. gate holds one
	// token and guards the three fields: a channel, so that a caller who waits
	// for another's request can still be cancelled.
	gate     chan struct{}
	checked  bool
	checkErr error
	start    time.Time // the system start the genesis states

	followM sync.Mutex          // guards recent, and makes one conversation at a time
	recent  *chain.RecentBlocks // the blocks a wait has read (follow.go)
}

// New validates the configuration and returns a Client. It makes no request.
func New(cfg Config) (*Client, error) {
	u, err := checkURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("ogmios: %w", err)
	}
	if cfg.NetworkMagic == 0 {
		return nil, errors.New("ogmios: the network magic of the workspace is required")
	}
	c := &Client{
		url:     u,
		source:  chain.Source(strings.TrimSpace("ogmios " + cfg.Network)),
		magic:   cfg.NetworkMagic,
		token:   cfg.Token,
		timeout: cfg.Timeout,
		long:    cfg.LongTimeout,
		maxBody: cfg.MaxBody,
		gate:    make(chan struct{}, 1),
	}
	if c.timeout <= 0 {
		c.timeout = defaultTimeout
	}
	if c.long <= 0 {
		c.long = defaultLongTimeout
	}
	if c.maxBody <= 0 {
		c.maxBody = defaultMaxBody
	}
	if cfg.Token != nil {
		if err := cfg.Token.Use(func(b []byte) error { _, err := apiKey(b); return err }); err != nil {
			return nil, fmt.Errorf("ogmios: API key: %w", err)
		}
	}
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.hc = &hc
	return c, nil
}

// Source implements chainport.ChainSource.
func (c *Client) Source() chain.Source { return c.source }

func checkURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("the endpoint is not a valid absolute URL")
	}
	if u.User != nil {
		return "", errors.New("the endpoint URL must not carry credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("the endpoint URL must not carry a query or fragment")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", errors.New("the endpoint URL must be https (http is allowed only for loopback)")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// apiKey trims the key and requires printable ASCII without spaces, which also
// rules out header injection.
func apiKey(tok []byte) (string, error) {
	tok = bytes.Trim(tok, " \t\r\n")
	if len(tok) == 0 {
		return "", errors.New("empty")
	}
	for _, b := range tok {
		if b < 0x21 || b > 0x7e {
			return "", errors.New("contains a character not allowed in a header")
		}
	}
	return string(tok), nil
}

// statusError is an answer that is no JSON-RPC response of Ogmios: a gateway's
// HTTP status.
type statusError struct {
	method string
	status int
	keyed  bool // an API key was sent
	body   string
}

func (e *statusError) Error() string {
	s := fmt.Sprintf("ogmios %s: HTTP %d", e.method, e.status)
	if e.status == http.StatusUnauthorized || e.status == http.StatusForbidden {
		if e.keyed {
			s += " (the endpoint refused the API key)"
		} else {
			s += " (no API key was sent)"
		}
	}
	if e.body != "" {
		s += ": " + e.body
	}
	return s
}

// rpcError is a JSON-RPC error object: Ogmios (or the node behind it) read the
// request and answered with an error.
type rpcError struct {
	method  string
	code    int
	message string
	data    json.RawMessage
}

func (e *rpcError) Error() string {
	s := fmt.Sprintf("ogmios %s: error %d: %s", e.method, e.code, clip([]byte(e.message), rpcTextLen))
	if len(e.data) > 0 && string(e.data) != "null" {
		s += " " + clip(e.data, rpcTextLen)
	}
	return s
}

func clip(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return strings.TrimSpace(textsafe.Text(strings.ToValidUTF8(string(b), "?")))
}

func prefix(b []byte) string { return clip(b, bodyPrefixLen) }

var (
	errTooLarge = errors.New("response exceeds the size limit")
	// errNotSent marks a failure before any byte left.
	errNotSent = errors.New("the request was not sent")
)

// request is the text of one JSON-RPC request, and its id.
func (c *Client) request(method string, params any) (id string, payload []byte, err error) {
	id = "spo-" + strconv.FormatUint(c.lastID.Add(1), 10)
	rq := map[string]any{"jsonrpc": "2.0", "method": method, "id": id}
	if params != nil {
		rq["params"] = params
	}
	if payload, err = json.Marshal(rq); err != nil {
		return "", nil, fmt.Errorf("ogmios %s: %w: %v", method, errNotSent, err)
	}
	return id, payload, nil
}

// authorize puts the API key in a request's headers.
func (c *Client) authorize(h http.Header) error {
	if c.token == nil {
		return nil
	}
	if err := c.token.Use(func(b []byte) error {
		v, err := apiKey(b)
		if err == nil {
			h.Set(keyHeader, v)
		}
		return err
	}); err != nil {
		return fmt.Errorf("%w: the API key is unusable", errNotSent)
	}
	return nil
}

// redact takes the API key out of what a server sent: a hostile or buggy one could
// echo the header, and bodies reach error text.
func (c *Client) redact(data []byte) []byte {
	if c.token != nil {
		_ = c.token.Use(func(tok []byte) error {
			if t := bytes.Trim(tok, " \t\r\n"); len(t) > 0 {
				data = bytes.ReplaceAll(data, t, []byte("[redacted]"))
			}
			return nil
		})
	}
	return data
}

type callOpts struct{ long, retry bool }

// call makes one JSON-RPC call and returns the raw result. The error never
// contains the API key. A JSON-RPC error is an *rpcError, another HTTP answer a
// *statusError.
func (c *Client) call(ctx context.Context, method string, params any, o callOpts) (json.RawMessage, error) {
	id, payload, err := c.request(method, params)
	if err != nil {
		return nil, err
	}
	timeout, attempts := c.timeout, 1
	if o.long {
		timeout = c.long
	}
	if o.retry {
		attempts = maxAttempts
	}
	var (
		status int
		body   []byte
	)
	for i := 0; ; i++ {
		if cerr := ctx.Err(); cerr != nil {
			if i == 0 {
				return nil, fmt.Errorf("ogmios %s: %w: %w", method, errNotSent, cerr)
			}
			return nil, fmt.Errorf("ogmios %s: %w", method, cerr)
		}
		rctx, cancel := context.WithTimeout(ctx, timeout)
		status, body, err = c.post(rctx, payload)
		cancel()
		if err == nil {
			break
		}
		if i+1 >= attempts || errors.Is(err, errTooLarge) || errors.Is(err, errNotSent) || ctx.Err() != nil {
			return nil, fmt.Errorf("ogmios %s: %w", method, err)
		}
	}
	return c.decodeResponse(method, id, status, body)
}

func (c *Client) post(ctx context.Context, payload []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, errNotSent
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	// A cached answer is stale evidence (SPO-Xconfirm-IF-003).
	req.Header.Set("Cache-Control", "no-cache")
	if err := c.authorize(req.Header); err != nil {
		return 0, nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > c.maxBody {
		return 0, nil, fmt.Errorf("%w (%d bytes)", errTooLarge, c.maxBody)
	}
	return resp.StatusCode, c.redact(data), nil
}

// decodeResponse reads the JSON-RPC envelope. A response must say which request
// it answers, by the id or the method, and must agree in each it states; it
// carries a result or an error, not both. A result counts only with HTTP 200. An
// error object counts with any status: Ogmios answers errors with HTTP 400.
func (c *Client) decodeResponse(method, id string, status int, body []byte) (json.RawMessage, error) {
	var env struct {
		Version string          `json:"jsonrpc"`
		Method  *string         `json:"method"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	bad := func(why string) (json.RawMessage, error) {
		if status != http.StatusOK {
			return nil, &statusError{method: method, status: status, keyed: c.token != nil, body: prefix(body)}
		}
		return nil, fmt.Errorf("ogmios %s: the answer is not a JSON-RPC response: %s", method, why)
	}
	if err := unmarshal(body, &env); err != nil {
		return bad(prefix([]byte(err.Error())))
	}
	if env.Version != "2.0" {
		return bad("jsonrpc is not 2.0")
	}
	haveID := len(env.ID) > 0 && string(env.ID) != "null"
	switch {
	case haveID && string(env.ID) != strconv.Quote(id):
		return bad("it answers another request id")
	case env.Method != nil && *env.Method != method:
		return bad("it answers another method")
	case !haveID && env.Method == nil:
		return bad("it says neither which request nor which method it answers")
	}
	haveErr := len(env.Error) > 0 && string(env.Error) != "null"
	switch {
	case haveErr && len(env.Result) > 0 && string(env.Result) != "null":
		return bad("it has both a result and an error")
	case haveErr:
		var e struct {
			Code    *int            `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		}
		if err := unmarshal(env.Error, &e); err != nil || e.Code == nil {
			return bad("its error has no code")
		}
		return nil, &rpcError{method: method, code: *e.Code, message: e.Message, data: e.Data}
	case status != http.StatusOK:
		return bad("")
	case len(env.Result) == 0:
		return bad("it has neither a result nor an error")
	}
	return env.Result, nil
}

// query is a checked read: it makes sure of the network, calls, and decodes the
// result into out.
func (c *Client) query(ctx context.Context, method string, params, out any, long bool) error {
	if _, err := c.checkNetwork(ctx); err != nil {
		return err
	}
	return c.queryUnchecked(ctx, method, params, out, long)
}

func (c *Client) queryUnchecked(ctx context.Context, method string, params, out any, long bool) error {
	raw, err := c.call(ctx, method, params, callOpts{long: long, retry: true})
	if err != nil {
		return err
	}
	if err := unmarshal(raw, out); err != nil {
		return fmt.Errorf("ogmios %s: the result does not have the documented shape: %s", method, prefix([]byte(err.Error())))
	}
	return nil
}

// checkNetwork compares the magic of the endpoint's Shelley genesis with the
// workspace's, once, and returns the system start that genesis states.
func (c *Client) checkNetwork(ctx context.Context) (time.Time, error) {
	select {
	case c.gate <- struct{}{}:
	case <-ctx.Done():
		return time.Time{}, fmt.Errorf("which network the endpoint serves is unknown: %w", ctx.Err())
	}
	defer func() { <-c.gate }()
	if c.checked {
		return c.start, c.checkErr
	}
	const method = "queryNetwork/genesisConfiguration"
	var g struct {
		Era   string   `json:"era"`
		Magic *uintVal `json:"networkMagic"`
		Start string   `json:"startTime"`
	}
	if err := c.queryUnchecked(ctx, method, map[string]any{"era": "shelley"}, &g, false); err != nil {
		return time.Time{}, fmt.Errorf("which network the endpoint serves is unknown: %w", err)
	}
	if g.Era != "shelley" || g.Magic == nil {
		return time.Time{}, fmt.Errorf("which network the endpoint serves is unknown: ogmios %s: the answer is no Shelley genesis with a networkMagic", method)
	}
	start, err := time.Parse(time.RFC3339, g.Start)
	if err != nil {
		return time.Time{}, fmt.Errorf("ogmios %s: startTime is not a UTC time: %s", method, prefix([]byte(g.Start)))
	}
	c.checked, c.start = true, start
	if uint64(*g.Magic) != uint64(c.magic) {
		c.checkErr = fmt.Errorf("%w: its network magic is %d, the workspace's is %d", ErrWrongNetwork, uint64(*g.Magic), c.magic)
	}
	return c.start, c.checkErr
}

// unknown makes the Unknown reading of a failed operation, and passes a
// cancellation of the caller on as the error.
func unknown[T any](ctx context.Context, err error) (chain.Reading[T], error) {
	if ctx.Err() != nil {
		return chain.Unknown[T]("cancelled"), ctx.Err()
	}
	return chain.Unknown[T](err.Error()), nil
}
