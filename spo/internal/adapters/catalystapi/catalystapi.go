// Package catalystapi reads the Catalyst API that upstream 09a `query` asks
// (GET <root>/registration/voter/0x<voting key>?with_delegators=true and
// GET <root>/registration/delegations/0x<stake key>), with the standard
// library only. It implements catalystport.CatalystReader.
//
// The service is a third party and its answer is hostile input: one request has
// a time limit, a redirect is not followed, at most MaxBody bytes are read, an
// object with a key twice or bytes after the value are refused, every field
// that is read has its type and range checked, and no text that a terminal
// could act on is passed on. Fields this program does not read are ignored.
//
// NOT VERIFIED against the real service: built from upstream's requests and the
// fields it reads, and tested against a stand-in.
package catalystapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/platform/strictjson"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"
)

// Limits.
const (
	// Timeout is the time of one request (SPO-09a-EXT-006: 10 seconds).
	Timeout = 10 * time.Second
	// Attempts is how often a request that did not reach the service is made
	// (SPO-09a-EXT-006).
	Attempts = 5
	// MaxBody is the most bytes of an answer.
	MaxBody = 1 << 20
	// MaxDelegations is the most voting keys of one stake key that are read.
	MaxDelegations = 1000

	maxText = 200
)

// Config builds a Client.
type Config struct {
	// BaseURL is the API root, for example https://host/api/v1: https, or http
	// to this computer, with no credentials, query or fragment.
	BaseURL string
	// HTTPClient is used for requests; nil means a default client. Its redirect
	// policy is replaced.
	HTTPClient *http.Client
	// Timeout overrides the limit of one request; zero keeps it.
	Timeout time.Duration
}

// Client implements catalystport.CatalystReader.
type Client struct {
	root    string
	hc      *http.Client
	timeout time.Duration
}

var _ catalystport.CatalystReader = (*Client)(nil)

// New validates the configuration.
func New(cfg Config) (*Client, error) {
	root := strings.TrimRight(cfg.BaseURL, "/") // SPO-Cconf-INV-007
	u, err := url.Parse(root)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(root, "?#") {
		return nil, errors.New("catalyst: the URL is not a plain API root such as https://host/api/v1")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && endpoint.PlainHTTP(root)) {
		return nil, errors.New("catalyst: the URL must be https (http only to this computer)")
	}
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &Client{root: root, hc: &hc, timeout: cfg.Timeout}
	if c.timeout <= 0 {
		c.timeout = Timeout
	}
	return c, nil
}

// Service implements catalystport.CatalystReader.
func (c *Client) Service() string { return c.root }

// get returns the body of a 200 answer, checked as one JSON value.
func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	var err error
	for i := 0; i < Attempts; i++ {
		var body []byte
		var again bool
		if body, again, err = c.once(ctx, path); !again || ctx.Err() != nil {
			return body, err
		}
	}
	return nil, fmt.Errorf("the Catalyst service is not reachable after %d attempts: %w", Attempts, err)
}

// once makes one request; again is true when the service was not heard.
func (c *Client) once(ctx context.Context, path string) (body []byte, again bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.root+path, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "spo")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, catalystport.ErrCatalystNoData
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("%w: HTTP %d (a redirect is not followed)", catalystport.ErrCatalystAnswer, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, true, err
	}
	if len(b) > MaxBody {
		return nil, false, fmt.Errorf("%w: larger than %d bytes", catalystport.ErrCatalystAnswer, MaxBody)
	}
	if err := strictjson.Check(b); err != nil {
		return nil, false, fmt.Errorf("%w: not one JSON value with each key once", catalystport.ErrCatalystAnswer)
	}
	return b, false, nil
}

func bad(what string) error { return fmt.Errorf("%w: %s", catalystport.ErrCatalystAnswer, what) }

type snapshot struct {
	AsAt        *string `json:"as_at"`
	LastUpdated *string `json:"last_updated"`
	Final       *bool   `json:"final"`
}

func (s snapshot) read() (out catalystport.CatalystSnapshot, err error) {
	if s.LastUpdated == nil || s.Final == nil {
		return out, bad("no last_updated or final")
	}
	if out.LastUpdated, err = time.Parse(time.RFC3339Nano, *s.LastUpdated); err != nil {
		return out, bad("last_updated is not a time")
	}
	if s.AsAt != nil {
		if out.AsAt, err = time.Parse(time.RFC3339Nano, *s.AsAt); err != nil {
			return out, bad("as_at is not a time")
		}
	}
	out.Final = *s.Final
	return out, nil
}

// object decodes an object whose keys are matched exactly: encoding/json alone
// would also take "Voting_Power" for voting_power.
func object(b []byte, v any, names ...string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return bad("not an object")
	}
	kept := map[string]json.RawMessage{}
	for _, n := range names {
		if x, ok := m[n]; ok {
			kept[n] = x
		}
	}
	k, err := json.Marshal(kept)
	if err != nil {
		return bad("not an object")
	}
	if err := json.Unmarshal(k, v); err != nil {
		return bad("a field has the wrong type")
	}
	return nil
}

func key(s string) (k [32]byte, err error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(raw) != len(k) {
		return k, bad("a key is not 32 bytes of hex")
	}
	copy(k[:], raw)
	return k, nil
}

func text(p *string) (string, error) {
	if p == nil {
		return "", nil
	}
	if len(*p) > maxText || !textsafe.Plain(*p) {
		return "", bad("a text is too long or is not plain")
	}
	return *p, nil
}

// CatalystVoter implements catalystport.CatalystReader.
//
// spec: SPO-09a-EXT-006, SPO-Xcatalyst-SEC-564, SPO-Xcatalyst-SEC-565
func (c *Client) CatalystVoter(ctx context.Context, votingKey [32]byte) (out catalystport.CatalystVoter, err error) {
	b, err := c.get(ctx, "/registration/voter/0x"+hex.EncodeToString(votingKey[:])+"?with_delegators=true")
	if err != nil {
		return out, err
	}
	var top struct {
		snapshot
		VoterInfo json.RawMessage `json:"voter_info"`
	}
	if err := object(b, &top, "voter_info", "as_at", "last_updated", "final"); err != nil {
		return out, err
	}
	if len(top.VoterInfo) == 0 || string(top.VoterInfo) == "null" {
		return out, catalystport.ErrCatalystNoData
	}
	var info struct {
		VotingPower *uint64   `json:"voting_power"`
		Group       *string   `json:"voting_group"`
		Delegators  *[]string `json:"delegator_addresses"`
	}
	if err := object(top.VoterInfo, &info, "voting_power", "voting_group", "delegator_addresses"); err != nil {
		return out, err
	}
	if info.VotingPower == nil || info.Delegators == nil {
		return out, bad("voter_info has no voting_power or delegator_addresses")
	}
	if out.CatalystSnapshot, err = top.read(); err != nil {
		return out, err
	}
	out.VotingPower = *info.VotingPower
	if out.Group, err = text(info.Group); err != nil {
		return catalystport.CatalystVoter{}, err
	}
	for _, s := range *info.Delegators {
		k, err := key(s)
		if err != nil {
			return catalystport.CatalystVoter{}, err
		}
		out.Delegators = append(out.Delegators, k)
	}
	return out, nil
}

// CatalystStake implements catalystport.CatalystReader.
//
// spec: SPO-09a-OUT-008, SPO-Xcatalyst-SEC-564, SPO-Xcatalyst-SEC-565
func (c *Client) CatalystStake(ctx context.Context, stakeKey [32]byte) (out catalystport.CatalystStake, err error) {
	b, err := c.get(ctx, "/registration/delegations/0x"+hex.EncodeToString(stakeKey[:]))
	if err != nil {
		return out, err
	}
	var top struct {
		snapshot
		RewardAddress *string            `json:"reward_address"`
		RawPower      *uint64            `json:"raw_power"`
		Delegations   *[]json.RawMessage `json:"delegations"`
	}
	if err := object(b, &top, "reward_address", "raw_power", "delegations", "as_at", "last_updated", "final"); err != nil {
		return out, err
	}
	if top.RewardAddress == nil || *top.RewardAddress == "" {
		return out, catalystport.ErrCatalystNoData
	}
	if top.RawPower == nil {
		return out, bad("no raw_power")
	}
	if out.CatalystSnapshot, err = top.read(); err != nil {
		return out, err
	}
	if out.RewardAddress, err = text(top.RewardAddress); err != nil {
		return catalystport.CatalystStake{}, err
	}
	out.RawPower = *top.RawPower
	if top.Delegations == nil {
		return out, nil
	}
	if len(*top.Delegations) > MaxDelegations {
		return catalystport.CatalystStake{}, bad("too many delegations")
	}
	for _, raw := range *top.Delegations {
		var d struct {
			VotingKey *string `json:"voting_key"`
			Weight    *uint64 `json:"weight"`
			Value     *uint64 `json:"value"`
			Group     *string `json:"group"`
		}
		if err := object(raw, &d, "voting_key", "weight", "value", "group"); err != nil {
			return catalystport.CatalystStake{}, err
		}
		if d.VotingKey == nil || d.Weight == nil {
			return catalystport.CatalystStake{}, bad("a delegation has no voting_key or weight")
		}
		x := catalystport.CatalystDelegation{Weight: *d.Weight}
		if x.VotingKey, err = key(*d.VotingKey); err != nil {
			return catalystport.CatalystStake{}, err
		}
		if x.Group, err = text(d.Group); err != nil {
			return catalystport.CatalystStake{}, err
		}
		if d.Value != nil {
			x.Value, x.HasValue = *d.Value, true
		}
		out.Delegations = append(out.Delegations, x)
	}
	return out, nil
}
