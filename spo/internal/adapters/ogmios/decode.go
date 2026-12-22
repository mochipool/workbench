package ogmios

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// unmarshal decodes one JSON value and refuses trailing data. Members the
// adapter does not read are ignored: Ogmios adds members in minor releases.
func unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

func isNull(r json.RawMessage) bool { return string(bytes.TrimSpace(r)) == "null" }

// uintVal is a non-negative integer sent as a JSON number. Fractions, exponents,
// signs, strings and anything else are refused: amounts are never floats.
type uintVal uint64

func (u *uintVal) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseUint(string(b), 10, 64)
	if err != nil {
		return fmt.Errorf("not a non-negative integer: %s", prefix(b))
	}
	*u = uintVal(v)
	return nil
}

// adaOnly is Ogmios' ValueAdaOnly: {"ada":{"lovelace":N}}.
type adaOnly struct {
	Ada struct {
		Lovelace *uintVal `json:"lovelace"`
	} `json:"ada"`
}

func (a *adaOnly) get() (chain.Lovelace, bool) {
	if a == nil || a.Ada.Lovelace == nil {
		return 0, false
	}
	return chain.Lovelace(*a.Ada.Lovelace), true
}

// reading is the amount, or Unknown when the answer does not state it.
func (a *adaOnly) reading(name string) chain.Reading[chain.Lovelace] {
	if v, ok := a.get(); ok {
		return chain.Value(v)
	}
	return chain.Unknown[chain.Lovelace]("ogmios states no " + name)
}

// value is Ogmios' Value: "ada" with "lovelace", and for each policy id a map
// from asset name (hex) to quantity.
type value map[string]map[string]uintVal

func (v value) split() (chain.Lovelace, []chain.AssetAmount, error) {
	lovelace, ok := v["ada"]["lovelace"]
	if !ok || len(v["ada"]) != 1 {
		return 0, nil, errors.New("the value has no ada.lovelace")
	}
	var assets []chain.AssetAmount
	for pol, names := range v {
		if pol == "ada" {
			continue
		}
		p, err := governance.ParseHash28(pol)
		if err != nil {
			return 0, nil, fmt.Errorf("policy id: %w", err)
		}
		for name, q := range names {
			n, err := hex.DecodeString(name)
			if err != nil {
				return 0, nil, fmt.Errorf("asset name: %w", err)
			}
			assets = append(assets, chain.AssetAmount{Asset: chain.AssetID{Policy: p, Name: n}, Quantity: uint64(q)})
		}
	}
	sort.Slice(assets, func(i, j int) bool {
		a, b := assets[i].Asset, assets[j].Asset
		if a.Policy != b.Policy {
			return string(a.Policy[:]) < string(b.Policy[:])
		}
		return string(a.Name) < string(b.Name)
	})
	return chain.Lovelace(lovelace), assets, nil
}

// credential is an Ogmios credential: the hash, and "verificationKey" or
// "script" for its origin.
func credential(hash, from string) (governance.Credential, error) {
	h, err := governance.ParseHash28(hash)
	if err != nil {
		return governance.Credential{}, err
	}
	switch from {
	case "verificationKey":
		return governance.Credential{Hash: h}, nil
	case "script":
		return governance.Credential{Script: true, Hash: h}, nil
	}
	return governance.Credential{}, fmt.Errorf("credential origin %q is neither verificationKey nor script", prefix([]byte(from)))
}

// credentialParams asks for one credential: {"keys":[hash]} or {"scripts":[hash]}.
func credentialParams(c governance.Credential) map[string]any {
	k := "keys"
	if c.Script {
		k = "scripts"
	}
	return map[string]any{k: []string{hex.EncodeToString(c.Hash[:])}}
}

// stakeCredential reads a stake address: its credential, and whether it is a
// mainnet address.
func stakeCredential(a string) (cred governance.Credential, mainnet bool, err error) {
	hrp, data, err := chain.Bech32Decode(a)
	if err != nil {
		return cred, false, err
	}
	if (hrp != "stake" && hrp != "stake_test") || len(data) != 29 || data[0]&0xe0 != 0xe0 {
		return cred, false, errors.New("not a stake address")
	}
	mainnet = data[0]&0x0f == 1
	if mainnet != (hrp == "stake") {
		return cred, false, errors.New("the prefix and the network of the stake address disagree")
	}
	return governance.Credential{Script: data[0]&0x10 != 0, Hash: [28]byte(data[1:])}, mainnet, nil
}

// poolID reads a pool id, in the documented bech32 form or in hex.
func poolID(s string) (chain.PoolID, error) {
	if strings.HasPrefix(s, "pool1") {
		return chain.ParsePoolBech32(s)
	}
	h, err := governance.ParseHash28(s)
	return chain.PoolID(h), err
}

// anchor is Ogmios' Anchor: {"url":...,"hash":...}.
type anchor struct {
	URL  string `json:"url"`
	Hash string `json:"hash"`
}

func (a *anchor) domain() (governance.Anchor, error) {
	if a == nil {
		return governance.Anchor{}, errors.New("the anchor is missing")
	}
	h, err := governance.ParseHash32(a.Hash)
	if err != nil {
		return governance.Anchor{}, err
	}
	return governance.Anchor{URL: a.URL, Hash: h}, nil
}

// ratio reads Ogmios' Ratio text, "n/d".
func ratio(s string) (*big.Rat, error) {
	n, d, ok := strings.Cut(s, "/")
	num, e1 := strconv.ParseUint(n, 10, 64)
	den, e2 := strconv.ParseUint(d, 10, 64)
	if !ok || e1 != nil || e2 != nil || den == 0 {
		return nil, fmt.Errorf("not a ratio: %q", prefix([]byte(s)))
	}
	return new(big.Rat).SetFrac(new(big.Int).SetUint64(num), new(big.Int).SetUint64(den)), nil
}

// decimal reads a plain JSON decimal ("15", "44.5") exactly.
func decimal(raw json.RawMessage) (chain.Rational, error) {
	s := string(bytes.TrimSpace(raw))
	whole, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseUint(whole+frac, 10, 64)
	if err != nil || whole == "" || len(frac) > 18 {
		return chain.Rational{}, fmt.Errorf("not a plain decimal: %q", prefix(raw))
	}
	den := uint64(1)
	for range frac {
		den *= 10
	}
	r := new(big.Rat).SetFrac(new(big.Int).SetUint64(n), new(big.Int).SetUint64(den))
	return chain.Rational{Num: r.Num().Uint64(), Den: r.Denom().Uint64()}, nil
}

type txRef struct {
	Transaction struct {
		ID string `json:"id"`
	} `json:"transaction"`
	Index *uintVal `json:"index"`
}

func (r txRef) outRef() (chain.OutRef, error) {
	id, err := chain.ParseTxID(r.Transaction.ID)
	if err != nil {
		return chain.OutRef{}, err
	}
	if r.Index == nil || *r.Index > 0xffffffff {
		return chain.OutRef{}, errors.New("missing or invalid index")
	}
	return chain.OutRef{TxID: id, Index: uint32(*r.Index)}, nil
}

func refParam(id chain.TxID, index uint32) map[string]any {
	return map[string]any{"transaction": map[string]any{"id": id.String()}, "index": index}
}
