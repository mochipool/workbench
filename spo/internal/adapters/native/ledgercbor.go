package native

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"net/netip"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// Certificates, votes and governance actions are gouroboros' ledger types
// (ADR 0019): it knows the ledger's field order, set order and tags. What stays
// here is the translation to and from the domain's plain types, and one rule
// gouroboros does not have: a file is accepted only if its bytes are the ones we
// would write for what we read from it (sameBytes), so that what is shown to the
// operator is what is carried.

// encodeLedger encodes a gouroboros value with definite lengths. gouroboros, as
// the ledger, writes a set or a map of more than 23 entries with an indefinite
// length; the ledger reads both forms, a hardware wallet (CIP-21) and our own
// transaction view only the definite one.
func encodeLedger(v any) ([]byte, error) {
	raw, err := cbor.Encode(v)
	if err != nil {
		return nil, err
	}
	return definite(raw)
}

// definite rewrites every indefinite-length array and map of an encoding we made
// with a definite length. Everything else keeps its bytes.
func definite(raw []byte) ([]byte, error) {
	out, rest, err := definiteItem(nil, raw, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errCBOR
	}
	return out, nil
}

// ledgerMaxDepth is more than any certificate, vote, action or body field nests.
const ledgerMaxDepth = 16

func definiteItem(out, in []byte, depth int) ([]byte, []byte, error) {
	if len(in) == 0 || depth > ledgerMaxDepth {
		return nil, nil, errCBOR
	}
	var err error
	if in[0] == 0x9f || in[0] == 0xbf {
		major, n := byte(4), uint64(0)
		if in[0] == 0xbf {
			major = 5
		}
		var body []byte
		for in = in[1:]; ; n++ {
			if len(in) > 0 && in[0] == 0xff {
				break
			}
			if body, in, err = definiteItem(body, in, depth+1); err != nil {
				return nil, nil, err
			}
		}
		if major == 5 {
			if n%2 != 0 {
				return nil, nil, errCBOR
			}
			n /= 2
		}
		return append(cborHead(out, major, n), body...), in[1:], nil
	}
	major, arg, size, err := ghead(in)
	if err != nil {
		return nil, nil, err
	}
	out, in = append(out, in[:size]...), in[size:]
	n := uint64(0) // items that follow
	switch major {
	case 2, 3:
		if arg > uint64(len(in)) {
			return nil, nil, errCBOR
		}
		return append(out, in[:arg]...), in[arg:], nil
	case 4, 5:
		if arg > uint64(len(in)) {
			return nil, nil, errCBOR
		}
		if n = arg; major == 5 {
			n = 2 * arg
		}
	case 6:
		n = 1
	}
	for ; n > 0; n-- {
		if out, in, err = definiteItem(out, in, depth+1); err != nil {
			return nil, nil, err
		}
	}
	return out, in, nil
}

// cborHead writes the head of an item: for the lengths above, for orderedMap, and
// for a key file that is written straight into guarded memory.
func cborHead(b []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(b, m|byte(n))
	case n < 1<<8:
		return append(b, m|24, byte(n))
	case n < 1<<16:
		return append(b, m|25, byte(n>>8), byte(n))
	case n < 1<<32:
		return append(b, m|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(b, m|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32),
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

// orderedMap is a map whose entries are written in the order given, which
// gouroboros has no type for: cardano-cli does not write a transaction body by
// ascending key, and metadata keeps the order of its file.
type orderedMap []mapEntry

type mapEntry struct{ k, v any }

func (m orderedMap) MarshalCBOR() ([]byte, error) {
	out := cborHead(nil, 5, uint64(len(m)))
	for _, e := range m {
		for _, x := range [...]any{e.k, e.v} {
			b, err := cbor.Encode(x)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
	}
	return out, nil
}

// rawSet is the ledger's set (tag 258) of items that are encoded already. Their
// bytes are kept: a parameter change carries indefinite-length cost models.
func rawSet(items [][]byte) cbor.Set {
	s := make(cbor.Set, len(items))
	for i, b := range items {
		s[i] = cbor.RawMessage(b)
	}
	return s
}

var errNotCanonical = errors.New("not in the canonical encoding (a non-minimal integer, an unsorted or repeated set or map entry, or an indefinite-length item): refusing to display what may not be what it carries")

// sameBytes refuses a file that is not what we write for what was read from it.
func sameBytes(raw, want []byte) error {
	if !bytes.Equal(raw, want) {
		return errNotCanonical
	}
	return nil
}

func ledgerCred(script bool, hash [28]byte) common.Credential {
	t := uint(common.CredentialTypeAddrKeyHash)
	if script {
		t = common.CredentialTypeScriptHash
	}
	return common.Credential{CredType: t, Credential: common.CredentialHash(hash)}
}

func domainCred(c common.Credential) governance.Credential {
	return governance.Credential{Script: c.CredType == common.CredentialTypeScriptHash, Hash: c.Credential}
}

// ledgerAnchor is nil for the zero anchor.
func ledgerAnchor(a governance.Anchor) *common.GovAnchor {
	if a.IsZero() {
		return nil
	}
	return &common.GovAnchor{Url: a.URL, DataHash: a.Hash}
}

func domainAnchor(a *common.GovAnchor) governance.Anchor {
	if a == nil {
		return governance.Anchor{}
	}
	return governance.Anchor{URL: a.Url, Hash: a.DataHash}
}

func ledgerActionID(id *governance.ActionID) (*common.GovActionId, error) {
	if id == nil {
		return nil, nil
	}
	if id.Index > common.MaxGovActionIdx {
		return nil, fmt.Errorf("the governance action index %d is above %d", id.Index, common.MaxGovActionIdx)
	}
	return &common.GovActionId{TransactionId: id.TxID, GovActionIdx: id.Index}, nil
}

func domainActionID(id *common.GovActionId) *governance.ActionID {
	if id == nil {
		return nil
	}
	return &governance.ActionID{TxID: chain.TxID(id.TransactionId), Index: id.GovActionIdx}
}

// ledgerRat is the fraction in lowest terms, as the ledger holds it.
func ledgerRat(r chain.Rational) (cbor.Rat, error) {
	if r.Den == 0 {
		return cbor.Rat{}, errors.New("a fraction has the denominator 0")
	}
	return cbor.Rat{Rat: new(big.Rat).SetFrac(new(big.Int).SetUint64(r.Num), new(big.Int).SetUint64(r.Den))}, nil
}

func domainRat(r *cbor.Rat) (chain.Rational, error) {
	if r == nil || r.Rat == nil || !r.Num().IsUint64() || !r.Denom().IsUint64() {
		return chain.Rational{}, errors.New("a fraction is not a pair of unsigned 64-bit integers")
	}
	return chain.Rational{Num: r.Num().Uint64(), Den: r.Denom().Uint64()}, nil
}

// stakeAddress reads a stake address in text.
func stakeAddress(a chain.StakeAddress) (common.Address, governance.Credential, error) {
	addr, err := common.NewAddress(string(a))
	if err != nil {
		return common.Address{}, governance.Credential{}, fmt.Errorf("stake address %q: %w", a, err)
	}
	_, c, err := stakeAddressOf(addr)
	if err != nil {
		return common.Address{}, governance.Credential{}, fmt.Errorf("%q: %w", a, err)
	}
	return addr, c, nil
}

// stakeAddressOf is the text and the credential of a stake address.
func stakeAddressOf(addr common.Address) (chain.StakeAddress, governance.Credential, error) {
	c, err := addr.RewardAccountCredential()
	if err != nil {
		return "", governance.Credential{}, fmt.Errorf("not a stake address: %w", err)
	}
	return chain.StakeAddress(addr.String()), domainCred(c), nil
}

// relayIP is an address in network order; the caller has checked the family.
func relayIP(host string, v6 bool) ([]byte, error) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Is6() != v6 || a.Zone() != "" {
		family := "IPv4"
		if v6 {
			family = "IPv6"
		}
		return nil, fmt.Errorf("relay %q is not an %s address", host, family)
	}
	return a.AsSlice(), nil
}
