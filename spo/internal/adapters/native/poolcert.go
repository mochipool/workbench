package native

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/ledger/common"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/ports/poolport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// The pool certificates are gouroboros' PoolRegistrationCertificate and
// PoolRetirementCertificate. The bytes are compared with `cardano-cli stake-pool
// registration-certificate` under the oracle (spo/test/parity/pool_oracle_test.go).
//
// An IPv4 relay is in network order, 203.0.113.7 is cb007107; an IPv6 relay is
// four little-endian words, 2001:db8::1 is b80d0120 00000000 00000000 01000000
// (cardano-ledger-binary, encodeIPv4 and encodeIPv6). Its releases 1.9.0.0 and
// 1.10.0.0 swapped IPv4 by mistake, and the cardano-cli 11.2.3.0 of its own
// release is built on 1.9.0.0; cardano-node 11.1.3 is built on 1.9.1.0, which is
// right. gouroboros writes what the node reads.
const (
	poolRegDescription    = "Stake Pool Registration Certificate"
	poolRetireDescription = "Stake Pool Retirement Certificate"
)

// ErrUnsupportedPoolCertificate: a pool certificate this adapter does not read.
var ErrUnsupportedPoolCertificate = errors.New("unsupported pool certificate")

func poolEnvelope(description string, raw []byte) []byte {
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: certEnvelopeType, Description: description, CborHex: hex.EncodeToString(raw)})
}

// normalizeOwners orders the owners by key hash and drops repeats: the
// certificate holds a set.
func normalizeOwners(in []stake.KeyHash) []stake.KeyHash {
	out := append([]stake.KeyHash(nil), in...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	w := 0
	for i, o := range out {
		if i == 0 || o != out[w-1] {
			out[w] = o
			w++
		}
	}
	return out[:w]
}

func ledgerRelay(r pool.Relay) (common.PoolRelay, error) {
	var out common.PoolRelay
	if r.HasPort && r.Kind != pool.RelaySRV {
		p := uint32(r.Port)
		out.Port = &p
	}
	switch r.Kind {
	case pool.RelayIPv4, pool.RelayIPv6:
		b, err := relayIP(r.Host, r.Kind == pool.RelayIPv6)
		if err != nil {
			return out, err
		}
		ip := net.IP(b)
		out.Type = common.PoolRelayTypeSingleHostAddress
		if r.Kind == pool.RelayIPv4 {
			out.Ipv4 = &ip
		} else {
			out.Ipv6 = &ip
		}
	case pool.RelayDNS:
		out.Type, out.Hostname = common.PoolRelayTypeSingleHostName, &r.Host
	case pool.RelaySRV:
		out.Type, out.Hostname = common.PoolRelayTypeMultiHostName, &r.Host
	default:
		return out, fmt.Errorf("relay kind %q", r.Kind)
	}
	return out, nil
}

func domainRelay(r common.PoolRelay) (pool.Relay, error) {
	var out pool.Relay
	if r.Port != nil {
		if *r.Port > 0xffff {
			return out, errors.New("a relay port is not a number from 0 to 65535")
		}
		out.Port, out.HasPort = uint16(*r.Port), true
	}
	ip := func(p *net.IP) string {
		a, _ := netip.AddrFromSlice(*p)
		return a.String()
	}
	switch {
	case r.Type == common.PoolRelayTypeSingleHostAddress && r.Ipv4 != nil && r.Ipv6 == nil:
		out.Kind, out.Host = pool.RelayIPv4, ip(r.Ipv4)
	case r.Type == common.PoolRelayTypeSingleHostAddress && r.Ipv6 != nil && r.Ipv4 == nil:
		out.Kind, out.Host = pool.RelayIPv6, ip(r.Ipv6)
	case r.Type == common.PoolRelayTypeSingleHostAddress:
		return out, errors.New("an address relay has one address")
	case r.Type == common.PoolRelayTypeSingleHostName && r.Hostname != nil:
		out.Kind, out.Host = pool.RelayDNS, *r.Hostname
	case r.Type == common.PoolRelayTypeMultiHostName && r.Hostname != nil:
		out.Kind, out.Host = pool.RelaySRV, *r.Hostname
	default:
		return out, fmt.Errorf("relay type %d", r.Type)
	}
	return out, nil
}

// BuildPoolRegistration implements poolport.PoolCertificateBuilder: the
// certificate of Conway type 3, as cardano-cli 11.2.3.0 writes it. The
// owners are a tag-258 set in hash order, the margin a tag-30 fraction in
// lowest terms, the reward account a 29-byte address (`e0`/`e1` and the key
// hash), the metadata a pair or null. The certificate is read back and must
// say what it was made from.
//
// spec: SPO-05a-EXT-005, SPO-05a-EXT-001, SPO-Pfiles-OUT-019
func (Ledger) BuildPoolRegistration(spec pool.RegistrationSpec) (pool.Certificate, error) {
	if spec.Margin.Den == 0 || spec.Margin.Num > spec.Margin.Den {
		return pool.Certificate{}, errors.New("the margin is not a fraction from 0 to 1")
	}
	if spec.NetworkID > 1 {
		return pool.Certificate{}, fmt.Errorf("network id %d", spec.NetworkID)
	}
	spec.Owners = normalizeOwners(spec.Owners)
	if spec.MetaURL == "" {
		spec.MetaHash = [32]byte{} // no metadata: the hash means nothing
	}
	b, err := encodePoolRegistration(spec)
	if err != nil {
		return pool.Certificate{}, err
	}
	out := pool.Certificate{Registration: &spec, CBOR: b, Envelope: poolEnvelope(poolRegDescription, b)}
	back, err := Ledger{}.DecodePoolCertificate(out.Envelope)
	if err != nil {
		return pool.Certificate{}, fmt.Errorf("the encoded pool certificate does not read back: %w", err)
	}
	if !samePoolSpec(*back.Registration, spec) {
		return pool.Certificate{}, errors.New("the encoded pool certificate reads back as another certificate")
	}
	return out, nil
}

// encodePoolRegistration writes the ledger's form of a registration.
func encodePoolRegistration(spec pool.RegistrationSpec) ([]byte, error) {
	margin, err := ledgerRat(spec.Margin)
	if err != nil {
		return nil, fmt.Errorf("the margin: %w", err)
	}
	c := &common.PoolRegistrationCertificate{
		CertType: uint(common.CertificateTypePoolRegistration), Operator: common.PoolKeyHash(spec.Operator),
		VrfKeyHash: common.VrfKeyHash(spec.VrfKeyHash), Pledge: uint64(spec.Pledge), Cost: uint64(spec.Cost), Margin: margin,
		Relays: []common.PoolRelay{}, // no relays is an empty array, not null
	}
	if err := c.SetRewardAccountCredential(ledgerCred(false, spec.RewardAccount), uint(spec.NetworkID)); err != nil {
		return nil, err
	}
	for _, o := range spec.Owners {
		c.PoolOwners = append(c.PoolOwners, common.AddrKeyHash(o))
	}
	for _, r := range spec.Relays {
		lr, err := ledgerRelay(r)
		if err != nil {
			return nil, err
		}
		c.Relays = append(c.Relays, lr)
	}
	if spec.MetaURL != "" {
		c.PoolMetadata = &common.PoolMetadata{Url: spec.MetaURL, Hash: spec.MetaHash[:]}
	}
	return encodeLedger(c)
}

func encodePoolRetirement(spec pool.RetirementSpec) ([]byte, error) {
	return encodeLedger(&common.PoolRetirementCertificate{CertType: uint(common.CertificateTypePoolRetirement), PoolKeyHash: common.PoolKeyHash(spec.Pool), Epoch: spec.Epoch})
}

func samePoolSpec(a, b pool.RegistrationSpec) bool {
	if len(a.Owners) != len(b.Owners) || len(a.Relays) != len(b.Relays) {
		return false
	}
	for i := range a.Owners {
		if a.Owners[i] != b.Owners[i] {
			return false
		}
	}
	for i := range a.Relays {
		if a.Relays[i] != b.Relays[i] {
			return false
		}
	}
	return a.Operator == b.Operator && a.VrfKeyHash == b.VrfKeyHash && a.Pledge == b.Pledge && a.Cost == b.Cost &&
		a.Margin == b.Margin && a.RewardAccount == b.RewardAccount && a.NetworkID == b.NetworkID &&
		a.MetaURL == b.MetaURL && a.MetaHash == b.MetaHash
}

// BuildPoolRetirement implements poolport.PoolCertificateBuilder: [4, pool
// key hash, epoch].
//
// spec: SPO-07a-EXT-001, SPO-Pfiles-OUT-020
func (Ledger) BuildPoolRetirement(spec pool.RetirementSpec) (pool.Certificate, error) {
	b, err := encodePoolRetirement(spec)
	if err != nil {
		return pool.Certificate{}, err
	}
	return pool.Certificate{Retirement: &spec, CBOR: b, Envelope: poolEnvelope(poolRetireDescription, b)}, nil
}

// ---- decoding --------------------------------------------------------------

// DecodePoolCertificate implements poolport.PoolCertificateDecoder. A file whose
// bytes are not the ones the builder writes for what was read is refused.
//
// spec: SPO-05c-PRE-006
func (Ledger) DecodePoolCertificate(envelope []byte) (pool.Certificate, error) {
	var e struct {
		Type    string `json:"type"`
		CborHex string `json:"cborHex"`
	}
	if err := json.Unmarshal(envelope, &e); err != nil || e.CborHex == "" {
		return pool.Certificate{}, errors.New("the file is not a text envelope with a cborHex")
	}
	if e.Type != certEnvelopeType {
		return pool.Certificate{}, fmt.Errorf("%w: the envelope type is %q", ErrUnsupportedPoolCertificate, e.Type)
	}
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil {
		return pool.Certificate{}, errors.New("the certificate cborHex is not hex")
	}
	bad := func(why error) (pool.Certificate, error) {
		return pool.Certificate{}, fmt.Errorf("%w: %w", ErrUnsupportedPoolCertificate, why)
	}
	var w common.CertificateWrapper
	if err := w.UnmarshalCBOR(raw); err != nil {
		return bad(err)
	}
	out := pool.Certificate{CBOR: raw, Envelope: append([]byte(nil), envelope...)}
	var want []byte
	switch c := w.Certificate.(type) {
	case *common.PoolRetirementCertificate:
		out.Retirement = &pool.RetirementSpec{Pool: chain.PoolID(c.PoolKeyHash), Epoch: c.Epoch}
		want, err = encodePoolRetirement(*out.Retirement)
	case *common.PoolRegistrationCertificate:
		var spec pool.RegistrationSpec
		if spec, err = domainRegistration(c); err != nil {
			return bad(err)
		}
		out.Registration = &spec
		want, err = encodePoolRegistration(spec)
	default:
		return bad(fmt.Errorf("certificate type %d is not a pool certificate", w.Type))
	}
	if err != nil {
		return bad(err)
	}
	if err := sameBytes(raw, want); err != nil {
		return bad(err)
	}
	return out, nil
}

func domainRegistration(c *common.PoolRegistrationCertificate) (pool.RegistrationSpec, error) {
	spec := pool.RegistrationSpec{Operator: chain.PoolID(c.Operator), VrfKeyHash: c.VrfKeyHash,
		Pledge: chain.Lovelace(c.Pledge), Cost: chain.Lovelace(c.Cost)}
	var err error
	if spec.Margin, err = domainRat(&c.Margin); err != nil {
		return spec, fmt.Errorf("the margin: %w", err)
	}
	acct := c.RewardAccountCredential()
	if acct.CredType != common.CredentialTypeAddrKeyHash {
		return spec, errors.New("the reward account is not a key-hash stake address")
	}
	spec.RewardAccount = stake.KeyHash(acct.Credential)
	network, ok := c.RewardAccountNetworkId()
	if !ok || network > common.AddressNetworkMainnet {
		return spec, errors.New("the reward account names no known network")
	}
	spec.NetworkID = uint8(network)
	for _, o := range c.PoolOwners {
		spec.Owners = append(spec.Owners, stake.KeyHash(o))
	}
	for _, r := range c.Relays {
		pr, err := domainRelay(r)
		if err != nil {
			return spec, err
		}
		spec.Relays = append(spec.Relays, pr)
	}
	if m := c.PoolMetadata; m != nil {
		if len(m.Hash) != len(spec.MetaHash) {
			return spec, fmt.Errorf("the pool metadata hash is %d bytes, not 32", len(m.Hash))
		}
		spec.MetaURL = m.Url
		copy(spec.MetaHash[:], m.Hash)
	}
	return spec, nil
}

// ---- metadata hash and transaction id --------------------------------------

// MetadataHash implements poolport.PoolMetadataHasher: the blake2b-256 of the
// file's bytes, after the checks `cardano-cli stake-pool metadata-hash` makes
// (a JSON object of at most 512 bytes with string `name`, `description`,
// `ticker` and `homepage`).
//
// spec: SPO-05a-EXT-004, SPO-05a-OUT-008, SPO-05c-EXT-002
func (Ledger) MetadataHash(doc []byte) ([32]byte, error) {
	if len(doc) > pool.MaxMetadataBytes {
		return [32]byte{}, fmt.Errorf("the pool metadata is %d bytes, the limit is %d", len(doc), pool.MaxMetadataBytes)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil {
		return [32]byte{}, fmt.Errorf("the pool metadata is not a JSON object: %w", err)
	}
	for _, k := range []string{"name", "description", "ticker", "homepage"} {
		var s string
		if json.Unmarshal(m[k], &s) != nil {
			return [32]byte{}, fmt.Errorf("the pool metadata has no string %q", k)
		}
	}
	return blake256(doc), nil
}

// TransactionID implements txport.TxIDCalculator.
func (Ledger) TransactionID(cbor []byte) (chain.TxID, error) {
	id, err := bursa.TransactionID(cbor)
	if err != nil {
		return chain.TxID{}, err
	}
	return chain.ParseTxID(id)
}

var (
	_ poolport.PoolCertificateBuilder = Ledger{}
	_ poolport.PoolCertificateDecoder = Ledger{}
	_ poolport.PoolMetadataHasher     = Ledger{}
	_ txport.TxIDCalculator           = Ledger{}
)
