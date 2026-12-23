package native

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"sort"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/alonzo"
	"github.com/blinklabs-io/gouroboros/ledger/babbage"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
	"github.com/blinklabs-io/gouroboros/ledger/mary"
	"github.com/blinklabs-io/gouroboros/ledger/shelley"
	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// Ledger implements the ledger-side ports of transaction construction on
// gouroboros and bursa: addresses, minimum output values, fees, body
// building and assembly. It holds no state.
//
// The values of a body are gouroboros' types (ADR 0019); the body map itself is
// written in cardano-cli's order (encodeBody), because gouroboros' Conway body
// type writes its keys ascending, its inputs without the tag 258 unless it
// decoded one, and outputs in the map form. Every body is read back with
// gouroboros' decoder, and the bytes are compared with cardano-cli's under the
// oracle (spo/test/parity).
type Ledger struct{}

// ErrUnsupportedAddress: the address is of a kind the pipeline does not
// use.
var ErrUnsupportedAddress = errors.New("unsupported address")

// InspectAddress implements chainport.AddressInspector.
//
// spec: SPO-Caddr-PRE-001, SPO-Caddr-OUT-002
func (Ledger) InspectAddress(addr chain.Address) (chainport.AddressInfo, error) {
	a, err := common.NewAddress(string(addr))
	if err != nil {
		return chainport.AddressInfo{}, fmt.Errorf("%q is not a valid address: %w", string(addr), err)
	}
	info := chainport.AddressInfo{NetworkID: uint8(a.NetworkId())}
	pay := func() {
		h := a.PaymentKeyHash()
		kh := chain.KeyHash(h)
		info.PaymentKeyHash = &kh
	}
	stake := func() {
		h := a.StakeKeyHash()
		kh := chain.KeyHash(h)
		info.StakeKeyHash = &kh
	}
	switch a.Type() {
	case common.AddressTypeKeyKey:
		info.Kind = chainport.AddrBase
		pay()
		stake()
	case common.AddressTypeScriptKey:
		info.Kind, info.PaymentIsScript = chainport.AddrBase, true
		stake()
	case common.AddressTypeKeyScript:
		info.Kind = chainport.AddrBase
		pay()
	case common.AddressTypeScriptScript:
		info.Kind, info.PaymentIsScript = chainport.AddrBase, true
	case common.AddressTypeKeyPointer:
		info.Kind = chainport.AddrPointer
		pay()
	case common.AddressTypeScriptPointer:
		info.Kind, info.PaymentIsScript = chainport.AddrPointer, true
	case common.AddressTypeKeyNone:
		info.Kind = chainport.AddrEnterprise
		pay()
	case common.AddressTypeScriptNone:
		info.Kind, info.PaymentIsScript = chainport.AddrEnterprise, true
	case common.AddressTypeNoneKey:
		info.Kind = chainport.AddrReward
		stake()
	case common.AddressTypeNoneScript:
		info.Kind = chainport.AddrReward
	case common.AddressTypeByron:
		info.Kind = chainport.AddrByron
	default:
		return chainport.AddressInfo{}, fmt.Errorf("%w: type %d", ErrUnsupportedAddress, a.Type())
	}
	return info, nil
}

// ---- CBOR encoding of bodies and outputs --------------------------------

// encodeOutput writes an output in the legacy array form [address, value], the
// form cardano-cli writes for an output without a datum or a script, with assets
// grouped per policy in ascending order. That is the Alonzo output.
func encodeOutput(o txbuild.Output) ([]byte, error) {
	a, err := common.NewAddress(string(o.Address))
	if err != nil {
		return nil, fmt.Errorf("output address %q: %w", string(o.Address), err)
	}
	assets, err := txbuild.SortAssets(o.Assets)
	if err != nil {
		return nil, err
	}
	val := mary.MaryTransactionOutputValue{Amount: uint64(o.Lovelace)}
	if len(assets) > 0 {
		ma := newAssets[common.MultiAssetTypeOutput]()
		for _, as := range assets {
			ma.put(as.Asset, new(big.Int).SetUint64(as.Quantity))
		}
		val.Assets = ma.value()
	}
	return encodeLedger(&alonzo.AlonzoTransactionOutput{OutputAddress: a, OutputAmount: val})
}

type assetMap[T int64 | uint64 | *big.Int] map[common.Blake2b224]map[cbor.ByteString]T

func newAssets[T int64 | uint64 | *big.Int]() assetMap[T] { return assetMap[T]{} }

func (m assetMap[T]) put(id chain.AssetID, q T) {
	p := common.Blake2b224(id.Policy)
	if m[p] == nil {
		m[p] = map[cbor.ByteString]T{}
	}
	m[p][cbor.NewByteString(id.Name)] = q
}

func (m assetMap[T]) value() *common.MultiAsset[T] {
	v := common.NewMultiAsset(map[common.Blake2b224]map[cbor.ByteString]T(m))
	return &v
}

// encodeInputs writes a set of inputs sorted by transaction id and index. An
// input that occurs twice is refused.
func encodeInputs(utxos []chain.Utxo) ([]byte, error) {
	ins := append([]chain.Utxo(nil), utxos...)
	sort.Slice(ins, func(i, j int) bool {
		if c := bytes.Compare(ins[i].TxID[:], ins[j].TxID[:]); c != 0 {
			return c < 0
		}
		return ins[i].Index < ins[j].Index
	})
	set := make([]shelley.ShelleyTransactionInput, len(ins))
	for i, in := range ins {
		// An input index has 16 bits in the ledger.
		if in.Index > 0xffff {
			return nil, fmt.Errorf("input %s#%d: the output index is above 65535", in.TxID, in.Index)
		}
		if i > 0 && in.TxID == ins[i-1].TxID && in.Index == ins[i-1].Index {
			return nil, fmt.Errorf("input %s#%d appears twice", in.TxID, in.Index)
		}
		set[i] = shelley.ShelleyTransactionInput{TxId: common.Blake2b256(in.TxID), OutputIndex: in.Index}
	}
	s := cbor.NewSetType(set, true)
	return encodeLedger(&s)
}

// sortedSigners returns the required-signer hashes ascending and without
// duplicates: the ledger's set.
func sortedSigners(in []chain.KeyHash) []chain.KeyHash {
	out := append([]chain.KeyHash(nil), in...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	w := 0
	for i, h := range out {
		if i == 0 || h != out[w-1] {
			out[w] = h
			w++
		}
	}
	return out[:w]
}

func blake256(b []byte) [32]byte {
	var out [32]byte
	h, _ := blake2b.New256(nil)
	h.Write(b)
	copy(out[:], h.Sum(nil))
	return out
}

// encodeWithdrawals writes reward address to lovelace, addresses ascending.
func encodeWithdrawals(ws []txbuild.Withdrawal) ([]byte, error) {
	amounts := map[string]uint64{}
	for _, w := range ws {
		a, err := common.NewAddress(string(w.Reward))
		if err != nil {
			return nil, fmt.Errorf("withdrawal address %q: %w", string(w.Reward), err)
		}
		if a.Type() != common.AddressTypeNoneKey && a.Type() != common.AddressTypeNoneScript {
			return nil, fmt.Errorf("withdrawal address %q is not a reward address", string(w.Reward))
		}
		raw, err := a.Bytes()
		if err != nil {
			return nil, err
		}
		if _, twice := amounts[string(raw)]; twice {
			return nil, errors.New("a reward address is withdrawn from twice")
		}
		amounts[string(raw)] = uint64(w.Amount)
	}
	out := orderedMap{}
	for _, a := range slices.Sorted(maps.Keys(amounts)) {
		out = append(out, mapEntry{[]byte(a), amounts[a]})
	}
	return cbor.Encode(out)
}

// encodeBody writes the body map: gouroboros' types for the values, in the order
// of cardano-cli's keys. Each value is made definite on its own (encodeLedger);
// certificates and proposals go in as the bytes of their files.
func encodeBody(spec txbuild.BodySpec, aux []byte, plutus *plutusParts) ([]byte, error) {
	var body orderedMap
	put := func(key uint64, raw []byte) { body = append(body, mapEntry{key, cbor.RawMessage(raw)}) }
	inputs, err := encodeInputs(spec.Inputs)
	if err != nil {
		return nil, err
	}
	put(0, inputs)
	if plutus != nil {
		put(13, plutus.collateral)
	}
	outputs := make([]any, len(spec.Outputs))
	for i, o := range spec.Outputs {
		b, err := encodeOutput(o)
		if err != nil {
			return nil, err
		}
		outputs[i] = cbor.RawMessage(b)
	}
	body = append(body, mapEntry{1, outputs})
	if plutus != nil {
		ret, err := encodeOutput(*spec.Plutus.CollateralReturn)
		if err != nil {
			return nil, err
		}
		put(16, ret)
		body = append(body, mapEntry{17, uint64(spec.Plutus.TotalCollateral)})
	}
	body = append(body, mapEntry{2, uint64(spec.Fee)}, mapEntry{3, spec.TTL})
	if len(spec.Certificates) > 0 {
		raw := make([][]byte, len(spec.Certificates))
		for i, c := range spec.Certificates {
			if raw[i] = c.CBOR; len(c.CBOR) == 0 {
				return nil, errors.New("a certificate has no encoding")
			}
		}
		body = append(body, mapEntry{4, rawSet(raw)})
	}
	if len(spec.Withdrawals) > 0 {
		b, err := encodeWithdrawals(spec.Withdrawals)
		if err != nil {
			return nil, err
		}
		put(5, b)
	}
	if signers := sortedSigners(spec.RequiredSigners); len(signers) > 0 {
		set := make(cbor.Set, len(signers))
		for i, h := range signers {
			set[i] = common.Blake2b224(h)
		}
		body = append(body, mapEntry{14, set})
	}
	if len(spec.Mint) > 0 {
		b, err := encodeMint(spec.Mint)
		if err != nil {
			return nil, err
		}
		put(9, b)
	}
	if plutus != nil {
		body = append(body, mapEntry{11, common.Blake2b256(plutus.dataHash)})
	}
	if aux != nil {
		body = append(body, mapEntry{7, common.Blake2b256(blake256(aux))})
	}
	if len(spec.Votes) > 0 {
		b, err := encodeVotingProcedures(spec.Votes)
		if err != nil {
			return nil, err
		}
		put(19, b)
	}
	if len(spec.Proposals) > 0 {
		raw := make([][]byte, len(spec.Proposals))
		for i, p := range spec.Proposals {
			if raw[i] = p.CBOR; len(p.CBOR) == 0 {
				return nil, errors.New("a proposal has no encoding")
			}
		}
		body = append(body, mapEntry{20, rawSet(raw)})
	}
	return cbor.Encode(body)
}

// BuildBody implements txport.TxBodyBuilder.
//
// The inputs go in as a tag-258 set sorted by transaction id and index, the
// outputs in the order given, the keys of the body map in the order cardano-cli
// writes them, and every length is definite and every integer is the shortest
// form. The witness set holds the scripts only, the validity flag is true and the
// auxiliary data null unless there is metadata.
//
// spec: SPO-Ptx-EXT-001, SPO-Ptx-EXT-004, SPO-Ptx-INV-002, SPO-01sendLovelaces-OUT-006
func (Ledger) BuildBody(spec txbuild.BodySpec) (txbuild.TxBody, error) {
	if len(spec.Inputs) == 0 {
		return txbuild.TxBody{}, errors.New("a transaction needs at least one input")
	}
	aux, err := composeAuxData(spec.MetadataFiles, spec.Message, spec.MessageEncryption)
	if err != nil {
		return txbuild.TxBody{}, err
	}
	witnesses := orderedMap{}
	if all := append(append([][]byte(nil), spec.MintScripts...), spec.SpendScripts...); len(all) > 0 {
		if spec.Plutus != nil && len(spec.SpendScripts) > 0 {
			return txbuild.TxBody{}, errors.New("a native script input and a Plutus script in one transaction are not supported")
		}
		// The native scripts of the mint field and of spent inputs travel in the
		// witness set (key 1), as cardano-cli writes them into the body file; the
		// signers add key 0.
		scripts, err := mintScriptSet(all)
		if err != nil {
			return txbuild.TxBody{}, err
		}
		witnesses = orderedMap{{1, scripts}}
	}
	var plutus *plutusParts
	if spec.Plutus != nil {
		if len(spec.Mint) > 0 {
			return txbuild.TxBody{}, errPlutusAndMint
		}
		if err := spec.Plutus.ValidateBody(); err != nil {
			return txbuild.TxBody{}, err
		}
		parts, err := encodePlutus(spec.Plutus)
		if err != nil {
			return txbuild.TxBody{}, err
		}
		plutus, witnesses = &parts, parts.witnessSet
	}
	body, err := encodeBody(spec, aux, plutus)
	if err != nil {
		return txbuild.TxBody{}, err
	}
	var auxItem any // null
	if aux != nil {
		auxItem = cbor.RawMessage(aux)
	}
	tx, err := cbor.Encode([]any{cbor.RawMessage(body), witnesses, true, auxItem})
	if err != nil {
		return txbuild.TxBody{}, err
	}

	id := blake256(body)
	// Cross-check with the library: it must read our bytes as a Conway
	// transaction with the same id.
	if libID, err := bursa.TransactionID(tx); err != nil {
		return txbuild.TxBody{}, fmt.Errorf("the built body does not decode: %w", err)
	} else if libID != hex.EncodeToString(id[:]) {
		return txbuild.TxBody{}, errors.New("the built body's id differs from the library's")
	}
	out := txbuild.TxBody{CBOR: tx, ID: chain.TxID(id)}
	if spec.Plutus != nil {
		// Read the collateral back from the bytes that will be signed and
		// require what the body says to be what was asked for.
		view, err := TxViewer{}.View(body)
		if err != nil {
			return txbuild.TxBody{}, fmt.Errorf("the built body cannot be read back: %w", err)
		}
		if view.TotalCollateral == nil || chain.Lovelace(*view.TotalCollateral) != spec.Plutus.TotalCollateral || view.CollateralReturn == nil ||
			chain.Lovelace(view.CollateralReturn.Lovelace) != spec.Plutus.CollateralReturn.Lovelace || view.CollateralReturn.Address != string(spec.Plutus.CollateralReturn.Address) || len(view.CollateralInputs) != len(spec.Plutus.Collateral) {
			return txbuild.TxBody{}, errors.New("the collateral read back from the built body differs from the one asked for")
		}
		risk := chain.Lovelace(*view.TotalCollateral)
		out.CollateralAtRisk = &risk
	}
	return out, nil
}

// ---- fees and minimum values ---------------------------------------------

// EstimateSize implements txport.FeeEstimator. The unsigned transaction
// omits its witnesses, so the size is the one with placeholder witnesses of
// the real shape (bursa.EstimateWitnessedTxSize); conway.MinFeeTx on the
// unsigned transaction would leave them out.
func (Ledger) EstimateSize(body txbuild.TxBody, witnesses uint) (int, error) {
	return bursa.EstimateWitnessedTxSize(body.CBOR, witnesses, 0)
}

// EstimateFee implements txport.FeeEstimator. It charges no reference-script
// bytes (minFeeRefScriptCostPerByte): no body built here spends a UTxO that
// holds a reference script (the selection leaves them out, SPO-Xledger-PRE-996)
// or has reference inputs.
//
// spec: SPO-Ptx-EXT-002
func (l Ledger) EstimateFee(p chain.ProtocolParameters, body txbuild.TxBody, witnesses uint) (chain.Lovelace, error) {
	size, err := l.EstimateSize(body, witnesses)
	if err != nil {
		return 0, err
	}
	// The ledger leaves the one-byte is_valid flag out of the size the fee
	// is charged on (toCBORForSizeComputation); bursa's estimate counts it.
	// The oracle shows cardano-cli charging for one byte less (44 lovelace).
	size--
	fee, err := bursa.MinFee(size, bursa.ProtocolParams{TxFeePerByte: uint64(p.TxFeePerByte), TxFeeFixed: uint64(p.TxFeeFixed)})
	return chain.Lovelace(fee), err
}

// MinOutput implements txport.MinOutputCalculator: the least lovelace an
// output to this address with these assets can hold. The output is encoded
// as it will appear in the body and handed to the library's CIP-55 rule
// (coinsPerUTxOByte * (160 + size)).
//
// The size depends on how many bytes the lovelace amount takes, and the
// amount is the answer. cardano-cli's calculate-min-required-utxo therefore
// ignores the amount in the tx-out text and finds the fixed point: the
// smallest amount whose own encoding it pays for (oracle: the same value for
// 5000, 1000000 and 9000000000 lovelace). So does this function; out.Lovelace
// is not used. The map form of an output (two bytes larger) is not what the
// ledger sizes: the array form is (SPO-Cutxo-INV-007, settled by the oracle).
//
// spec: SPO-Ptx-EXT-003, SPO-Cutxo-INV-006, SPO-Cutxo-INV-007
func (Ledger) MinOutput(p chain.ProtocolParameters, out txbuild.Output) (chain.Lovelace, error) {
	params := &conway.ConwayProtocolParameters{AdaPerUtxoByte: uint64(p.CoinsPerUTxOByte)}
	probe := out
	probe.Lovelace = 0
	for i := 0; i < 4; i++ {
		enc, err := encodeOutput(probe)
		if err != nil {
			return 0, err
		}
		var txo babbage.BabbageTransactionOutput
		if err := txo.UnmarshalCBOR(enc); err != nil {
			return 0, fmt.Errorf("the output does not decode: %w", err)
		}
		min, err := conway.MinCoinTxOut(&txo, params)
		if err != nil {
			return 0, err
		}
		if chain.Lovelace(min) == probe.Lovelace {
			return probe.Lovelace, nil
		}
		probe.Lovelace = chain.Lovelace(min)
	}
	return 0, errors.New("the minimum output value did not settle")
}

// Assemble implements txport.TxAssembler.
func (Ledger) Assemble(body txbuild.TxBody, ws []txbuild.Witness) (txbuild.SignedTx, error) {
	if len(ws) == 0 {
		return txbuild.SignedTx{}, errors.New("no witnesses to assemble")
	}
	// The witness set is a set: the ledger orders it by the hash of the
	// verification key (as cardano-cli writes it), not by the order the
	// signers answered in. Two witnesses are the common case here.
	ws = append([]txbuild.Witness(nil), ws...)
	sort.SliceStable(ws, func(i, j int) bool {
		a, b := txbuild.HashKey(ws[i].VKey[:]), txbuild.HashKey(ws[j].VKey[:])
		return bytes.Compare(a[:], b[:]) < 0
	})
	for i := 1; i < len(ws); i++ {
		if ws[i].VKey == ws[i-1].VKey {
			return txbuild.SignedTx{}, errors.New("two witnesses are made with the same key")
		}
	}
	vk := make([]common.VkeyWitness, len(ws))
	for i, w := range ws {
		vk[i] = common.VkeyWitness{Vkey: append([]byte(nil), w.VKey[:]...), Signature: append([]byte(nil), w.Signature[:]...)}
	}
	cbor, err := bursa.AssembleTransaction(body.CBOR, vk)
	if err != nil {
		return txbuild.SignedTx{}, err
	}
	id, err := bursa.TransactionID(cbor)
	if err != nil {
		return txbuild.SignedTx{}, err
	}
	if id != body.ID.String() {
		return txbuild.SignedTx{}, errors.New("assembly changed the transaction id")
	}
	return txbuild.SignedTx{CBOR: cbor, ID: body.ID}, nil
}

var (
	_ chainport.AddressInspector = Ledger{}
	_ txport.MinOutputCalculator = Ledger{}
	_ txport.FeeEstimator        = Ledger{}
	_ txport.TxBodyBuilder       = Ledger{}
	_ txport.TxAssembler         = Ledger{}
)

// encodeMint writes the mint field: policies ascending, asset names ascending
// within a policy, each amount a signed integer. An asset named twice is one
// entry whose amounts are added; a policy-asset whose amounts cancel is
// refused.
func encodeMint(entries []txbuild.MintEntry) ([]byte, error) {
	type key struct {
		p [28]byte
		n string
	}
	sum := map[key]int64{}
	for _, e := range entries {
		k := key{e.Asset.Policy, string(e.Asset.Name)}
		s := sum[k]
		if (e.Quantity > 0 && s > math.MaxInt64-e.Quantity) || (e.Quantity < 0 && s < math.MinInt64-e.Quantity) {
			return nil, fmt.Errorf("%w: the mint of %x.%x", txbuild.ErrOverflow, e.Asset.Policy, e.Asset.Name)
		}
		sum[k] = s + e.Quantity
	}
	for k, v := range sum {
		if v == 0 {
			return nil, fmt.Errorf("the mint of %x.%x adds up to zero", k.p, k.n)
		}
	}
	ma := newAssets[common.MultiAssetTypeMint]()
	for k, v := range sum {
		ma.put(chain.AssetID{Policy: k.p, Name: []byte(k.n)}, big.NewInt(v))
	}
	return encodeLedger(ma.value())
}
