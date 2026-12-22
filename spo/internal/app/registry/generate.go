package registry

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mochipool/workbench/spo/internal/app/assets"
	"github.com/mochipool/workbench/spo/internal/app/keyring"
	dassets "github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/tokenmeta"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
)

// Refusals of the registry use cases.
var (
	// ErrMisconfigured: the composition lacks a port (a programming error).
	ErrMisconfigured = errors.New("the registry use case is not wired correctly")
	// ErrPolicyFiles: a policy artefact is missing (SPO-12a-IN-002).
	ErrPolicyFiles = errors.New("the policy is incomplete")
	// ErrNoSigner: the signer for the policy key cannot sign a registry entry.
	ErrNoSigner = errors.New("the signer for the policy key cannot sign a token-registry entry")
	// ErrBadSequence: the record's sequenceNumber is not a decimal number.
	ErrBadSequence = errors.New("the asset record's sequenceNumber is not a whole decimal number")
	// ErrNoLogoSource: the record names a logo file and no reader is wired.
	ErrNoLogoSource = errors.New("the asset record names a logo file, and no file reader is wired")
	// ErrLogoFile: the logo file cannot be read (SPO-12a-PRE-006).
	ErrLogoFile = errors.New("the logo file cannot be read")
	// ErrRecordChanged: the asset record is not the one the entry was signed from.
	ErrRecordChanged = fmt.Errorf("%w: the asset record changed while its registry entry was made, and the entry was not stored; run the command again", ports.ErrConflict)
)

// GenerateTokenMetadata builds the CIP-26 registry entry of an asset, signs it
// with the policy key and stores it as `<subject>.json` (upstream
// 12a_genAssetMeta, with `token-metadata-creator` replaced by
// domain/tokenmeta).
//
// The record `<policy>.<asset>.asset` is the input, as upstream has it: the
// operator edits its `meta*` fields and runs again. The first run only creates
// the record. A hardware policy is refused by the signing plan before the
// store is read or written (SPO-12a-IN-002); a policy whose key a registry
// signer holds is signed in the signer.
type GenerateTokenMetadata struct {
	Store   ports.NamedStore
	Signers keyport.SignerDirectory
	Clock   ports.Clock
	// Logos reads the file `metaLogoPNG` names; nil refuses a record that
	// names one.
	Logos assetport.LogoFileReader
}

// GenerateRequest names the asset: `<policy>.<asset>`, a trailing `.asset`
// dropped (SPO-12a-IF-001).
type GenerateRequest struct {
	Asset string
	// Set gives fields of the record (Fields) new values before the entry is
	// signed; the record is created first when there is none.
	Set map[string]string
}

// Fields are the keys of the asset record that the operator edits and the
// registry entry is built from (SPO-12a-OUT-001), in the record's order.
func Fields() []string {
	return []string{"metaName", "metaDescription", "metaDecimals", "metaTicker", "metaUrl", "metaLogoPNG"}
}

// Edit is what GenerateRequest.Set did to the record.
type Edit struct {
	// Done: the fields are stored; Created: in a new record.
	Done, Created bool
}

// Generated is the result. Nothing in it is secret.
type Generated struct {
	// Edit is set, with Record and Subject, also beside an error that came after
	// the fields were stored.
	Edit Edit
	// Created: the record did not exist, it was created and nothing else was
	// done (SPO-12a-OUT-001). The operator fills in the meta fields and runs
	// again.
	Created bool
	Record  ports.NamedRef
	Subject string
	// Sequence is the sequence number of the new entry (the record's number
	// plus one); zero when Created.
	Sequence uint64
	Entry    tokenmeta.Entry
	// File is the stored submission file; the zero Ref when Created.
	File ports.NamedRef
}

// recordFields lists the keys of the record in the order a first run writes
// them (SPO-12a-OUT-001), with the values that do not depend on the asset.
func firstRun(id chain.AssetID, name dassets.Name, validBefore string, now time.Time) dassets.Record {
	r, _ := dassets.ParseRecord(nil)
	display := dassets.DisplayName(id.Name)
	if utf8.RuneCountInString(display) > tokenmeta.MaxName {
		display = string([]rune(display)[:tokenmeta.MaxName])
	}
	hexName := ""
	if name.HexTyped {
		hexName = hex.EncodeToString(id.Name)
	}
	for _, kv := range [][2]string{
		{"metaName", display}, {"metaDescription", ""}, {"metaDecimals", ""}, {"metaTicker", ""},
		{"metaUrl", ""}, {"metaLogoPNG", ""},
		{"---", "--- Optional additional info ---"}, {"===", "--- DO NOT EDIT BELOW THIS LINE !!! ---"},
		{"minted", "0"}, {"name", display}, {"hexname", hexName},
		{"bechName", dassets.Fingerprint(id)},
		{"policyID", hex.EncodeToString(id.Policy[:])}, {"policyValidBeforeSlot", validBefore},
		{"subject", dassets.Subject(id)}, {"sequenceNumber", "0"},
		{"lastUpdate", now.Format(time.RFC1123Z)}, {"lastAction", "created Asset-File"},
	} {
		r.Set(kv[0], kv[1])
	}
	return r
}

// normalise merges the record over the skeleton of SPO-12a-OUT-002: a key the
// record has wins and keeps its place, a missing key is added with the
// skeleton's value.
func normalise(r dassets.Record, id chain.AssetID, now time.Time) dassets.Record {
	have := map[string]bool{}
	for _, k := range r.Keys() {
		have[k] = true
	}
	for _, kv := range [][2]string{
		{"metaName", hex.EncodeToString(id.Name)}, {"metaDescription", ""}, {"metaDecimals", "0"},
		{"metaTicker", ""}, {"metaUrl", ""}, {"metaLogoPNG", ""}, {"minted", "0"},
		{"name", dassets.DisplayName(id.Name)}, {"hexname", ""}, {"bechName", dassets.Fingerprint(id)},
		{"policyID", hex.EncodeToString(id.Policy[:])}, {"policyValidBeforeSlot", ""},
		{"subject", dassets.Subject(id)}, {"sequenceNumber", "0"},
		{"lastUpdate", now.Format(time.RFC1123Z)}, {"lastAction", "update Asset-File"},
	} {
		if !have[kv[0]] {
			r.Set(kv[0], kv[1])
		}
	}
	return r
}

// Run generates the entry.
//
// Decisions: upstream locks the record before the fields are validated, so a
// mistake leaves a locked file the operator must unlock; here nothing is
// written until the entry is built and signed, and the record and the
// submission file are written together (SPO-12a-OUT-002, SPO-12a-OUT-003). The
// unused TTL query of SPO-12a-IN-004 is not made.
//
// spec: SPO-12a-IF-001, SPO-12a-IF-002, SPO-12a-IN-002, SPO-12a-IN-003, SPO-12a-IN-004, SPO-12a-OUT-001, SPO-12a-OUT-002
// spec: SPO-12a-OUT-003, SPO-12a-OUT-004, SPO-12a-INV-001, SPO-12a-INV-002, SPO-12a-SEC-001, SPO-12a-SEC-002
func (uc GenerateTokenMetadata) Run(ctx context.Context, req GenerateRequest) (Generated, error) {
	if uc.Store == nil || uc.Signers == nil || uc.Clock == nil {
		return Generated{}, fmt.Errorf("%w: a store, a signer directory and a clock are needed", ErrMisconfigured)
	}
	if len(req.Set) == 0 {
		return uc.generate(ctx, req.Asset)
	}
	res, err := uc.edit(ctx, req.Asset, req.Set)
	if err != nil {
		return Generated{}, err
	}
	signed, err := uc.generate(ctx, req.Asset)
	if err != nil {
		return res, err
	}
	signed.Edit = res.Edit
	return signed, nil
}

func recordRef(ref dassets.Ref) ports.NamedRef {
	return ports.NamedRef{Name: dassets.RecordName(ref.Policy, ref.Asset), Kind: ports.AssetFile}
}

// edit stores the fields, in a new record when there is none. The record is
// looked for in the transaction that writes, so one that appeared since the
// first look is edited and not replaced. The values are the operator's own
// words; they are validated when the entry is built.
//
// spec: SPO-Xconfirm-INV-803
func (uc GenerateTokenMetadata) edit(ctx context.Context, asset string, set map[string]string) (Generated, error) {
	for k, v := range set {
		if !slices.Contains(Fields(), k) || strings.ContainsAny(v, "\r\n") {
			return Generated{}, fmt.Errorf("%s is not a field of the registry entry, or its value is not one line", k)
		}
	}
	ref, err := dassets.ParseRef(asset)
	if err != nil {
		return Generated{}, err
	}
	res := Generated{Record: recordRef(ref)}
	var have bool
	if err := uc.Store.View(ctx, func(r ports.NamedReader) (err error) { have, err = r.Exists(res.Record); return err }); err != nil {
		return Generated{}, err
	}
	var fresh dassets.Record
	if !have {
		// a record is made for a policy that can sign, and for no other
		p, err := uc.look(ctx, asset)
		if err != nil {
			return Generated{}, err
		}
		fresh, res.Subject = p.first(), dassets.Subject(p.asset)
	}
	if err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		res.Edit = Edit{}
		rec := fresh
		b, err := w.Get(res.Record)
		switch {
		case errors.Is(err, ports.ErrNotFound) && !have:
			res.Edit.Created = true
		case err != nil:
			return err
		default:
			if rec, err = dassets.ParseRecord(b); err != nil {
				return fmt.Errorf("%s: %w", res.Record, err)
			}
		}
		for _, f := range Fields() {
			if v, ok := set[f]; ok {
				rec.Set(f, v)
			}
		}
		res.Edit.Done = true
		return w.Put(res.Record, rec.Marshal())
	}); err != nil {
		return Generated{}, err
	}
	return res, nil
}

// looked is what the store says of an asset before anything is written.
type looked struct {
	asset    chain.AssetID
	name     dassets.Name
	record   ports.NamedRef
	recBytes []byte
	haveRec  bool
	script   []byte
	key      custody.KeyRef
	vkey     [32]byte
	hasVKey  bool
	now      time.Time
}

func (l looked) first() dassets.Record {
	return firstRun(l.asset, l.name, dassets.ValidBefore(dassets.Expiry(l.script)), l.now)
}

// look reads the policy and the record, and has the signing plan refuse a key
// that cannot sign.
func (uc GenerateTokenMetadata) look(ctx context.Context, assetArg string) (looked, error) {
	ref, err := dassets.ParseRef(assetArg)
	if err != nil {
		return looked{}, err
	}
	name, err := dassets.ParseName(ref.Asset)
	if err != nil {
		return looked{}, err
	}
	policyName, err := assets.PolicyName(ref.Policy)
	if err != nil {
		return looked{}, err
	}
	recRef := recordRef(ref)

	var script []byte
	var idHex string
	var recBytes []byte
	var haveRec, hasVKey bool
	var keyRef custody.KeyRef
	var policyVKey [32]byte
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		get := func(k ports.Kind) ([]byte, error) {
			v, err := r.Get(ports.NamedRef{Name: policyName, Kind: k})
			if errors.Is(err, ports.ErrNotFound) {
				return nil, fmt.Errorf("%w: %s.%s is missing", ErrPolicyFiles, policyName, k)
			}
			return v, err
		}
		id, err := get(ports.PolicyID)
		if err != nil {
			return err
		}
		idHex = strings.TrimSpace(string(id))
		if script, err = get(ports.PolicyScript); err != nil {
			return err
		}
		// The policy key's identity is resolved once, here; which signer
		// answers for it is the directory's business (SPO-12a-IN-002).
		var held bool
		if keyRef, held, err = keyring.ResolveHeld(r, custody.RolePolicy, policyName); err != nil {
			return err
		}
		if !held {
			return fmt.Errorf("%w: %s.policy.skey is missing", ErrPolicyFiles, policyName)
		}
		// The policy's verification key, when the store has one, is the
		// identity demanded of the signer (hasVKey).
		if vk, err := r.Get(ports.NamedRef{Name: policyName, Kind: ports.PolicyVKey}); err == nil {
			if policyVKey, err = cose.VKeyFromEnvelope(vk); err != nil {
				return fmt.Errorf("%s.policy.vkey: %w", policyName, err)
			}
			hasVKey = true
		} else if !errors.Is(err, ports.ErrNotFound) {
			return err
		}
		recBytes, err = r.Get(recRef)
		switch {
		case err == nil:
			haveRec = true
		case errors.Is(err, ports.ErrNotFound):
			err = nil
		}
		return err
	}); err != nil {
		return looked{}, err
	}

	if _, err := keyport.PlanSignatures(uc.Signers, []custody.Slot{{
		Label: "sign the token-registry entry", Key: keyRef,
		Demand: custody.Demand{Role: custody.RolePolicy, Operation: custody.OpSignRegistryEntry},
	}}); err != nil {
		return looked{}, err
	}

	var asset chain.AssetID
	pid, err := hex.DecodeString(idHex)
	if err != nil || len(pid) != 28 {
		return looked{}, fmt.Errorf("%w: %s.policy.id is not a 56-digit policy id", ErrPolicyFiles, policyName)
	}
	copy(asset.Policy[:], pid)
	asset.Name = name.Bytes
	return looked{asset: asset, name: name, record: recRef, recBytes: recBytes, haveRec: haveRec,
		script: script, key: keyRef, vkey: policyVKey, hasVKey: hasVKey, now: uc.Clock.Now()}, nil
}

func (uc GenerateTokenMetadata) generate(ctx context.Context, assetArg string) (Generated, error) {
	l, err := uc.look(ctx, assetArg)
	if err != nil {
		return Generated{}, err
	}
	recRef, asset, now, keyRef, script := l.record, l.asset, l.now, l.key, l.script

	// First run: create the record and stop (SPO-12a-OUT-001).
	if !l.haveRec {
		rec := l.first()
		if err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
			if ok, err := w.Exists(recRef); err != nil || ok {
				if err == nil {
					err = ports.ErrConflict
				}
				return err
			}
			return w.Put(recRef, rec.Marshal())
		}); err != nil {
			return Generated{}, err
		}
		return Generated{Created: true, Record: recRef, Subject: dassets.Subject(asset)}, nil
	}

	rec, err := dassets.ParseRecord(l.recBytes)
	if err != nil {
		return Generated{}, fmt.Errorf("%s: %w", recRef, err)
	}
	rec = normalise(rec, asset, now)

	// The subject and the sequence number are the record's (SPO-12a-INV-001).
	subject := rec.Get("subject")
	if err := tokenmeta.CheckSubject(subject); err != nil {
		return Generated{}, fmt.Errorf("%s: the record's subject: %w", recRef, err)
	}
	seqText := rec.Get("sequenceNumber")
	if seqText == "" || strings.Trim(seqText, "0123456789") != "" {
		return Generated{}, fmt.Errorf("%w: %q", ErrBadSequence, seqText)
	}
	prev, err := strconv.ParseUint(seqText, 10, 63)
	if err != nil {
		return Generated{}, fmt.Errorf("%w: %q", ErrBadSequence, seqText)
	}
	seq := prev + 1

	f := tokenmeta.Fields{
		Name: rec.Get("metaName"), Description: rec.Get("metaDescription"),
		Ticker: rec.Get("metaTicker"), URL: rec.Get("metaUrl"), Decimals: rec.Get("metaDecimals"),
	}
	if path := rec.Get("metaLogoPNG"); path != "" {
		if uc.Logos == nil {
			return Generated{}, ErrNoLogoSource
		}
		png, err := uc.Logos.ReadLogoFile(path)
		if err != nil {
			return Generated{}, fmt.Errorf("%w: %v", ErrLogoFile, err)
		}
		f.Logo = png
	}
	if err := f.Validate(); err != nil {
		return Generated{}, err
	}

	sg, err := uc.Signers.SignerFor(keyRef)
	if err != nil {
		return Generated{}, err
	}
	signer, ok := sg.(assetport.RegistrySigner)
	if !ok {
		return Generated{}, ErrNoSigner
	}
	key, err := custody.As[custody.Policy](keyRef)
	if err != nil {
		return Generated{}, err
	}
	demanded, err := demandedPolicyKeys(l.hasVKey, l.vkey, script)
	if err != nil {
		return Generated{}, err
	}
	entry, err := tokenmeta.Build(subject, script, f, seq, func(msgs [][32]byte) ([]tokenmeta.Attestation, error) {
		got, err := signer.SignRegistryMessages(ctx, key, msgs)
		if err != nil {
			return nil, fmt.Errorf("sign the registry entry: %w", err)
		}
		if len(got) != len(msgs) {
			return nil, fmt.Errorf("%w: %d attestations for %d messages", tokenmeta.ErrSigner, len(got), len(msgs))
		}
		out := make([]tokenmeta.Attestation, len(got))
		for i, a := range got {
			if err := verifyAttestation(msgs[i], a, demanded); err != nil {
				return nil, fmt.Errorf("%w: attestation %d: %v", tokenmeta.ErrSigner, i, err)
			}
			out[i] = tokenmeta.Attestation{PublicKey: a.PublicKey, Signature: a.Signature}
		}
		return out, nil
	})
	if err != nil {
		return Generated{}, err
	}

	rec.Set("sequenceNumber", strconv.FormatUint(seq, 10))
	rec.Set("lastUpdate", now.Format(time.RFC1123Z))
	rec.Set("lastAction", "created Token-Registry-JSON")
	file := ports.NamedRef{Name: subject, Kind: ports.TokenRegistration}
	// The signature was made outside of a transaction. A record that changed in the
	// meantime (a settled mint, another run) is not written over: the entry was
	// made from other fields, or has a sequence number that is taken.
	//
	// spec: SPO-Xconfirm-INV-803
	if err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		cur, err := w.Get(recRef)
		if err != nil && !errors.Is(err, ports.ErrNotFound) {
			return err
		}
		if err != nil || !bytes.Equal(cur, l.recBytes) {
			return fmt.Errorf("%w (%s)", ErrRecordChanged, recRef)
		}
		if err := w.Put(recRef, rec.Marshal()); err != nil {
			return err
		}
		return w.Put(file, entry.JSON())
	}); err != nil {
		return Generated{}, err
	}
	return Generated{Record: recRef, Subject: subject, Sequence: seq, Entry: entry, File: file}, nil
}

// demandedPolicyKeys is the set of identities the policy signer may answer
// with: the policy's own verification key when the workspace holds it, else
// the key hashes of the policy script's signature leaves.
func demandedPolicyKeys(hasVKey bool, vkey [32]byte, script []byte) ([]identity.Ref, error) {
	if hasVKey {
		id, err := identity.KeyHashOf(vkey[:])
		return []identity.Ref{id}, err
	}
	hashes, err := tokenmeta.PolicyKeyHashes(script)
	if err != nil {
		return nil, err
	}
	out := make([]identity.Ref, 0, len(hashes))
	for _, h := range hashes {
		id, err := identity.NewRef(identity.KindKeyHash, h[:])
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// verifyAttestation accepts an attestation only through custody's verifier,
// against one of the demanded identities.
func verifyAttestation(msg [32]byte, a assetport.RegistryAttestation, demanded []identity.Ref) error {
	err := custody.ErrMessageKey
	for _, want := range demanded {
		if err = custody.VerifyRegistryAttestation(msg, a.PublicKey, a.Signature, want); err == nil {
			return nil
		}
	}
	return err
}
