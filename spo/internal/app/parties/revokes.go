package parties

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A revoke of a wallet proof (SPO-Xmail-IF-011): a wallet key withdraws what it
// said of one device, or of every device. It is the wallet's signature that
// counts, not who delivered it. A device can withdraw every proof made for itself
// with its own key (IF-061). It only takes a label away, so it takes effect on
// arrival; the wallet proof itself stays recorded and is shown as revoked.

var revokesRef = ports.NamedRef{Name: "revokes", Kind: ports.PeerProofs}

// Errors of a revoke.
var (
	// ErrRevokeUnknown: the wallet key vouches for no party enrolled here, so
	// there is nothing the revoke could withdraw.
	ErrRevokeUnknown = errors.New("the revoke is signed by a wallet key that vouches for no party enrolled here")
	// ErrProofRevoked: the wallet key withdrew the binding.
	ErrProofRevoked = errors.New("the wallet key or the device revoked this wallet proof: a new one must start after the revoke")
)

type storedRevoke struct {
	Wallet string `json:"wallet"`           // empty: the device's own revoke, of every key
	Device string `json:"device,omitempty"` // empty: every device of the key
	Before int64  `json:"before"`
}

// WalletRevokes is what the wallet keys withdrew.
type WalletRevokes struct{ list []storedRevoke }

// ReadRevokes reads the record.
func ReadRevokes(r ports.NamedReader) (WalletRevokes, error) {
	var out WalletRevokes
	b, err := r.Get(revokesRef)
	if errors.Is(err, ports.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out.list); err != nil {
		return out, fmt.Errorf("the record of wallet proof revokes is corrupt: %w", err)
	}
	return out, nil
}

func (v WalletRevokes) tombstones(k party.WalletKey, device party.Fingerprint) walletproof.Tombstones {
	t := walletproof.NoTombstones()
	for _, x := range v.list {
		if x.Wallet == "" { // the device's own
			if x.Device == hex.EncodeToString(device[:]) {
				t = t.Merge(walletproof.ScopeDevice, x.Before)
			}
			continue
		}
		if x.Wallet != hex.EncodeToString(k[:]) {
			continue
		}
		switch x.Device {
		case "":
			t = t.Merge(walletproof.ScopeAll, x.Before)
		case hex.EncodeToString(device[:]):
			t = t.Merge(walletproof.ScopePair, x.Before)
		}
	}
	return t
}

// Withdrawal is when a wallet proof was withdrawn, and by whom: the wallet key, or
// with ByDevice the device it was made for.
type Withdrawal struct {
	At       time.Time
	ByDevice bool
}

// Revoked reports that the wallet key or the device withdrew the binding.
//
// spec: SPO-Xmail-IF-011, SPO-Xmail-IF-061
func (v WalletRevokes) Revoked(p party.WalletProof) (Withdrawal, bool) {
	t := v.tombstones(p.WalletKey, p.Device)
	b := walletproof.Binding{Device: p.Device, From: p.From, Until: p.Until}
	if !walletproof.Invalidated(b, t) {
		return Withdrawal{}, false
	}
	wallet := t
	wallet.Device = walletproof.NoTombstone
	if walletproof.Invalidated(b, wallet) {
		return Withdrawal{At: time.Unix(max(t.Pair, t.All), 0).UTC()}, true
	}
	return Withdrawal{At: time.Unix(t.Device, 0).UTC(), ByDevice: true}, true
}

// Check is ErrProofRevoked for a binding that a revoke covers.
func (v WalletRevokes) Check(p party.WalletProof) error {
	if _, gone := v.Revoked(p); gone {
		return ErrProofRevoked
	}
	return nil
}

// VerifyWalletRevoke verifies a wallet-signed revoke on the clock.
func VerifyWalletRevoke(statement, key []byte, now time.Time) (walletproof.VerifiedRevoke, error) {
	st, err := walletproof.ParseStatement(statement)
	if err != nil {
		return walletproof.VerifiedRevoke{}, err
	}
	vkey, err := walletproof.ParseCOSEKey(key)
	if err != nil {
		return walletproof.VerifiedRevoke{}, err
	}
	return walletproof.VerifyRevoke(st, vkey, now.Unix(), walletproof.DefaultPolicy())
}

// RecordRevoke records a verified revoke inside the caller's transaction and
// returns the local names of the parties whose recorded wallet proof it ends.
// offered reports a wallet key that this device holds an offer of; a revoke of a
// key that vouches for no enrolled party and has no offer is ErrRevokeUnknown. A
// repeat, or one that is older than the recorded one, changes nothing.
//
// A peer can offer proofs of ever new keys and revoke them for ever new devices.
// So that this cannot make the record grow, of the revokes by keys that no
// recorded wallet proof names only the newest maxLooseRevokes are kept: without
// one, an older binding can be offered again, and the operator still decides. A
// revoke by a key of a recorded proof is never dropped for room.
//
// spec: SPO-Xmail-IF-011, SPO-Xmail-SEC-003
func RecordRevoke(w ports.NamedWriter, ps []party.Party, vr walletproof.VerifiedRevoke, offered func(party.WalletKey) bool, now time.Time) ([]string, error) {
	k, rv := party.WalletKey(vr.Key()), vr.Revoke()
	concerns := func(p party.Party) bool {
		return p.Active() && p.Proof != nil && p.Proof.WalletKey == k && (rv.All || rv.Device == p.Fingerprint)
	}
	if !slices.ContainsFunc(ps, concerns) && !offered(k) {
		return nil, ErrRevokeUnknown
	}
	add := storedRevoke{Wallet: hex.EncodeToString(k[:]), Before: rv.NotBefore}
	if !rv.All {
		add.Device = hex.EncodeToString(rv.Device[:])
	}
	return addRevoke(w, ps, add, concerns, now)
}

// RecordDeviceRevoke records a revoke that an enrolled device signed for itself, as
// RecordRevoke does one of a wallet key. A device has one entry at most, so what it
// sends cannot make the record grow.
//
// spec: SPO-Xmail-IF-061
func RecordDeviceRevoke(w ports.NamedWriter, ps []party.Party, vr walletproof.VerifiedDeviceRevoke, now time.Time) ([]string, error) {
	fp := vr.Device()
	add := storedRevoke{Device: hex.EncodeToString(fp[:]), Before: vr.NotBefore()}
	return addRevoke(w, ps, add, func(p party.Party) bool { return p.Active() && p.Proof != nil && p.Fingerprint == fp }, now)
}

func addRevoke(w ports.NamedWriter, ps []party.Party, add storedRevoke, concerns func(party.Party) bool, now time.Time) ([]string, error) {
	all, err := ReadRevokes(w)
	if err != nil {
		return nil, err
	}
	before := map[party.Fingerprint]bool{}
	for _, p := range ps {
		if concerns(p) {
			_, before[p.Fingerprint] = all.Revoked(*p.Proof)
		}
	}
	all.list = slices.DeleteFunc(all.list, func(x storedRevoke) bool { return walletproof.TombstoneExpired(x.Before, now.Unix()) })
	if i := slices.IndexFunc(all.list, func(x storedRevoke) bool { return x.Wallet == add.Wallet && x.Device == add.Device }); i >= 0 {
		all.list[i].Before = walletproof.MergeTombstone(all.list[i].Before, add.Before)
	} else {
		all.list = append(all.list, add)
	}
	all.dropLoose(ps)
	b, err := json.Marshal(all.list)
	if err != nil {
		return nil, err
	}
	if err := w.Put(revokesRef, b); err != nil {
		return nil, err
	}
	var names []string
	for _, p := range ps {
		if concerns(p) && !before[p.Fingerprint] { // what was withdrawn already ends once
			if _, gone := all.Revoked(*p.Proof); gone {
				names = append(names, p.Name)
			}
		}
	}
	return names, nil
}

// maxLooseRevokes bounds the revokes by keys that no recorded wallet proof names.
const maxLooseRevokes = 256

// dropLoose removes the oldest revokes above maxLooseRevokes.
func (v *WalletRevokes) dropLoose(ps []party.Party) {
	loose := func(x storedRevoke) bool {
		return !slices.ContainsFunc(ps, func(p party.Party) bool {
			if x.Wallet == "" {
				return p.Active() && hex.EncodeToString(p.Fingerprint[:]) == x.Device
			}
			return p.Proof != nil && hex.EncodeToString(p.Proof.WalletKey[:]) == x.Wallet
		})
	}
	n := -maxLooseRevokes
	for _, x := range v.list {
		if loose(x) {
			n++
		}
	}
	v.list = slices.DeleteFunc(v.list, func(x storedRevoke) bool {
		if n <= 0 || !loose(x) {
			return false
		}
		n--
		return true
	})
}

// CheckOffer is the whole check of a binding that a party offered for its own
// device: the evidence of SPO-Xparty-PRE-008 on the clock for fp, and the key
// against the registry as it is. It changes nothing.
func (c ProofCheck) CheckOffer(ctx context.Context, ev *BindingEvidence, fp party.Fingerprint, existing []party.Party, now time.Time) (party.WalletProof, BindingView, error) {
	got, shared, err := c.check(ctx, ev, fp, existing, now)
	if err != nil {
		return party.WalletProof{}, BindingView{}, err
	}
	return got.Proof, viewOf(got, shared), nil
}

// OfferedProof is a binding a party offered, checked against what is recorded
// for it: same reports that it is the recorded one.
func OfferedProof(v WalletRevokes, cur *party.WalletProof, next party.WalletProof) (same bool, err error) {
	if err := v.Check(next); err != nil {
		return false, err
	}
	return peerproof.CheckUpdate(cur, next)
}
