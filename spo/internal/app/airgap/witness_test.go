package airgap

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/adapters/transferfile"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// request makes a witness file for a small payment, and the key that is asked for.
type request struct {
	network       byte
	fee, ttl, fil uint64 // fil is the ttl that the file states
	name, ticker  string
	id            uint64
	key           byte
}

func newRequest() request {
	return request{fee: 170_000, ttl: 5000, fil: 5000, name: "quartz.node", ticker: "ballot", id: 1_700_000_000, key: 7}
}

func (r request) priv() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune(r.key)), 32)))
}

func (r request) file(t testing.TB) (tf pool.TransferFile, tx []byte) {
	t.Helper()
	addr := append([]byte{0x60 | r.network}, make([]byte, 28)...)
	enc, err := cbor.CanonicalEncOptions().EncMode() // the same bytes every time
	if err != nil {
		t.Fatal(err)
	}
	tx, err = enc.Marshal([]any{map[int]any{0: []any{[]any{make([]byte, 32), 0}}, 1: []any{[]any{addr, 5_000_000}}, 2: r.fee, 3: r.ttl}, map[int]any{}, true, nil})
	if err != nil {
		t.Fatal(err)
	}
	pub := r.priv().Public().(ed25519.PublicKey)
	vk := `{"type":"StakePoolVerificationKey_ed25519","description":"","cborHex":"5820` + hex.EncodeToString(pub) + `"}`
	return pool.TransferFile{ID: r.id, TTL: r.fil, Type: signing.GenericTransaction, PoolFile: "quartz", PoolMetaTicker: r.ticker, SigningName: r.name,
		SigningVKey: json.RawMessage(vk), TxBody: json.RawMessage(pool.TxEnvelope(tx))}, tx
}

// signed is the file with a witness by the key by, over the transaction itself.
func (r request) signed(t testing.TB, by ed25519.PrivateKey) []byte {
	t.Helper()
	tf, tx := r.file(t)
	id, err := native.Ledger{}.TransactionID(tx)
	if err != nil {
		t.Fatal(err)
	}
	var w txbuild.Witness
	copy(w.VKey[:], by.Public().(ed25519.PublicKey))
	copy(w.Signature[:], ed25519.Sign(by, id[:]))
	tf.SignedWitness, tf.DateSigned = pool.WitnessEnvelope(w), "now"
	return tf.Render()
}

func (r request) open(t testing.TB) []byte { tf, _ := r.file(t); return tf.Render() }

// bag is a transfer file with these attachments.
func bag(t testing.TB, files map[string][]byte) (*transferfile.File, CarriedWitnesses) {
	t.Helper()
	b, err := transfer.Parse([]byte(`{"protocol":{"parameters":{"a":1},"era":"conway"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for k, c := range files {
		if err := b.Attach(k, c, "d"); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f := &transferfile.File{Path: filepath.Join(t.TempDir(), "offlineTransfer.json")}
	if err := os.WriteFile(f.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return f, CarriedWitnesses{Bundle: f, TxIDs: native.Ledger{}, Viewer: native.TxViewer{}}
}

// Whatever is attached under the name of a witness file is a claim: the list says
// signed only when the witness verifies over the transaction with the key that is
// asked for, and says why it refuses the rest.
//
// spec: SPO-Xparty-SEC-581, SPO-Xparty-SEC-582
func TestCarriedWitnessesAreJudged(t *testing.T) {
	good := newRequest()
	stranger := good
	stranger.key = 9
	mainnet, ttl, other := good, good, good
	mainnet.network = 1
	ttl.fil++
	other.name = "bob.staking"
	broken := []byte(strings.Replace(string(good.signed(t, good.priv())), `"quartz.node"`, `"quartz.node" `, 1))
	// the signature of one transaction put beside another
	moved, _ := pool.ParseTransferFile(good.signed(t, good.priv()))
	richer := good
	richer.fee = 90_000_000
	rf, _ := richer.file(t)
	moved.TxBody = rf.TxBody

	for name, c := range map[string]struct {
		files  map[string][]byte
		key    string
		signed bool
		why    string
	}{
		"open":                {map[string][]byte{"a.witness": good.open(t)}, "a.witness", false, ""},
		"signed":              {map[string][]byte{"a.witness": good.signed(t, good.priv())}, "a.witness", true, ""},
		"spaces":              {map[string][]byte{"a.witness": broken}, "a.witness", true, ""},
		"another key signed":  {map[string][]byte{"a.witness": good.signed(t, stranger.priv())}, "a.witness", false, "does not verify"},
		"another transaction": {map[string][]byte{"a.witness": moved.Render()}, "a.witness", false, "does not verify"},
		"another network":     {map[string][]byte{"a.witness": mainnet.open(t)}, "a.witness", false, "network"},
		"another validity":    {map[string][]byte{"a.witness": ttl.open(t)}, "a.witness", false, "validity"},
		"no witness file":     {map[string][]byte{"a.witness": []byte("hello")}, "a.witness", false, "JSON"},
		"asked twice":         {map[string][]byte{"a.witness": good.open(t), "b.witness": richer.open(t)}, "a.witness", false, "same signature"},
		"asked twice, second": {map[string][]byte{"a.witness": good.open(t), "b.witness": good.signed(t, good.priv())}, "b.witness", true, "same signature"},
		"a path":              {map[string][]byte{"./a.witness": good.open(t), "readme": []byte("x")}, "./a.witness", false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, uc := bag(t, c.files)
			all, err := uc.Run(bg)
			if err != nil {
				t.Fatal(err)
			}
			for _, got := range all {
				if got.Key != c.key {
					continue
				}
				if got.Signed != c.signed || (got.Err == nil) != (c.why == "") || got.Err != nil && !strings.Contains(got.Err.Error(), c.why) {
					t.Errorf("signed %v, err %v", got.Signed, got.Err)
				}
				return
			}
			t.Errorf("not listed: %+v", all)
		})
	}
	// Two signatures that are asked for in two transactions are no repetition, and a
	// refused one does not take the others with it.
	_, uc := bag(t, map[string][]byte{"a.witness": good.open(t), "b.witness": other.open(t), "c.witness": []byte("{}")})
	all, err := uc.Run(bg)
	if err != nil || len(all) != 3 || all[0].Err != nil || all[1].Err != nil || all[2].Err == nil {
		t.Errorf("%+v %v", all, err)
	}
}

// A repeated or refused request reaches no signer, an answer goes where the request
// was, and nothing is overwritten that changed meanwhile.
//
// spec: SPO-Xparty-IF-580, SPO-Xparty-SEC-582
func TestSignCarried(t *testing.T) {
	r := newRequest()
	second := r
	second.name = "bob.staking"
	run := func(files map[string][]byte, which string, during func(*transferfile.File)) (int, *transferfile.File, error) {
		f, list := bag(t, files)
		asked := 0
		_, err := SignCarried{List: list, Bundle: f, Clock: &clock{}, Sign: func(context.Context, []byte) ([]byte, error) {
			asked++
			if during != nil {
				during(f)
			}
			return r.signed(t, r.priv()), nil
		}}.Run(bg, which)
		return asked, f, err
	}
	two := map[string][]byte{"a.witness": r.open(t), "b.witness": second.open(t)}
	if n, _, err := run(two, "", nil); !errors.Is(err, ErrWhichRequest) || n != 0 {
		t.Errorf("several open: %v", err)
	}
	for which, c := range map[string]struct {
		files map[string][]byte
		want  error
	}{
		"nobody": {two, ErrNoRequest},
		"":       {map[string][]byte{"a.witness": r.signed(t, r.priv())}, ErrNoRequest},
		"a":      {map[string][]byte{"a.witness": r.signed(t, r.priv())}, ErrCarriedSigned},
		"b":      {map[string][]byte{"a.witness": r.open(t), "b.witness": r.open(t)}, ErrRepeated},
	} {
		if n, _, err := run(c.files, which, nil); !errors.Is(err, c.want) || n != 0 {
			t.Errorf("%q: %v, asked %d", which, err, n)
		}
	}
	n, f, err := run(two, "a", nil)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	all, err := CarriedWitnesses{Bundle: f, TxIDs: native.Ledger{}, Viewer: native.TxViewer{}}.Run(bg)
	if err != nil || len(all) != 2 || !all[0].Signed || all[1].Signed {
		t.Errorf("%+v %v", all, err)
	}
	_, f, err = run(two, "a", func(f *transferfile.File) {
		_ = f.MutateBundle(bg, func(b *transfer.Bundle) error { return b.Attach("a.witness", second.open(t), "d") })
	})
	if !errors.Is(err, transfer.ErrAttachmentChanged) {
		t.Errorf("changed under the question: %v", err)
	}
	b, _, _ := f.ReadBundle(bg)
	if c, _ := b.WitnessContent("a.witness"); string(c) != string(second.open(t)) {
		t.Error("the other request was overwritten")
	}
}

// What the collection takes leaves the transfer file, what it refuses stays, and an
// attachment that is not signed or does not verify never reaches the collection.
//
// spec: SPO-Xparty-IF-581, SPO-Xparty-SEC-581, SPO-Xparty-INV-583
func TestImportCarried(t *testing.T) {
	r, second, third, fourth := newRequest(), newRequest(), newRequest(), newRequest()
	second.name, third.name, fourth.name = "bob.staking", "carol.staking", "dave.staking"
	stranger := newRequest()
	stranger.key = 9
	f, list := bag(t, map[string][]byte{"a.witness": r.signed(t, r.priv()), "b.witness": second.signed(t, second.priv()), "c.witness": third.open(t),
		"d.witness": fourth.signed(t, stranger.priv()), "note.txt": []byte("x")})
	no := errors.New("not of this collection")
	var offered []string
	res, err := ImportCarried{List: list, Bundle: f, Clock: &clock{}, Import: func(_ context.Context, c CarriedWitness) (bool, error) {
		offered = append(offered, c.Key)
		if c.Key == "b.witness" {
			return false, no
		}
		return false, nil
	}}.Run(bg, nil)
	if !errors.Is(err, ErrCarriedIncomplete) || !errors.Is(err, no) || len(res) != 3 || strings.Join(offered, " ") != "a.witness b.witness" {
		t.Fatalf("%+v %v, offered %v", res, err, offered)
	}
	b, _, _ := f.ReadBundle(bg)
	files, _ := b.Files()
	var left []string
	for _, x := range files {
		left = append(left, x.Key)
	}
	if got := strings.Join(left, " "); got != "b.witness c.witness d.witness note.txt" {
		t.Errorf("left: %s", got)
	}
	if in, _ := b.Info(); in.LastAction != "imported witness file 'a.witness'" {
		t.Errorf("history: %q", in.LastAction)
	}
}

// spec: SPO-Xparty-IF-580
func TestPutWitness(t *testing.T) {
	r := newRequest()
	stale := r
	stale.fee++
	f, _ := bag(t, map[string][]byte{"old.witness": stale.open(t), "done.witness": r.signed(t, r.priv())})
	put := PutWitness{Bundle: f, Clock: &clock{}}
	for i, c := range []struct {
		name string
		want PutOutcome
		err  error
	}{{"a.witness", PutAdded, nil}, {"a.witness", PutUnchanged, nil}, {"old.witness", PutReplaced, nil}, {"done.witness", "", ErrCarriedSigned}, {"a.txt", "", ErrMisconfigured}} {
		tf, _ := r.file(t)
		tf.DateCreated = fmt.Sprint("second ", i) // no request is made in the same second
		if got, err := put.Run(bg, c.name, tf.Render()); got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
	none := PutWitness{Bundle: &transferfile.File{Path: filepath.Join(t.TempDir(), "none.json")}}
	if _, err := none.Run(bg, "a.witness", r.open(t)); !errors.Is(err, transfer.ErrNoFile) {
		t.Errorf("no transfer file: %v", err)
	}
}

// Any bytes in the place of a witness file: no panic, and never signed without a
// witness that verifies over the transaction shown.
//
// spec: SPO-Xparty-SEC-581
func FuzzCarriedWitness(f *testing.F) {
	r := newRequest()
	f.Add(r.open(f))
	f.Add(r.signed(f, r.priv()))
	f.Add([]byte(`{"id":1,"ttl":2,"signing-name":"x","txBody":{"type":"","cborHex":"84"}}`))
	uc := CarriedWitnesses{TxIDs: native.Ledger{}, Viewer: native.TxViewer{}}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		c := CarriedWitness{File: raw}
		if c.Err = uc.read(&c); c.Err != nil && c.Signed {
			t.Fatal("signed and refused")
		}
		if !c.Signed {
			return
		}
		w, err := pool.ParseWitnessEnvelope(c.Request.SignedWitness)
		if err != nil || !ed25519.Verify(w.VKey[:], c.TxID[:], w.Signature[:]) || c.TxID == (chain.TxID{}) {
			t.Fatalf("called signed: %v", err)
		}
	})
}
