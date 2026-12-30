package parties_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

func seedEvents(t *testing.T, w *ws, evs []parties.Event) {
	t.Helper()
	raw, err := json.Marshal(evs)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.Update(ctx, func(w ports.NamedWriter) error {
		return w.Put(ports.NamedRef{Name: "log", Kind: ports.MultisigEvents}, raw)
	}); err != nil {
		t.Fatal(err)
	}
}

func countEvents(t *testing.T, w *ws) map[string]int {
	t.Helper()
	n := map[string]int{}
	if err := w.store.View(ctx, func(r ports.NamedReader) error {
		evs, err := parties.Events(r)
		for _, e := range evs {
			n[e.Peer+"/"+e.Kind]++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// What peers cause has a share of the audit log, and each sender a share of that.
// Whatever a peer sends, every kind with a new text each time, no entry of the
// operator's own and none of another sender goes out for it, and its own important
// entries are not pushed out by its own noise.
//
// spec: SPO-Xparty-INV-023
func TestAPeerHasAShareOfTheAuditLog(t *testing.T) {
	a := newWS(t)
	mallory, alice := party.Fingerprint{7}.String(), party.Fingerprint{9}.String()
	var seed []parties.Event
	for i := range parties.MaxSecurityEvents {
		seed = append(seed, parties.Event{At: a.clk.t, Kind: "request-approved", Peer: alice, Slot: i})
	}
	seed = append(seed, parties.Event{At: a.clk.t, Kind: "request-received", Peer: alice, Slot: 1}, parties.Event{At: a.clk.t, Kind: "rotation-received", Peer: mallory})
	for i := range parties.MaxRoutineEventsPerSender - 2 { // each append reads the whole log: begin near the edge
		seed = append(seed, parties.Event{At: a.clk.t, Kind: "proof-revoke-noted", Peer: mallory, Detail: fmt.Sprint("seed ", i)})
	}
	seedEvents(t, a, seed)
	if err := a.store.Update(ctx, func(w ports.NamedWriter) error {
		for i := range 10 {
			for _, e := range []parties.Event{
				{Kind: "proof-revoke-noted", Peer: mallory, Detail: fmt.Sprint(i)},
				{Kind: "late-response", Peer: mallory, Collection: fmt.Sprint(i)},
				{Kind: "outbox-item-delivered", Peer: hex.EncodeToString((&party.Fingerprint{7})[:]), Detail: fmt.Sprintf("HoldAnswer %d", i)},
			} {
				e.At = a.clk.t
				if err := parties.AppendEvent(w, e); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	n := countEvents(t, a)
	if n[alice+"/request-approved"] != parties.MaxSecurityEvents || n[alice+"/request-received"] != 1 || n[mallory+"/rotation-received"] != 1 {
		t.Fatalf("a peer pushed something out: %v", n)
	}
	total := 0
	for k, c := range n {
		if !strings.HasPrefix(k, alice) {
			total += c
		}
	}
	if total != parties.MaxRoutineEventsPerSender+1 {
		t.Fatalf("mallory has %d entries: %v", total, n)
	}
	for i := range parties.MaxEventsPerSender - 5 {
		seed = append(seed, parties.Event{At: a.clk.t, Kind: "request-received", Peer: mallory, Slot: i})
	}
	seedEvents(t, a, seed)
	if err := a.store.Update(ctx, func(w ports.NamedWriter) error {
		for i := range 20 {
			if err := parties.AppendEvent(w, parties.Event{At: a.clk.t, Kind: "request-received", Peer: mallory, Slot: 1000 + i}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	n = countEvents(t, a)
	if n[mallory+"/request-received"] > parties.MaxEventsPerSender || n[alice+"/request-received"] != 1 || n[alice+"/request-approved"] != parties.MaxSecurityEvents {
		t.Fatalf("%v", n)
	}
}

// When the peers' share is full, who uses most of it gives way.
//
// spec: SPO-Xparty-INV-023
func TestAFullShareTakesFromWhoHasMost(t *testing.T) {
	a := newWS(t)
	var seed []parties.Event
	quiet := party.Fingerprint{200}.String()
	seed = append(seed, parties.Event{At: a.clk.t, Kind: "request-received", Peer: quiet})
	for p := range 9 { // nine loud ones, more than fits
		for i := range parties.MaxEventsPerSender {
			seed = append(seed, parties.Event{At: a.clk.t, Kind: "request-received", Peer: party.Fingerprint{byte(p + 1)}.String(), Slot: i})
		}
	}
	seedEvents(t, a, seed)
	newcomer := party.Fingerprint{201}.String()
	if err := a.store.Update(ctx, func(w ports.NamedWriter) error {
		return parties.AppendEvent(w, parties.Event{At: a.clk.t, Kind: "request-received", Peer: newcomer})
	}); err != nil {
		t.Fatal(err)
	}
	n, total := countEvents(t, a), 0
	for _, c := range n {
		total += c
	}
	if total != parties.MaxPeerEvents || n[quiet+"/request-received"] != 1 || n[newcomer+"/request-received"] != 1 {
		t.Fatalf("%d entries: %v", total, n)
	}
}

// ownKinds are the events that need the operator, or this device, to act. A new kind
// goes here or among peerKinds of domain/party/events.go: an event that a peer can cause and that is
// taken for the operator's own would again let that peer push history out.
var ownKinds = strings.Fields(`
	approval-dropped collection-complete collection-opened
	hold-ended hold-granted identity-rotated invite-sealed link-card-imported link-card-made link-card-sealed mail-queued
	outbox-item-delivered outbox-item-dropped outbox-item-expired outbox-item-forgotten outbox-item-refused outbox-item-withdrawn
	party-access party-enrolled party-proof-cleared party-proof-set party-revoked party-rotated party-scope-changed
	proof-answered proof-asked request-approved request-decline-note request-declined
	request-not-created request-reviewed request-sealed request-voided rotation-rejected slot-assigned slot-unassigned`)

// spec: SPO-Xparty-INV-023
func TestEveryKindOfEventIsClassified(t *testing.T) {
	known := map[string]bool{}
	for _, k := range ownKinds {
		known[k] = true
	}
	for _, k := range parties.PeerKinds() {
		if known[k] {
			t.Errorf("%s is in both lists", k)
		}
		known[k] = true
	}
	kinds := regexp.MustCompile(`eventOf\([^,]+, "([a-z-]+)"|\bEvent\{[^}]*Kind: "([a-z-]+)"|\bkind = "([a-z-]+)"|s\.refused\(ctx, local, "([a-z-]+)"|kind, detail = "([a-z-]+)"|kind := "([a-z-]+)"|b\.event\(now, "([a-z-]+)"|\.Kind(?:, [^=]+)? = "([a-z-]+)"`)
	found := 0
	for _, dir := range []string{"../parties", "../multisig", "../mail", "../holding", "../freshproof", "../idrotation", "../peerlink", "../../domain/mail", "../../adapters/cli"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range kinds.FindAllStringSubmatch(string(b), -1) {
				k := strings.Join(m[1:], "")
				if !strings.Contains(k, "-") && k != "hello" || strings.HasSuffix(k, "-") {
					continue // another kind of kind, or the first half of one
				}
				found++
				if !known[k] {
					t.Errorf("%s: the event %q is neither the operator's own nor a peer's", filepath.Base(f), k)
				}
			}
		}
	}
	if found < 40 {
		t.Errorf("the check found only %d events", found)
	}
}
