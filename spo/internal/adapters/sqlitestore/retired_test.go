package sqlitestore

import (
	"context"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// A workspace written while the relay client existed holds its record kinds:
// the list of relays and a sealed address for each. Such a workspace opens,
// lists, verifies and exports as before, and the bytes are kept as they are. The
// kinds are written here by their stored names, not by the constants, so a change
// of a name fails too.
//
// spec: SPO-Xparty-INV-043
func TestAWorkspaceWithTheRetiredRelayKindsStaysUsable(t *testing.T) {
	s, path, _ := scratch(t)
	list, addr, own := rf("default", "relay.list"), rf("home", "relay.addr"), rf("self", "relay.own")
	put(t, s, list, `{"v":1,"relays":[{"name":"home"}]}`)
	putSecret(t, s, addr, "tc-address-with-a-pre-shared-key")
	put(t, s, own, `{"v":1}`)
	put(t, s, counter, "1")
	s.Close()

	pw := passphrase(testPass)
	defer pw.Destroy()
	s2, err := Open(path, pw)
	if err != nil {
		t.Fatalf("the workspace does not open: %v", err)
	}
	t.Cleanup(func() { s2.Close() })
	refs, err := s2.ListRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[ports.Kind]bool{}
	for _, r := range refs {
		seen[r.Kind] = true
	}
	for _, r := range []ports.Ref{list, addr, own, counter} {
		if !seen[r.Kind] {
			t.Errorf("%s is not listed", r.Kind)
		}
	}
	if b, err := get(s2, list); err != nil || string(b) != `{"v":1,"relays":[{"name":"home"}]}` {
		t.Errorf("the list: %q %v", b, err)
	}
	if v, err := openString(t, s2, addr); err != nil || v != "tc-address-with-a-pre-shared-key" {
		t.Errorf("the address does not open as the secret it is: %v", err)
	}
	if err := s2.VerifyPayloads(ctx); err != nil {
		t.Errorf("verify: %v", err)
	}
	s2.Close()
	rep, err := VerifyFileDetailed(path, pw)
	if err != nil {
		t.Fatalf("verify of the file: %v", err)
	}
	if got := strings.Join(rep.Notices, "\n"); !strings.Contains(got, "2 record(s) of the removed relay client") || !strings.Contains(got, "spo store purge-retired") {
		t.Errorf("verify does not mention the retired records: %q", got)
	}
	m, err := TakeExport(context.Background(), path, SnapshotCredential{Passphrase: pw})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	m.Sealer.Close()

	for k, retired := range map[ports.Kind]bool{"relay.list": true, "relay.addr": true, "relay.own": false} {
		if !k.Known() || k.Retired() != retired {
			t.Errorf("%s: known %v, retired %v", k, k.Known(), k.Retired())
		}
	}
	if !ports.RetiredRelayAddr.Secret() || ports.RetiredRelayList.Secret() {
		t.Error("the secret class of a retired kind changed")
	}
}
