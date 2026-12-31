package cli

import (
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/test/fakelink"
)

// Three devices: what one does for a request reaches the device that asked and no
// other, and what a peer says of a request that was not sent to them is not shown.
//
// spec: SPO-Xmail-SEC-724, SPO-Xpeerlink-SEC-214
func TestAnActivityReachesOnlyItsPeer(t *testing.T) {
	hub := fakelink.NewHub()
	lead, ana, ben := party.Fingerprint{1}, party.Fingerprint{2}, party.Fingerprint{3}
	names := map[party.Fingerprint]string{lead: "lead", ana: "ana", ben: "ben"}
	desk := func(self party.Fingerprint, on string) *liveDesk {
		others := map[string]party.Fingerprint{}
		for fp, n := range names {
			if fp != self {
				others[n] = fp
			}
		}
		l := hub.Link(self, others)
		l.Activity = on == "on"
		t.Cleanup(func() { l.Close() })
		return &liveDesk{link: l, r: &partyRun{o: WireOptions{Config: WorkspaceConfig{TUI: &TUIConfig{Activity: on}}}}}
	}
	dl, da, db := desk(lead, "on"), desk(ana, "on"), desk(ben, "on")
	hexOf := func(b []byte) string { return hex.EncodeToString(b) }
	req := party.MessageID{7}
	id := hexOf(req[:])
	dl.noteRequests(names, nil, []multisig.OutItem{{ID: id, To: hexOf(ana[:]), Type: string(party.TypeSigningRequest)}})
	da.noteRequests(names, []uidesk.Item{{ID: "request " + id, Kind: uidesk.Request, Peer: "lead"}}, nil)

	says := func(l *liveDesk) []uidesk.Doing { return l.doing(time.Now()) }
	da.tell(uidesk.Doing{What: uidesk.DoingSigning, Request: id})
	if got := says(dl); !slices.Equal(got, []uidesk.Doing{{What: uidesk.DoingSigning, Peer: hexOf(ana[:]), Request: id}}) {
		t.Fatalf("the one who asked sees %+v", got)
	}
	if got := says(db); len(got) != 0 {
		t.Fatalf("another member sees %+v", got)
	}
	da.tell(uidesk.Doing{Request: id})
	if got := says(dl); len(got) != 0 && got[0].What != uidesk.DoingNothing {
		t.Fatalf("it did not end: %+v", got)
	}
	// a request that this device does not hold, or no id at all, is told to nobody
	for _, x := range []string{hexOf(make([]byte, 16)), "7", "status"} {
		da.tell(uidesk.Doing{What: uidesk.DoingReading, Request: x})
	}
	da.tell(uidesk.Doing{What: "status", Peer: hexOf(lead[:])})
	if got := says(dl); len(got) != 0 && got[0].What != uidesk.DoingNothing {
		t.Fatalf("told: %+v", got)
	}
	// ben speaks of ana's request
	db.link.(*fakelink.Link).Tell(lead, peerlink.Activity{Doing: peerlink.Signing, About: req})
	for _, d := range says(dl) {
		if d.Peer == hexOf(ben[:]) {
			t.Fatalf("a request that ben never had: %+v", d)
		}
	}
	// two names that look alike on a screen
	da.noteRequests(map[party.Fingerprint]string{lead: "lead", ben: "lead"}, []uidesk.Item{{ID: "request " + id, Kind: uidesk.Request, Peer: "lead"}}, nil)
	if len(da.theirs) != 0 {
		t.Error("a request goes to one of two that cannot be told apart")
	}
	// the setting is what counts
	da.r.o.Config.TUI.Activity = "off"
	da.link.(*fakelink.Link).Tell(lead, peerlink.Activity{})
	da.tell(uidesk.Doing{What: uidesk.DoingWriting, Peer: hexOf(lead[:])})
	if got := says(dl); len(got) != 0 && got[0].What != uidesk.DoingNothing || says(da) != nil {
		t.Fatalf("off, and told: %+v", got)
	}
}
