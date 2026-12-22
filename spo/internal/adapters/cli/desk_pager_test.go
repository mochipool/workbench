package cli

import (
	"context"
	"testing"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

type smallPager struct{ pages bool }

func (smallPager) ReadSecret(context.Context, string) (*secret.Buffer, error) { return nil, nil }
func (smallPager) ReadLine(context.Context, string) (string, error)           { return "", nil }
func (smallPager) Size() (int, int, bool)                                     { return 80, 19, true }
func (p smallPager) Pages() bool                                              { return p.pages }

// A terminal that keeps all it was given and takes no yes before it was read does
// not limit the summary by its rows; any other does.
//
// spec: SPO-Xmail-SEC-015
func TestAPagingTerminalHasNoRowLimit(t *testing.T) {
	if cols, rows := geometry(smallPager{}); cols != 80 || rows != 19 {
		t.Error(cols, rows)
	}
	if cols, rows := geometry(smallPager{pages: true}); cols != 80 || rows != pagedRows {
		t.Error(cols, rows)
	}
}

// The flags of a session that say how it judges a request go to the review and
// the approval it offers.
//
// spec: SPO-Xmail-IF-031
func TestTheSessionPassesItsChainFlagsOn(t *testing.T) {
	var f signerFlags
	cmd := &cobra.Command{Use: "session"}
	f.addSession(cmd)
	if err := cmd.ParseFlags([]string{"--own-snapshot=s.json", "--offline", "--shelley-genesis=g"}); err != nil {
		t.Fatal(err)
	}
	got := passOnFlags(cmd)
	want := []string{"--offline=true", "--own-snapshot=s.json", "--shelley-genesis=g"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatal(got)
		}
	}
}
