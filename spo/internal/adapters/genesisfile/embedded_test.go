package genesisfile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/adapters/config"
)

// The built-in values are those of the published files, whose hashes are the
// recorded ones, for every network a workspace can name.
//
// spec: SPO-Xrelease-IN-640
func TestEmbeddedValuesAreThePublishedOnes(t *testing.T) {
	if len(embedded) != len(config.Networks()) {
		t.Errorf("%d networks are built in, a workspace can name %v", len(embedded), config.Networks())
	}
	for _, n := range config.Networks() {
		v, ok := Embedded(n)
		if !ok {
			t.Fatalf("%s is not built in", n)
		}
		file := func(kind, want string) string {
			name := n + "-" + kind + "-genesis.json"
			p := filepath.Join("testdata", name)
			b, err := os.ReadFile(p)
			if os.IsNotExist(err) && os.Getenv("SPO_GENESIS_DIR") != "" {
				p = filepath.Join(os.Getenv("SPO_GENESIS_DIR"), name)
				b, err = os.ReadFile(p)
			}
			if os.IsNotExist(err) && n == "mainnet" && kind == "byron" {
				t.Logf("%s is not here (1 MB): set SPO_GENESIS_DIR to compare it", name)
				return ""
			}
			if err != nil {
				t.Fatal(err)
			}
			if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != want {
				t.Errorf("%s has another hash: %x", name, h)
			}
			if h := blake2b.Sum256(b); kind == "shelley" && hex.EncodeToString(h[:]) != v.ShelleyHash {
				t.Errorf("%s has another ShelleyGenesisHash: %x", name, h)
			}
			return p
		}
		s := Shelley{Path: file("shelley", v.ShelleySHA256), Network: n, Byron: file("byron", v.ByronSHA256)}
		if d := s.Mismatches(); len(d) != 0 {
			t.Errorf("%s: %+v", n, d)
		}
		p, _ := config.PresetFor(n)
		s.ByronEpochs = p.ByronToShelleyEpochs
		a, err := s.Genesis(context.Background())
		b, err2 := Shelley{Network: n, ByronEpochs: p.ByronToShelleyEpochs}.Genesis(context.Background())
		if err != nil || err2 != nil || a != b || b.NoSlotTime != "" {
			t.Errorf("%s: the files say %+v (%v), the binary %+v (%v)", n, a, err, b, err2)
		}
	}
}

// Slots the public networks really had, from the built-in values alone.
//
// spec: SPO-Xrelease-IN-640, SPO-Xparty-INV-202
func TestSlotsOfTheBuiltInNetworks(t *testing.T) {
	for _, c := range []struct {
		network string
		epochs  uint64
		slot    uint64
		at      string
	}{
		{"mainnet", 208, 4492800, "2020-07-29T21:44:51Z"}, // the Shelley hard fork
		{"preprod", 4, 86400, "2022-06-21T00:00:00Z"},     // likewise
		{"preview", 0, 86400, "2022-10-26T00:00:00Z"},
	} {
		g, err := Shelley{Network: c.network, ByronEpochs: c.epochs}.Genesis(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if at, err := g.SlotTime(c.slot); err != nil || at.UTC().Format(time.RFC3339) != c.at {
			t.Errorf("%s: slot %d is at %v, %v", c.network, c.slot, at, err)
		}
	}
	if _, err := (Shelley{Network: "sanchonet"}).Genesis(context.Background()); err == nil {
		t.Error("an unknown network has values")
	}
}

// A file of another network is used as given and reported with what differs; it
// never gets the public network's Byron era.
//
// spec: SPO-Xrelease-PRE-641, SPO-Xrelease-IN-641
func TestAGenesisFileOfAnotherNetworkIsReported(t *testing.T) {
	private := write(t, `{"epochLength":500,"maxKESEvolutions":62,"networkMagic":42,"slotLength":0.1,"slotsPerKESPeriod":129600,"systemStart":"2026-01-01T00:00:00Z"}`)
	s := Shelley{Path: private, Network: "mainnet", ByronEpochs: 208}
	m := s.Mismatches()
	if len(m) != 1 || m[0].Path != private || len(m[0].Differs) != 4 || m[0].Differs[0] != "networkMagic is 42, not 764824073" {
		t.Fatalf("%+v", m)
	}
	g, err := s.Genesis(context.Background())
	if err != nil || g.NetworkMagic != 42 || g.EpochLength != 500 || g.SlotLength != 100*time.Millisecond {
		t.Errorf("the file is not used as given: %+v %v", g, err)
	}
	if !strings.Contains(g.NoSlotTime, "--byron-genesis") {
		t.Errorf("a private network got a Byron era: %+v", g)
	}
	by := write(t, `{"startTime":7,"blockVersionData":{"slotDuration":"20000"},"protocolConsts":{"k":2160}}`)
	if m := (Shelley{Network: "mainnet", Byron: by}).Mismatches(); len(m) != 1 || len(m[0].Differs) != 1 {
		t.Errorf("%+v", m)
	}
	if m := (Shelley{Path: private}).Mismatches(); m != nil {
		t.Errorf("without a network there is nothing to compare with: %+v", m)
	}
}
