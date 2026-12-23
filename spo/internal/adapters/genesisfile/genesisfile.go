// Package genesisfile gives the genesis values of a network: the built-in ones of
// a public network, or those of genesis files on disk.
package genesisfile

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// Shelley gives the genesis values. It implements chainport.GenesisReader.
type Shelley struct {
	// Path is the Shelley genesis file; "" uses the built-in values of Network.
	Path string
	// Network is the public network whose built-in values stand in for a file that
	// is not given; "" for none.
	Network string
	// Byron (a file) and ByronEpochs place slot numbers in time on a network that
	// began in the Byron era (ByronEpochs > 0). Without the file the built-in values
	// of Network are used, but only beside its own Shelley values: a file of another
	// network needs that network's Byron genesis, and without it the genesis says that
	// it cannot place a slot (chain.Genesis.NoSlotTime).
	Byron       string
	ByronEpochs uint64
}

// Genesis implements chainport.GenesisReader.
//
// spec: SPO-04d-IN-004, SPO-04d-PRE-006, SPO-Xrelease-IN-640
func (s Shelley) Genesis(context.Context) (chain.Genesis, error) {
	var g chain.Genesis
	if s.Path != "" {
		var err error
		if g, err = readShelley(s.Path); err != nil {
			return chain.Genesis{}, err
		}
	} else if v, ok := Embedded(s.Network); ok {
		g = v.shelley()
	} else {
		return chain.Genesis{}, fmt.Errorf("no genesis values of %q are built in; give a Shelley genesis file", s.Network)
	}
	switch b, err := s.byronEra(g); {
	case err != nil:
		g.NoSlotTime = err.Error()
	case b != nil:
		g.SlotOrigin = b.Origin(g.SlotLength)
	}
	return g, nil
}

// ByronEra is the Byron era of the network, nil when it had none.
func (s Shelley) ByronEra(ctx context.Context) (*chain.ByronEra, error) {
	if s.ByronEpochs == 0 {
		return nil, nil
	}
	g, err := s.Genesis(ctx)
	if err != nil {
		return nil, err
	}
	return s.byronEra(g)
}

func (s Shelley) byronEra(g chain.Genesis) (*chain.ByronEra, error) {
	if s.ByronEpochs == 0 {
		return nil, nil
	}
	if s.Byron != "" {
		b, err := ReadByron(s.Byron, s.ByronEpochs)
		if err != nil {
			return nil, err
		}
		return &b, nil
	}
	if v, ok := Embedded(s.Network); ok && len(v.shelleyDiffers(g)) == 0 {
		b := v.byron(s.ByronEpochs)
		return &b, nil
	}
	return nil, fmt.Errorf("the network has %d Byron epochs, so the time of a slot needs a Byron genesis: pass --byron-genesis FILE", s.ByronEpochs)
}

func readShelley(path string) (chain.Genesis, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return chain.Genesis{}, fmt.Errorf("the Shelley genesis file %q is wrong or missing: %w", path, err)
	}
	var f struct {
		SystemStart       string   `json:"systemStart"`
		SlotLength        *float64 `json:"slotLength"`
		EpochLength       *uint64  `json:"epochLength"`
		SlotsPerKESPeriod *uint64  `json:"slotsPerKESPeriod"`
		MaxKESEvolutions  *uint64  `json:"maxKESEvolutions"`
		NetworkMagic      uint32   `json:"networkMagic"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return chain.Genesis{}, fmt.Errorf("%s: %w", path, err)
	}
	if f.SlotLength == nil || f.EpochLength == nil || f.SlotsPerKESPeriod == nil || f.MaxKESEvolutions == nil {
		return chain.Genesis{}, fmt.Errorf("%s: slotLength, epochLength, slotsPerKESPeriod and maxKESEvolutions are required", path)
	}
	start, err := time.Parse(time.RFC3339, f.SystemStart)
	if err != nil {
		return chain.Genesis{}, fmt.Errorf("%s: systemStart: %w", path, err)
	}
	return chain.Genesis{
		SystemStart:       start,
		SlotLength:        time.Duration(math.Round(*f.SlotLength * float64(time.Second))),
		EpochLength:       *f.EpochLength,
		SlotsPerKESPeriod: *f.SlotsPerKESPeriod,
		MaxKESEvolutions:  *f.MaxKESEvolutions,
		NetworkMagic:      f.NetworkMagic,
	}, nil
}

// ReadByron reads the values of a Byron genesis file the offline slot
// computation needs. toShelleyEpochs is not in the file: it is a property of
// the network (SPO-Cchain-INV-004).
func ReadByron(path string, toShelleyEpochs uint64) (chain.ByronEra, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return chain.ByronEra{}, fmt.Errorf("the Byron genesis file %q is wrong or missing: %w", path, err)
	}
	var f struct {
		StartTime        int64 `json:"startTime"`
		BlockVersionData struct {
			SlotDuration string `json:"slotDuration"` // milliseconds, as a string
		} `json:"blockVersionData"`
		ProtocolConsts struct {
			K uint64 `json:"k"`
		} `json:"protocolConsts"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return chain.ByronEra{}, fmt.Errorf("%s: %w", path, err)
	}
	ms, err := strconv.ParseUint(f.BlockVersionData.SlotDuration, 10, 64)
	if err != nil || ms == 0 || f.ProtocolConsts.K == 0 {
		return chain.ByronEra{}, fmt.Errorf("%s: slotDuration and k are required", path)
	}
	return chain.ByronEra{
		Start:           time.Unix(f.StartTime, 0).UTC(),
		SlotDuration:    time.Duration(ms) * time.Millisecond,
		K:               f.ProtocolConsts.K,
		ToShelleyEpochs: toShelleyEpochs,
	}, nil
}

var _ chainport.GenesisReader = Shelley{}
