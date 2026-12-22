package genesisfile

import (
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// Values are what the genesis files of a public network say that spo computes
// with, and the hashes of the files they were taken from.
type Values struct {
	SystemStart       time.Time
	SlotLength        time.Duration
	EpochLength       uint64
	SlotsPerKESPeriod uint64
	MaxKESEvolutions  uint64
	NetworkMagic      uint32

	ByronStart        time.Time
	ByronSlotDuration time.Duration
	ByronK            uint64

	// The SHA-256 of the two files, which tools/cardano-configs.nix pins too, and
	// the hash a node's config.json names as ShelleyGenesisHash (blake2b-256 of the
	// same bytes).
	ShelleySHA256, ByronSHA256, ShelleyHash string
}

// embedded holds the values of the networks a workspace can name, so that the
// binary needs no genesis file for them. They never change while the network
// lives: a genesis file with other values is another network.
//
// Source: static/book.play.dev.cardano.org/environments/<network>/ of
// https://github.com/input-output-hk/cardano-playground at commit
// 64400304f0fc5cbc1784cfe4d9c06c17f2335e7a, the files that
// https://book.play.dev.cardano.org serves. SanchoNet is not in it any more.
//
// spec: SPO-Xrelease-IN-640
var embedded = map[string]Values{
	"mainnet": {
		SystemStart: time.Date(2017, 9, 23, 21, 44, 51, 0, time.UTC),
		SlotLength:  time.Second, EpochLength: 432000, SlotsPerKESPeriod: 129600, MaxKESEvolutions: 62, NetworkMagic: 764824073,
		ByronStart: time.Unix(1506203091, 0).UTC(), ByronSlotDuration: 20 * time.Second, ByronK: 2160,
		ShelleySHA256: "59cd3932c6dd792bc5020ca3336064a8faabde4e4a8dc7d143ff4df6eec36961",
		ByronSHA256:   "4f28b3b437b2c4f6ee26cc70964b3a5f1a274b0b3909c31535091c00316c13aa",
		ShelleyHash:   "1a3be38bcbb7911969283716ad7aa550250226b76a61fc51cc9a9a35d9276d81",
	},
	"preprod": {
		SystemStart: time.Date(2022, 6, 1, 0, 0, 0, 0, time.UTC),
		SlotLength:  time.Second, EpochLength: 432000, SlotsPerKESPeriod: 129600, MaxKESEvolutions: 62, NetworkMagic: 1,
		ByronStart: time.Unix(1654041600, 0).UTC(), ByronSlotDuration: 20 * time.Second, ByronK: 2160,
		ShelleySHA256: "4b9d32c09159c2948e4386ba1f59db5a249a89b43b84dfd8368f465e650095de",
		ByronSHA256:   "d88fbffdf78daaccfaddf504e95840c73ce527c06fa4140aefb55d3f91c00cef",
		ShelleyHash:   "162d29c4e1cf6b8a84f2d692e67a3ac6bc7851bc3e6e4afe64d15778bed8bd86",
	},
	"preview": {
		SystemStart: time.Date(2022, 10, 25, 0, 0, 0, 0, time.UTC),
		SlotLength:  time.Second, EpochLength: 86400, SlotsPerKESPeriod: 129600, MaxKESEvolutions: 62, NetworkMagic: 2,
		ByronStart: time.Unix(1666656000, 0).UTC(), ByronSlotDuration: 20 * time.Second, ByronK: 432,
		ShelleySHA256: "c5ccb45161676718a8c08b1362ec1ef2cee516fd123aecafacf0f3e4625a746a",
		ByronSHA256:   "71d2a0844c5b613b7ba30231544e401c836980b92993e6e4f8035b870b8c454d",
		ShelleyHash:   "363498d1024f84bb39d3fa9593ce391483cb40d479b87233f868d6e57c3a400d",
	},
}

// Embedded returns the built-in values of a public network.
func Embedded(network string) (Values, bool) {
	v, ok := embedded[network]
	return v, ok
}

func (v Values) shelley() chain.Genesis {
	return chain.Genesis{SystemStart: v.SystemStart, SlotLength: v.SlotLength, EpochLength: v.EpochLength,
		SlotsPerKESPeriod: v.SlotsPerKESPeriod, MaxKESEvolutions: v.MaxKESEvolutions, NetworkMagic: v.NetworkMagic}
}

func (v Values) byron(toShelleyEpochs uint64) chain.ByronEra {
	return chain.ByronEra{Start: v.ByronStart, SlotDuration: v.ByronSlotDuration, K: v.ByronK, ToShelleyEpochs: toShelleyEpochs}
}

// shelleyDiffers lists what g says otherwise than the network.
func (v Values) shelleyDiffers(g chain.Genesis) (out []string) {
	add := func(what string, have, want any) {
		if have != want {
			out = append(out, fmt.Sprintf("%s is %v, not %v", what, have, want))
		}
	}
	add("networkMagic", g.NetworkMagic, v.NetworkMagic)
	add("systemStart", g.SystemStart.UTC().Format(time.RFC3339Nano), v.SystemStart.Format(time.RFC3339Nano))
	add("slotLength", g.SlotLength, v.SlotLength)
	add("epochLength", g.EpochLength, v.EpochLength)
	add("slotsPerKESPeriod", g.SlotsPerKESPeriod, v.SlotsPerKESPeriod)
	add("maxKESEvolutions", g.MaxKESEvolutions, v.MaxKESEvolutions)
	return out
}

func (v Values) byronDiffers(b chain.ByronEra) (out []string) {
	add := func(what string, have, want any) {
		if have != want {
			out = append(out, fmt.Sprintf("%s is %v, not %v", what, have, want))
		}
	}
	add("startTime", b.Start.Unix(), v.ByronStart.Unix())
	add("slotDuration", b.SlotDuration, v.ByronSlotDuration)
	add("k", b.K, v.ByronK)
	return out
}

// Mismatch is a genesis file whose values are not those of the network the
// workspace names.
type Mismatch struct {
	Path    string
	Network string
	Differs []string
}

// Mismatches compares the files given with the built-in values of Network. A file
// that cannot be read is not reported here: using it says so.
//
// spec: SPO-Xrelease-PRE-641
func (s Shelley) Mismatches() (out []Mismatch) {
	v, ok := Embedded(s.Network)
	if !ok {
		return nil
	}
	if s.Path != "" {
		if g, err := readShelley(s.Path); err == nil {
			if d := v.shelleyDiffers(g); len(d) > 0 {
				out = append(out, Mismatch{s.Path, s.Network, d})
			}
		}
	}
	if s.Byron != "" {
		if b, err := ReadByron(s.Byron, 0); err == nil {
			if d := v.byronDiffers(b); len(d) > 0 {
				out = append(out, Mismatch{s.Byron, s.Network, d})
			}
		}
	}
	return out
}
