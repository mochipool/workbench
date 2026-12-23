package catalyst

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

type fakeService struct {
	voters map[[32]byte]catalystport.CatalystVoter
	stakes map[[32]byte]catalystport.CatalystStake
	asked  int
}

func (*fakeService) Service() string { return "stand-in" }

func (f *fakeService) CatalystVoter(_ context.Context, k [32]byte) (catalystport.CatalystVoter, error) {
	f.asked++
	v, ok := f.voters[k]
	if !ok {
		return v, catalystport.ErrCatalystNoData
	}
	return v, nil
}

func (f *fakeService) CatalystStake(_ context.Context, k [32]byte) (catalystport.CatalystStake, error) {
	f.asked++
	v, ok := f.stakes[k]
	if !ok {
		return v, catalystport.ErrCatalystNoData
	}
	return v, nil
}

// A voting key: the power, and each delegator with its stake address; a
// delegator the service cannot describe does not stop the others, and at most
// MaxDelegatorDetails are asked about.
//
// spec: SPO-09a-EXT-006, SPO-09a-OUT-008, SPO-09a-INV-006, SPO-09a-IF-005, SPO-Xcatalyst-OUT-569
func TestStatusOfAVotingKey(t *testing.T) {
	r := newRig(t)
	var vote, one, two [32]byte
	vote[0], one[0], two[0] = 1, 2, 3
	delegators := [][32]byte{one, two}
	for i := len(delegators); i < MaxDelegatorDetails+3; i++ {
		delegators = append(delegators, [32]byte{4, byte(i)})
	}
	f := &fakeService{voters: map[[32]byte]catalystport.CatalystVoter{vote: {VotingPower: 7, Delegators: delegators}},
		stakes: map[[32]byte]catalystport.CatalystStake{one: {RawPower: 5, RewardAddress: "a"}}}
	uc := QueryVotingPower{Store: r.store, Service: f, NetworkID: chainport.NetworkTestnet}
	res, err := uc.Run(context.Background(), StatusRequest{VoteKey: "0100000000000000000000000000000000000000000000000000000000000000"})
	if err != nil {
		t.Fatal(err)
	}
	v := res.Voters[0]
	if v.Data.VotingPower != 7 || len(v.Delegators) != MaxDelegatorDetails || v.Unlisted != 3 || f.asked != MaxDelegatorDetails+1 {
		t.Fatalf("%+v, %d asked", v, f.asked)
	}
	if v.Delegators[0].Stake.RawPower != 5 || !errors.Is(v.Delegators[1].Err, catalystport.ErrCatalystNoData) {
		t.Errorf("%+v", v.Delegators[:2])
	}
	if a := v.Delegators[0].Address; len(a) < 11 || a[:11] != "stake_test1" {
		t.Errorf("address %s", a)
	}
	uc.NetworkID = chainport.NetworkMainnet
	if a, _ := uc.stakeAddress(one); a[:6] != "stake1" {
		t.Errorf("mainnet address %s", a)
	}
	// no data for the key asked about is a failure
	if _, err := uc.Run(context.Background(), StatusRequest{VoteKey: "0900000000000000000000000000000000000000000000000000000000000000"}); !errors.Is(err, catalystport.ErrCatalystNoData) {
		t.Errorf("%v", err)
	}
	for _, req := range []StatusRequest{{}, {VoteKey: "x", Stake: "s"}} {
		if _, err := uc.Run(context.Background(), req); !errors.Is(err, ErrOneSubject) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// A stored registration: the service's delegation is compared with the file's,
// and the voting keys of both are asked about.
//
// spec: SPO-Xcatalyst-EXT-567, SPO-Xcatalyst-EXT-568
func TestStatusOfARegistration(t *testing.T) {
	r := newRig(t)
	pub := r.stakeAccount(t, "s")
	vote := "1111111111111111111111111111111111111111111111111111111111111111"
	got, err := r.regUC().Run(context.Background(), RegistrationRequest{Stake: "s", Rewards: enterprise("addr_test", 0x60),
		Delegation: []DelegationWord{{Ref: vote, Weight: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	var k, other [32]byte
	for i := range k {
		k[i] = 0x11
	}
	f := &fakeService{stakes: map[[32]byte]catalystport.CatalystStake{}, voters: map[[32]byte]catalystport.CatalystVoter{}}
	uc := QueryVotingPower{Store: r.store, Service: f, NetworkID: chainport.NetworkTestnet}
	run := func() Status {
		t.Helper()
		res, err := uc.Run(context.Background(), StatusRequest{Registration: got.Ref.Name + ".vote-registration.cbor"})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// not in the snapshot yet: said, not a failure
	if res := run(); res.Stake != nil || res.Compared != NotCompared || res.Nonce != 424242 || len(res.Voters) != 1 || res.Voters[0].Data != nil {
		t.Errorf("%+v", res)
	}
	f.stakes[pub] = catalystport.CatalystStake{Delegations: []catalystport.CatalystDelegation{{VotingKey: k, Weight: 3}}}
	if res := run(); res.Compared != SameDelegation || len(res.Voters) != 1 {
		t.Errorf("%+v", res)
	}
	f.stakes[pub] = catalystport.CatalystStake{Delegations: []catalystport.CatalystDelegation{{VotingKey: other, Weight: 3}}}
	if res := run(); res.Compared != OtherDelegation || len(res.Voters) != 2 {
		t.Errorf("%+v", res)
	}
	// --stake asks by the account's key, and no data is then a failure
	res, err := uc.Run(context.Background(), StatusRequest{Stake: "s.staking"})
	if err != nil || res.Stake == nil || res.StakeAddress == "" || res.Compared != NotCompared {
		t.Errorf("%+v %v", res, err)
	}
	delete(f.stakes, pub)
	if _, err := uc.Run(context.Background(), StatusRequest{Stake: "s"}); !errors.Is(err, catalystport.ErrCatalystNoData) {
		t.Errorf("%v", err)
	}
	// a file that was changed is refused before anything is asked
	ref := ports.NamedRef{Name: "bad", Kind: ports.VoteRegistration}
	b := append([]byte(nil), got.CBOR...)
	b[len(b)-1] ^= 1
	r.put(t, ref, b)
	before := f.asked
	if _, err := uc.Run(context.Background(), StatusRequest{Registration: "bad"}); !errors.Is(err, cose.ErrSignature) || f.asked != before {
		t.Errorf("%v, %d asked", err, f.asked-before)
	}
}
