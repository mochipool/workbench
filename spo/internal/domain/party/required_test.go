package party

import (
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
)

// spec: SPO-Xparty-SEC-841
func TestRequiredKeysOfABody(t *testing.T) {
	h := func(b byte) (o [28]byte) { o[0] = b; return o }
	x := func(b byte) string { v := h(b); return hex.EncodeToString(v[:]) }
	account := func(header, b byte) string {
		v := h(b)
		s, err := chain.Bech32Encode("stake_test", append([]byte{header}, v[:]...))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	v := TxView{
		Certificates: []ViewCert{
			{Kind: CertPoolRegistration, PoolReg: &ViewPoolRegistration{Operator: h(1), Owners: [][28]byte{h(2), h(3)}}},
			{Kind: CertPoolRetirement, Pool: h(4)},
			{Kind: CertStakeRegistration, Tag: 0, Credential: "key:" + x(5)},
			{Kind: CertStakeRegistration, Tag: 7, Credential: "key:" + x(6)},
			{Kind: CertStakeDelegation, Credential: "script:" + x(7)},
			{Kind: CertDRepUpdate, Credential: "key:" + x(8)},
			{Kind: CertCommitteeResign, Credential: "key:" + x(9)},
		},
		Withdrawals:     []ViewWithdrawal{{Account: account(0xe0, 10)}, {Account: account(0xf0, 11)}},
		Votes:           []ViewVote{{Voter: "pool:" + x(12)}, {Voter: "drep-key:" + x(13)}, {Voter: "committee-script:" + x(14)}},
		Mint:            []ViewAsset{{Policy: h(16), Quantity: 1}},
		RequiredSigners: [][28]byte{h(15)},
	}
	want := []custody.RequiredKey{
		{Role: custody.RolePoolCold, Hash: h(1)}, {Role: custody.RoleStake, Hash: h(2)}, {Role: custody.RoleStake, Hash: h(3)},
		{Role: custody.RolePoolCold, Hash: h(4)},
		{Role: custody.RoleStake, Hash: h(5), Optional: true}, {Role: custody.RoleStake, Hash: h(6)},
		{Role: custody.RoleStake, Hash: h(7), Script: true},
		{Role: custody.RoleDRep, Hash: h(8)}, {Role: custody.RoleCommitteeCold, Hash: h(9)},
		{Role: custody.RoleStake, Hash: h(10)}, {Role: custody.RoleStake, Hash: h(11), Script: true},
		{Role: custody.RolePoolCold, Hash: h(12)}, {Role: custody.RoleDRep, Hash: h(13)},
		{Role: custody.RoleCommitteeHot, Hash: h(14), Script: true},
		{Role: custody.RolePolicy, Hash: h(16), Script: true},
		{Hash: h(15)},
	}
	got, err := v.RequiredKeys()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\n got %+v\nwant %+v", err, got, want)
	}

	// What cannot be read is never left out.
	for name, bad := range map[string]TxView{
		"a certificate of an unknown kind":  {Certificates: []ViewCert{{Kind: "something new"}}},
		"a registration without parameters": {Certificates: []ViewCert{{Kind: CertPoolRegistration}}},
		"a credential that is none":         {Certificates: []ViewCert{{Kind: CertStakeDelegation, Credential: "key:zz"}}},
		"a voter of an unknown kind":        {Votes: []ViewVote{{Voter: "someone:" + x(1)}}},
		"a payment address as an account":   {Withdrawals: []ViewWithdrawal{{Account: account(0x60, 1)}}},
		"an account that is not an address": {Withdrawals: []ViewWithdrawal{{Account: "nonsense"}}},
	} {
		if _, err := bad.RequiredKeys(); err == nil {
			t.Errorf("%s was passed over", name)
		}
	}
}
