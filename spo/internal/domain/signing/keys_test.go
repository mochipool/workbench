package signing

import (
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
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
	v := txview.TxView{
		Certificates: []txview.ViewCert{
			{Kind: txview.CertPoolRegistration, PoolReg: &txview.ViewPoolRegistration{Operator: h(1), Owners: [][28]byte{h(2), h(3)}}},
			{Kind: txview.CertPoolRetirement, Pool: h(4)},
			{Kind: txview.CertStakeRegistration, Tag: 0, Credential: "key:" + x(5)},
			{Kind: txview.CertStakeRegistration, Tag: 7, Credential: "key:" + x(6)},
			{Kind: txview.CertStakeDelegation, Credential: "script:" + x(7)},
			{Kind: txview.CertDRepUpdate, Credential: "key:" + x(8)},
			{Kind: txview.CertCommitteeResign, Credential: "key:" + x(9)},
		},
		Withdrawals:     []txview.ViewWithdrawal{{Account: account(0xe0, 10)}, {Account: account(0xf0, 11)}},
		Votes:           []txview.ViewVote{{Voter: "pool:" + x(12)}, {Voter: "drep-key:" + x(13)}, {Voter: "committee-script:" + x(14)}},
		Mint:            []txview.ViewAsset{{Policy: h(16), Quantity: 1}},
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
	got, err := KeysOf(v)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\n got %+v\nwant %+v", err, got, want)
	}

	// What cannot be read is never left out.
	for name, bad := range map[string]txview.TxView{
		"a certificate of an unknown kind":  {Certificates: []txview.ViewCert{{Kind: "something new"}}},
		"a registration without parameters": {Certificates: []txview.ViewCert{{Kind: txview.CertPoolRegistration}}},
		"a credential that is none":         {Certificates: []txview.ViewCert{{Kind: txview.CertStakeDelegation, Credential: "key:zz"}}},
		"a voter of an unknown kind":        {Votes: []txview.ViewVote{{Voter: "someone:" + x(1)}}},
		"a payment address as an account":   {Withdrawals: []txview.ViewWithdrawal{{Account: account(0x60, 1)}}},
		"an account that is not an address": {Withdrawals: []txview.ViewWithdrawal{{Account: "nonsense"}}},
	} {
		if _, err := KeysOf(bad); err == nil {
			t.Errorf("%s was passed over", name)
		}
	}
}
