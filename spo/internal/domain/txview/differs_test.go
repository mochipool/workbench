package txview

import (
	"reflect"
	"testing"
)

func sample() TxView {
	ttl, fee := uint64(1000), uint64(7)
	return TxView{
		Inputs:  []ViewInput{{TxID: [32]byte{2}, Index: 1}, {TxID: [32]byte{1}, Index: 0}},
		Outputs: []ViewOutput{{Address: "addr_test1a", Lovelace: 5, Assets: []ViewAsset{{Policy: [28]byte{2}, Quantity: 1}, {Policy: [28]byte{1}, Quantity: 2}}}, {Address: "addr_test1b", Lovelace: 6}},
		Fee:     200_000, TTL: &ttl,
		Withdrawals:     []ViewWithdrawal{{Account: "stake_test1b", Lovelace: 1}, {Account: "stake_test1a", Lovelace: 2}},
		Mint:            []ViewAsset{{Policy: [28]byte{3}, Quantity: -1}, {Policy: [28]byte{1}, Quantity: 4}},
		RequiredSigners: [][28]byte{{9}, {8}},
		Votes:           []ViewVote{{Voter: "pool:bb", Vote: "yes"}, {Voter: "pool:aa", Vote: "no"}},
		Certificates:    []ViewCert{{Kind: CertPoolRegistration, Tag: 3, PoolReg: &ViewPoolRegistration{Owners: [][28]byte{{5}, {4}}}}},
		Donation:        &fee,
	}
}

// A body that a device tool canonicalised may list a set in another order, and
// is the same transaction. Any other change, in any field of the view, is named.
//
// spec: SPO-Xcustody-SEC-993
func TestTwoViewsAreTheSameTransactionOnlyWhenEveryFieldIs(t *testing.T) {
	a, b := sample(), sample()
	reverse := func(n int, swap func(i, j int)) {
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			swap(i, j)
		}
	}
	reverse(len(b.Inputs), func(i, j int) { b.Inputs[i], b.Inputs[j] = b.Inputs[j], b.Inputs[i] })
	reverse(len(b.Withdrawals), func(i, j int) { b.Withdrawals[i], b.Withdrawals[j] = b.Withdrawals[j], b.Withdrawals[i] })
	reverse(len(b.Mint), func(i, j int) { b.Mint[i], b.Mint[j] = b.Mint[j], b.Mint[i] })
	rs := b.RequiredSigners
	reverse(len(rs), func(i, j int) { rs[i], rs[j] = rs[j], rs[i] })
	reverse(len(b.Votes), func(i, j int) { b.Votes[i], b.Votes[j] = b.Votes[j], b.Votes[i] })
	as := b.Outputs[0].Assets
	as[0], as[1] = as[1], as[0]
	ow := b.Certificates[0].PoolReg.Owners
	ow[0], ow[1] = ow[1], ow[0]
	if d := Differs(a, b); d != "" {
		t.Fatalf("a reordered set differs: %s", d)
	}
	if !reflect.DeepEqual(a, sample()) {
		t.Fatal("Differs changed what it was given")
	}

	// Two outputs swapped are another transaction: the order of outputs is theirs.
	c := sample()
	c.Outputs[0], c.Outputs[1] = c.Outputs[1], c.Outputs[0]
	if Differs(a, c) != "outputs" {
		t.Errorf("swapped outputs: %q", Differs(a, c))
	}
	c = sample()
	c.Outputs[0].Assets[0].Quantity++
	if Differs(a, c) != "outputs" {
		t.Errorf("an asset quantity: %q", Differs(a, c))
	}

	// Every field of TxView is compared: a value set in any one of them is named.
	typ := reflect.TypeOf(TxView{})
	if typ.NumField() != comparedFields {
		t.Fatalf("TxView has %d fields and Differs compares %d", typ.NumField(), comparedFields)
	}
	for i := range typ.NumField() {
		var x TxView
		f := reflect.ValueOf(&x).Elem().Field(i)
		switch f.Kind() {
		case reflect.Slice:
			f.Set(reflect.Append(f, reflect.Zero(f.Type().Elem())))
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		case reflect.Uint64:
			f.SetUint(1)
		default:
			t.Fatalf("field %s of kind %s", typ.Field(i).Name, f.Kind())
		}
		if Differs(TxView{}, x) == "" {
			t.Errorf("a change of %s is not seen", typ.Field(i).Name)
		}
	}
}
