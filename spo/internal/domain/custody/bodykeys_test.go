package custody

import (
	"reflect"
	"testing"
)

// spec: SPO-Xcustody-INV-761, SPO-Xcustody-INV-762
func TestDeviceCalls(t *testing.T) {
	k := func(roles ...Role) (out []KeyRef) {
		for _, r := range roles {
			out = append(out, KeyRef{Role: r})
		}
		return out
	}
	shared := func(i int) bool { return i == 1 }
	for name, c := range map[string]struct {
		body     BodyKeys
		keys     []KeyRef
		multisig func(int) bool
		want     [][]int
	}{
		"nothing":                     {BodyKeys{}, nil, nil, nil},
		"one call for a transaction":  {BodyKeys{}, k(RolePayment, RoleStake, RoleDRep), nil, [][]int{{0, 1, 2}}},
		"operator, and every owner":   {BodyKeys{PoolRegistration: true}, k(RolePoolCold, RoleStake, RolePayment, RoleStake), nil, [][]int{{0, 2}, {1}, {3}}},
		"a multi-signature key apart": {BodyKeys{}, k(RolePayment, RolePayment, RoleStake), shared, [][]int{{0, 2}, {1}}},
	} {
		if got := DeviceCalls(c.body, c.keys, c.multisig); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
