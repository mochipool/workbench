package hwcli_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// Review R3: a signing file with two paths has none. The tool reads the key
// `path` exactly; Go would let a later `Path`, or a second `path`, stand for it,
// and the check would be of another path than the one the device signs with.
//
// spec: SPO-Xwalletproof-SEC-103
func TestReviewASigningFileWithTwoPathsIsRefused(t *testing.T) {
	r := newRig(t, "Ledger", "8.0.8")
	r.export(r.open(), custody.RolePayment, "path", "1852H/1815H/0H/0/0")
	w := walletKey(t, custody.RolePayment, "path")
	for name, file := range map[string]string{
		"another case":    `{"path":"1853H/1815H/0H/0H","Path":"1852H/1815H/0H/0/0"}`,
		"another case, a": `{"path":["1853H","1815H","0H","0H"],"PATH":["1852H","1815H","0H","0","0"]}`,
		"only that case":  `{"Path":"1852H/1815H/0H/0/0"}`,
		"twice":           `{"path":"1853H/1815H/0H/0H","path":"1852H/1815H/0H/0/0"}`,
		"trailing":        `{"path":"1852H/1815H/0H/0/0"}{"path":"1853H/1815H/0H/0H"}`,
	} {
		r.files["payment/path"] = []byte(file)
		_, err := proofService(r, custody.RolePayment).SignChallenge(context.Background(), w, challengeFor(walletproof.Credential{Hash: w.KeyHash()}))
		if !errors.Is(err, hwcli.ErrNotWalletPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := r.called("message", "sign"); n != 0 {
		t.Errorf("the device was asked %d times", n)
	}
}
