package nativescript_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
)

func TestFromFile(t *testing.T) {
	k := strings.Repeat("ab", 28)
	native := "8200581c" + k
	for name, c := range map[string]struct {
		in   string
		lang uint8
		want string // hex of the hashed bytes; "" refuses
	}{
		"native JSON":        {`{"type":"sig","keyHash":"` + k + `"}`, 0, native},
		"native envelope":    {`{"type":"SimpleScript","description":"","cborHex":"` + native + `"}`, 0, native},
		"Plutus V1":          {`{"type":"PlutusScriptV1","description":"","cborHex":"4e4d01000033222220051200120011"}`, 1, "4d01000033222220051200120011"},
		"Plutus V3":          {`{"type":"PlutusScriptV3","description":"","cborHex":"424101"}`, 3, "4101"},
		"an unknown version": {`{"type":"PlutusScriptV9","cborHex":"424101"}`, 0, ""},
		"bytes after it":     {`{"type":"PlutusScriptV2","cborHex":"42410100"}`, 0, ""},
		"empty":              {`{"type":"PlutusScriptV2","cborHex":"40"}`, 0, ""},
		"a key envelope":     {`{"type":"PaymentVerificationKeyShelley_ed25519","cborHex":"5820` + strings.Repeat("00", 32) + `"}`, 0, ""},
		"damaged native":     {`{"type":"SimpleScriptV2","cborHex":"8200"}`, 0, ""},
		"not JSON":           {`x`, 0, ""},
	} {
		l, b, err := nativescript.FromFile([]byte(c.in))
		if c.want == "" {
			if !errors.Is(err, nativescript.ErrScript) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || l != c.lang || fmt.Sprintf("%x", b) != c.want {
			t.Errorf("%s: %d %x %v", name, l, b, err)
		}
	}
}
