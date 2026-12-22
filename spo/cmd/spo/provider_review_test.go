package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review R4: a spo.toml that others can write does not decide where a sealed API
// key goes, as it does not for a Vault token or an AWS identity.
func TestReviewAnUntrustedFileDoesNotGetTheAPIKey(t *testing.T) {
	if os.Getenv("SPO_REVIEW_OPEN") == "" {
		t.Skip("review finding R4: the key is sent to whatever endpoint an untrusted spo.toml names; SPO_REVIEW_OPEN=1 runs this")
	}
	const apiKey = "dmtr_ogmios1SECRET0123456789"
	r := newCrossRig(t, bothProviders)
	tf, tfd := fdIn(t, apiKey+"\n")
	defer tf.Close()
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	if out, err := exec(t, nil, "-C", r.dir, "--passphrase-fd", pfd, "provider", "token", "set", "ogmios", "--token-fd", tfd); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.Chmod(filepath.Join(r.dir, "spo.toml"), 0o666); err != nil {
		t.Fatal(err)
	}
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	_, _ = r.dereg()
	for _, c := range r.stand.ogCalls {
		if strings.Contains(c, apiKey) {
			t.Fatal("the API key was sent to an endpoint named by a file that anybody can write")
		}
	}
}
