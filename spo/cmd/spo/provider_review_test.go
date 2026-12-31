package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review R4: a config.toml that others can write does not decide where a sealed API
// key goes, as it does not for a Vault token or an AWS identity.
//
// spec: SPO-Xcustody-SEC-102
func TestReviewAnUntrustedFileDoesNotGetTheAPIKey(t *testing.T) {
	const apiKey = "dmtr_ogmios1SECRET0123456789"
	r := newCrossRig(t, bothProviders)
	tf, tfd := fdIn(t, apiKey+"\n")
	defer tf.Close()
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	if out, err := exec(t, nil, "-C", r.dir, "--passphrase-fd", pfd, "provider", "token", "set", "ogmios", "--token-fd", tfd); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.Chmod(filepath.Join(r.dir, "config.toml"), 0o666); err != nil {
		t.Fatal(err)
	}
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	out, _ := r.dereg()
	if !strings.Contains(out, "API key is NOT sent: config.toml cannot be trusted") {
		t.Errorf("the operator is not told:\n%s", out)
	}
	if len(r.stand.ogCalls) == 0 {
		t.Fatal("Ogmios was not asked")
	}
	for _, c := range r.stand.ogCalls {
		if strings.Contains(c, apiKey) {
			t.Fatal("the API key was sent to an endpoint named by a file that anybody can write")
		}
	}
}

// Review R4: a key is bound to the endpoint it was stored for.
//
// spec: SPO-Xcustody-SEC-101
func TestReviewAKeyIsNotSentToAnotherEndpoint(t *testing.T) {
	const apiKey = "dmtr_ogmios1SECRET0123456789"
	r := newCrossRig(t, bothProviders)
	tf, tfd := fdIn(t, apiKey+"\n")
	defer tf.Close()
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	if out, err := exec(t, nil, "-C", r.dir, "--passphrase-fd", pfd, "provider", "token", "set", "ogmios", "--token-fd", tfd); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// Another origin that the stand-in still answers: the scheme differs.
	moved := strings.Replace(bothProviders, "http://"+ogmiosLoopback, "https://"+ogmiosLoopback, 1)
	if moved == bothProviders {
		t.Fatal("the endpoint was not changed")
	}
	if err := os.WriteFile(filepath.Join(r.dir, "config.toml"), []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	out, _ := r.dereg()
	if !strings.Contains(out, "API key is NOT sent: it was stored for http://"+ogmiosLoopback) {
		t.Errorf("the operator is not told:\n%s", out)
	}
	for _, c := range r.stand.ogCalls {
		if strings.Contains(c, apiKey) {
			t.Fatalf("the key was sent to another endpoint: %s", c)
		}
	}
}
