package vaultkms

import (
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"

	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The refusals of a real Vault 2.2.3 (the status and body it answered in
// real_vault_test.go), and that each says what the operator can do about it. A
// 403 of the token's lookup and one of a later call are different problems: the
// token, and its policy.
//
// spec: SPO-Xunlock-OUT-720, SPO-Xunlock-OUT-721, SPO-Xunlock-SEC-010
func TestVaultRefusalsSayWhatToDo(t *testing.T) {
	const lookup, key, decrypt = "/v1/auth/token/lookup-self", "/v1/transit/keys/k", "/v1/transit/decrypt/k"
	f := newFakeVault()
	srv, o := tlsVault(t, f)
	good, err := NewVault(vaultRef(srv.URL), o)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := mustWrap(t, good)
	for _, c := range []struct {
		name, path string
		status     int
		body       string
		kind       error
		says, not  string
	}{
		{"an ended token", lookup, 403, `{"errors":["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]}`, wrapport.ErrBackendCredential, "does not accept the token", "min_decryption"},
		{"no right to read the key", key, 403, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`, wrapport.ErrBackendCredential, "read on transit/keys/k", "does not accept"},
		{"no right to decrypt", decrypt, 403, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`, wrapport.ErrBackendCredential, "update on transit/decrypt/k", "does not accept"},
		{"a retired key version", decrypt, 400, `{"errors":["ciphertext or signature version is disallowed by policy (too old)"]}`, wrapport.ErrBackendRefused, "min_decryption_version", ""},
		{"sealed", lookup, 503, `{"errors":["Vault is sealed"]}`, wrapport.ErrBackendUnavailable, "sealed", ""},
		{"a standby", lookup, 307, "", wrapport.ErrBackendResponse, "active node", ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != c.path {
				f.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Location", "https://127.0.0.1:1"+r.URL.Path)
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		}))
		cl, err := NewVault(vaultRef(srv.URL), VaultOptions{AllowLoopbackHTTP: true, Timeout: 5 * time.Second, Getenv: env("VAULT_TOKEN", f.token)})
		if err != nil {
			t.Fatal(err)
		}
		refuses(t, c.name, cl, blob, c.kind, c.says)
		if _, err := cl.Unwrap(t.Context(), blob, realWC); c.not != "" && strings.Contains(fmt.Sprint(err), c.not) {
			t.Errorf("%s: %v also says %q", c.name, err, c.not)
		}
		cl.Close()
		srv.Close()
	}
}

// A body that ends before its declared length is refused even when what came is a
// whole answer: the connection was cut.
//
// spec: SPO-Xunlock-SEC-010
func TestAnAnswerCutShortIsRefused(t *testing.T) {
	f := newFakeVault()
	srv := httptest.NewServer(f)
	defer srv.Close()
	client := func(addr string) *Vault {
		v, err := NewVault(vaultRef(addr), VaultOptions{AllowLoopbackHTTP: true, Timeout: 5 * time.Second, Getenv: env("VAULT_TOKEN", f.token)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Close)
		return v
	}
	blob, b := mustWrap(t, client(srv.URL))
	for name, cut := range map[string]func(w http.ResponseWriter, body []byte){
		"a declared length": func(w http.ResponseWriter, body []byte) {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+10))
			_, _ = w.Write(body)
		},
		"chunks without an end": func(w http.ResponseWriter, body []byte) {
			_, _ = w.Write(body)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		},
	} {
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.URL.Path, "/decrypt/") {
				f.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			f.ServeHTTP(rec, r)
			cut(w, rec.Body.Bytes())
		}))
		refuses(t, name, client(front.URL), blob, wrapport.ErrBackendUnavailable, "ended before the answer did")
		front.Close()
	}
	opens(t, "the whole answer", client(srv.URL), blob, b)
}

// AWS refuses a request signed more than five minutes off its own clock with the
// name it gives a wrong signature; the error names both causes. A policy refusal
// is told from a refused credential. Encrypt and Decrypt both name the algorithm.
//
// spec: SPO-Xunlock-OUT-720, SPO-Xunlock-IF-010
func TestKMSRefusalsSayWhatToDo(t *testing.T) {
	f := newFakeKMS()
	f.checkClock = true
	srv, o := tlsKMS(t, f)
	client := func(now func() time.Time) *KMS {
		o := o
		o.Now = now
		k, err := NewKMS(kmsRef(srv.URL), o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Close)
		return k
	}
	blob, b := mustWrap(t, client(nil))
	opens(t, "a clock four minutes slow", client(func() time.Time { return time.Now().Add(-4 * time.Minute) }), blob, b)
	for _, off := range []time.Duration{-6 * time.Minute, 6 * time.Minute, 24 * time.Hour} {
		refuses(t, "a clock off by "+off.String(), client(func() time.Time { return time.Now().Add(off) }), blob, wrapport.ErrBackendCredential, "clock")
	}
	f.hook = func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
		if !strings.Contains(string(body), `"EncryptionAlgorithm":"SYMMETRIC_DEFAULT"`) {
			t.Errorf("%s does not name the algorithm", r.Header.Get("X-Amz-Target"))
		}
		return false
	}
	blob, b = mustWrap(t, client(nil))
	opens(t, "with the algorithm named", client(nil), blob, b)
	f.hook = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		kmsErr(w, 400, "AccessDeniedException")
		return true
	}
	refuses(t, "a policy", client(nil), blob, wrapport.ErrBackendCredential, "policy")
	if err := kmsStatusErr(403, []byte(`<ErrorResponse/>`)); !errors.Is(err, wrapport.ErrBackendCredential) {
		t.Errorf("a 403 that is not of KMS: %v", err)
	}
	if err := kmsStatusErr(400, []byte(`{"__type":"ExpiredTokenException"}`)); !errors.Is(err, wrapport.ErrBackendCredential) || strings.Contains(err.Error(), "policy") {
		t.Errorf("an ended session: %v", err)
	}
}
