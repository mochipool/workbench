package vaultkms

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
	"github.com/mochipool/workbench/spo/test/netguard"
	"github.com/mochipool/workbench/spo/test/realsvc"
)

// The tests named TestReal* talk to a real service that the environment names
// (docs/development/real-service-tests.md) and skip without one. The process is
// guarded: it reaches the configured endpoint and loopback, nothing else.
func TestMain(m *testing.M) { os.Exit(netguard.Run(m)) }

var realWC = wrapport.WrapContext{GenesisNonce: bytes.Repeat([]byte{0xa1}, 16), SlotID: bytes.Repeat([]byte{0xb2}, 16)}

func realClient(t *testing.T, addr, ca, token, mount, key string) *Vault {
	t.Helper()
	v, err := NewVault(wrapport.BackendRef{Kind: wrapport.BackendVaultTransit, Address: addr, Key: mount + "/" + key},
		VaultOptions{CAFile: ca, AllowLoopbackHTTP: strings.HasPrefix(addr, "http://"), Timeout: 10 * time.Second, Getenv: env("VAULT_TOKEN", token)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

func testB(t *testing.T) (*secret.Buffer, []byte) {
	t.Helper()
	p := make([]byte, wrapport.BackendSecretSize)
	_, _ = rand.Read(p)
	b, err := secret.Fill(len(p), func(d []byte) error { copy(d, p); return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	return b, p
}

func mustWrap(t *testing.T, k wrapport.KeyWrapBackend) (blob, b []byte) {
	t.Helper()
	buf, p := testB(t)
	blob, err := k.Wrap(context.Background(), buf, realWC)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	return blob, p
}

func opens(t *testing.T, what string, k wrapport.KeyWrapBackend, blob, want []byte) {
	t.Helper()
	got, err := k.Unwrap(context.Background(), blob, realWC)
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	defer got.Destroy()
	_ = got.Use(func(p []byte) error {
		if !bytes.Equal(p, want) {
			t.Errorf("%s: another secret came back", what)
		}
		return nil
	})
}

func refuses(t *testing.T, what string, k wrapport.KeyWrapBackend, blob []byte, kind error, says string) {
	t.Helper()
	got, err := k.Unwrap(context.Background(), blob, realWC)
	if err == nil {
		got.Destroy()
	}
	if !errors.Is(err, kind) || !strings.Contains(fmt.Sprint(err), says) {
		t.Errorf("%s: %v, want %q saying %q", what, err, kind, says)
	}
}

var aesKey = map[string]any{"type": "aes256-gcm96"}

// Every AEAD key type of Transit, with a token of every form the how-to names,
// each with the documented policy and no more.
//
// spec: SPO-Xunlock-IF-007, SPO-Xunlock-IF-008, SPO-Xunlock-PRE-049
func TestRealVaultPassesTheContract(t *testing.T) {
	for at, v := range realsvc.Servers(t, false) {
		if !v.Admin {
			t.Run(at, func(t *testing.T) {
				mount, key, _ := cutLast(os.Getenv(realsvc.VaultKey))
				c := realClient(t, v.Addr, v.CAFile, v.Token, mount, key)
				porttest.KeyWrapContract(t, porttest.KeyWrapSubject{Backend: c, Secrets: []string{v.Token}})
			})
			continue
		}
		for _, kt := range []string{"aes128-gcm96", "aes256-gcm96", "chacha20-poly1305"} {
			mount, key, policy := v.Transit(t, map[string]any{"type": kt})
			for form, token := range map[string]func(t *testing.T) string{
				"service": func(t *testing.T) string {
					return v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"})
				},
				"batch": func(t *testing.T) string {
					return v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m", "type": "batch"})
				},
				"periodic": func(t *testing.T) string {
					return v.NewToken(t, map[string]any{"policies": []string{policy}, "period": "10m"})
				},
				"approle": func(t *testing.T) string { return v.AppRole(t, policy) },
			} {
				t.Run(at+"/"+kt+"/"+form, func(t *testing.T) {
					tok := token(t)
					porttest.KeyWrapContract(t, porttest.KeyWrapSubject{Backend: realClient(t, v.Addr, v.CAFile, tok, mount, key), Secrets: []string{tok}})
				})
			}
		}
	}
}

// A namespace (OpenBao has them; Vault in its Enterprise edition): the header
// reaches the key, and without it the token is not one of the root namespace.
//
// spec: SPO-Xunlock-IF-008
func TestRealVaultNamespace(t *testing.T) {
	for at, root := range adminServers(t) {
		t.Run(at, func(t *testing.T) {
			v := root.In(t)
			mount, key, policy := v.Transit(t, aesKey)
			tok := v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"})
			client := func(ns string) *Vault {
				c, err := NewVault(wrapport.BackendRef{Kind: wrapport.BackendVaultTransit, Address: v.Addr, Namespace: ns, Key: mount + "/" + key},
					VaultOptions{CAFile: v.CAFile, AllowLoopbackHTTP: true, Getenv: env("VAULT_TOKEN", tok)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				return c
			}
			porttest.KeyWrapContract(t, porttest.KeyWrapSubject{Backend: client(v.Namespace), Secrets: []string{tok}})
			blob, _ := mustWrap(t, client(v.Namespace))
			refuses(t, "without the namespace", client(""), blob, wrapport.ErrBackendCredential, "")
		})
	}
}

func cutLast(s string) (before, after string, ok bool) {
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return "transit", s, false
	}
	return s[:i], s[i+1:], true
}

// adminServers are the servers on which a test makes keys and tokens itself.
func adminServers(t *testing.T) map[string]*realsvc.Vault {
	t.Helper()
	all := realsvc.Servers(t, false)
	for n, v := range all {
		if !v.Admin {
			delete(all, n)
		}
	}
	if len(all) == 0 {
		t.Skipf("needs a root token of a throwaway server in %s", realsvc.VaultToken)
	}
	return all
}

// Keys, policies and tokens the server or the client refuses, as a real server
// words them.
//
// spec: SPO-Xunlock-PRE-038, SPO-Xunlock-PRE-049, SPO-Xunlock-OUT-720
func TestRealVaultRefusals(t *testing.T) {
	for at, v := range adminServers(t) {
		t.Run(at, func(t *testing.T) {
			mount, key, policy := v.Transit(t, aesKey)
			token := func(opts map[string]any) string {
				if opts["policies"] == nil {
					opts["policies"] = []string{policy}
				}
				return v.NewToken(t, opts)
			}
			client := func(tok string) *Vault { return realClient(t, v.Addr, v.CAFile, tok, mount, key) }
			good := client(token(map[string]any{"ttl": "10m"}))
			blob, b := mustWrap(t, good)
			opens(t, "the documented policy", good, blob, b)

			for name, spec := range map[string]map[string]any{
				"derived": {"type": "aes256-gcm96", "derived": true}, "rsa": {"type": "rsa-2048"}, "ed25519": {"type": "ed25519"}, "hmac": {"type": "hmac", "key_size": 32},
			} {
				v.Must(t, "POST", mount+"/keys/"+name, spec)
				p := realsvc.Name("spo-other")
				v.Policy(t, p, realsvc.DocumentedPolicy(mount, name))
				tok := token(map[string]any{"ttl": "10m", "policies": []string{p}})
				refuses(t, "a key of type "+name, realClient(t, v.Addr, v.CAFile, tok, mount, name), blob, wrapport.ErrBackendConfig, "key")
			}
			gone := realsvc.Name("spo-gone")
			v.Policy(t, gone, realsvc.DocumentedPolicy(mount, "gone"))
			refuses(t, "a key that does not exist", realClient(t, v.Addr, v.CAFile, token(map[string]any{"ttl": "10m", "policies": []string{gone}}), mount, "gone"), blob, wrapport.ErrBackendConfig, "404")

			refuses(t, "a root token", client(token(map[string]any{"policies": []string{"root"}, "ttl": "10m"})), blob, wrapport.ErrBackendCredential, "root policy")
			refuses(t, "a root token without an end", client(v.Token), blob, wrapport.ErrBackendCredential, "never expires")
			refuses(t, "a token nobody made", client("hvs.nobodymadethis"), blob, wrapport.ErrBackendCredential, "does not accept the token")

			noDecrypt := realsvc.Name("spo-nodecrypt")
			v.Policy(t, noDecrypt, strings.Split(realsvc.DocumentedPolicy(mount, key), "\n")[0]+"\n"+strings.Split(realsvc.DocumentedPolicy(mount, key), "\n")[1])
			refuses(t, "a policy without decrypt", client(token(map[string]any{"ttl": "10m", "policies": []string{noDecrypt}})), blob, wrapport.ErrBackendCredential, "policy")
			refuses(t, "a policy for nothing", client(token(map[string]any{"ttl": "10m", "policies": []string{"default"}})), blob, wrapport.ErrBackendCredential, "policy")

			// a token that is revoked while the client holds it, and before
			tok := token(map[string]any{"ttl": "10m"})
			held := client(tok)
			opens(t, "before the revocation", held, blob, b)
			v.Must(t, "POST", "auth/token/revoke", map[string]any{"token": tok})
			refuses(t, "revoked while held", held, blob, wrapport.ErrBackendCredential, "403")
			refuses(t, "revoked before", client(tok), blob, wrapport.ErrBackendCredential, "does not accept the token")

			// an expiry, and a renewal (which the operator's agent makes, not spo)
			short, renewed := token(map[string]any{"ttl": "3s"}), token(map[string]any{"ttl": "3s"})
			opens(t, "before the expiry", client(short), blob, b)
			if st, out := v.Do(t, renewed, "POST", "auth/token/renew-self", map[string]any{"increment": "10m"}); st != 200 {
				t.Fatalf("renew-self: %d %v", st, out["errors"])
			}
			time.Sleep(4 * time.Second)
			refuses(t, "expired", client(short), blob, wrapport.ErrBackendCredential, "does not accept the token")
			opens(t, "renewed past its first end", client(renewed), blob, b)

			// three calls are an unlock: a token with fewer uses runs out
			opens(t, "three uses", client(token(map[string]any{"ttl": "10m", "num_uses": 3})), blob, b)
			refuses(t, "two uses", client(token(map[string]any{"ttl": "10m", "num_uses": 2})), blob, wrapport.ErrBackendCredential, "403")
		})
	}
}

// What a rotation of the Transit key means for a slot: the old ciphertext opens
// until the key's min_decryption_version passes it. Transit's rewrap takes no
// associated data, so it cannot move such a ciphertext to the new version: the
// slot is removed and added again.
//
// spec: SPO-Xunlock-OUT-721
func TestRealVaultARotatedTransitKey(t *testing.T) {
	for at, v := range adminServers(t) {
		t.Run(at, func(t *testing.T) {
			mount, key, policy := v.Transit(t, aesKey)
			c := realClient(t, v.Addr, v.CAFile, v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"}), mount, key)
			old, b := mustWrap(t, c)
			v.Must(t, "POST", mount+"/keys/"+key+"/rotate", map[string]any{})
			opens(t, "an old ciphertext after the rotation", c, old, b)
			now, b2 := mustWrap(t, c)
			if !bytes.HasPrefix(old, []byte("vault:v1:")) || !bytes.HasPrefix(now, []byte("vault:v2:")) {
				t.Errorf("versions: %.9s then %.9s", old, now)
			}

			ad, _ := realWC.Encode()
			item := map[string]any{"ciphertext": string(old), "associated_data": base64.StdEncoding.EncodeToString(ad)}
			if st, out := v.Do(t, v.Token, "POST", mount+"/rewrap/"+key, item); st == 200 {
				t.Errorf("this server rewraps with associated data: the how-to and SPO-Xunlock-OUT-721 can offer it (%v)", out["warnings"])
			}
			st, out := v.Do(t, v.Token, "POST", mount+"/rewrap/"+key, map[string]any{"batch_input": []any{item}})
			t.Logf("rewrap as a batch: status %d, results %v, errors %v", st, keysOf(out), out["errors"])

			v.Must(t, "POST", mount+"/keys/"+key+"/config", map[string]any{"min_decryption_version": 2})
			refuses(t, "a ciphertext under a retired version", c, old, wrapport.ErrBackendRefused, "min_decryption_version")
			opens(t, "the new one", c, now, b2)
			v.Must(t, "POST", mount+"/keys/"+key+"/config", map[string]any{"min_decryption_version": 1})
			opens(t, "the version allowed again", c, old, b)
		})
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	d, _ := m["data"].(map[string]any)
	rs, _ := d["batch_results"].([]any)
	for _, r := range rs {
		for k := range r.(map[string]any) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// The JWT login against Vault's own JWT method, with a key pair of the test.
//
// spec: SPO-Xunlock-IF-009
func TestRealVaultJWTLogin(t *testing.T) {
	for at, v := range adminServers(t) {
		t.Run(at, func(t *testing.T) {
			mount, key, policy := v.Transit(t, aesKey)
			priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
			am := realsvc.Name("spo-jwt")
			if st, out := v.Do(t, v.Token, "POST", "sys/auth/"+am, map[string]any{"type": "jwt"}); st > 299 {
				t.Skipf("this server has no JWT method: %d %v", st, out["errors"])
			}
			t.Cleanup(func() { v.Do(t, v.Token, "DELETE", "sys/auth/"+am, nil) })
			v.Must(t, "POST", "auth/"+am+"/config", map[string]any{"jwt_validation_pubkeys": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}})
			v.Must(t, "POST", "auth/"+am+"/role/spo", map[string]any{"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{"spo"}, "token_policies": []string{policy}, "token_ttl": "5m"})
			login := func(exp time.Time) *Vault {
				t.Helper()
				f := filepath.Join(t.TempDir(), "jwt")
				if err := os.WriteFile(f, []byte(es256(t, priv, map[string]any{"sub": "operator", "aud": "spo", "iat": time.Now().Unix(), "exp": exp.Unix()})+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				c, err := NewVault(wrapport.BackendRef{Kind: wrapport.BackendVaultTransit, Address: v.Addr, Key: mount + "/" + key},
					VaultOptions{CAFile: v.CAFile, AllowLoopbackHTTP: true, Auth: "jwt", JWTMount: am, JWTRole: "spo", JWTFile: f, Getenv: env()})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				return c
			}
			c := login(time.Now().Add(5 * time.Minute))
			blob, b := mustWrap(t, c)
			opens(t, "through the JWT", c, blob, b)
			refuses(t, "an expired JWT", login(time.Now().Add(-10*time.Minute)), blob, wrapport.ErrBackendCredential, "JWT login was refused")
		})
	}
}

func es256(t *testing.T, k *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	c, _ := json.Marshal(claims)
	in := enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(c)
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + enc(sig)
}

// A sealed server, a stopped one, and certificates that do not verify.
//
// spec: SPO-Xunlock-PRE-039, SPO-Xunlock-SEC-010, SPO-Xunlock-OUT-720
func TestRealVaultSealedDownAndUntrusted(t *testing.T) {
	v := realsvc.Servers(t, true)["own"]
	mount, key, policy := v.Transit(t, aesKey)
	tok := v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"})
	client := func(addr, ca string) *Vault { return realClient(t, addr, ca, tok, mount, key) }
	c := client(v.Addr, v.CAFile)
	blob, b := mustWrap(t, c)

	refuses(t, "no CA given", client(v.Addr, ""), blob, wrapport.ErrBackendUnavailable, "certificate")
	refuses(t, "another CA", client(v.Addr, realsvc.NewCA(t)), blob, wrapport.ErrBackendUnavailable, "certificate")
	refuses(t, "a name the certificate does not have", client(strings.Replace(v.Addr, "127.0.0.1", "localhost", 1), v.CAFile), blob, wrapport.ErrBackendUnavailable, "certificate")

	v.Seal(t)
	refuses(t, "sealed, a client that was open", c, blob, wrapport.ErrBackendUnavailable, "sealed")
	refuses(t, "sealed, a new client", client(v.Addr, v.CAFile), blob, wrapport.ErrBackendUnavailable, "sealed")
	v.Unseal(t)
	opens(t, "unsealed again", c, blob, b)

	v.Stop()
	start := time.Now()
	refuses(t, "stopped", client(v.Addr, v.CAFile), blob, wrapport.ErrBackendUnavailable, "connection")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a stopped server took %s", d)
	}
	v.Run(t)
	refuses(t, "started and still sealed", client(v.Addr, v.CAFile), blob, wrapport.ErrBackendUnavailable, "sealed")
	v.Unseal(t)
	opens(t, "after a restart", client(v.Addr, v.CAFile), blob, b)
}

// A standby forwards the calls to the active node. When it does not, it answers
// 307 with the active node's address, which is not followed.
//
// spec: SPO-Xunlock-SEC-010, SPO-Xunlock-OUT-720
func TestRealVaultStandby(t *testing.T) {
	v := realsvc.Servers(t, true)["own"]
	mount, key, policy := v.Transit(t, aesKey)
	tok := v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"})
	blob, b := mustWrap(t, realClient(t, v.Addr, v.CAFile, tok, mount, key))
	s := v.Standby(t)
	deadline := time.Now().Add(20 * time.Second)
	for { // the standby knows the active node a moment after it joined
		if st, _ := s.Do(t, tok, "GET", "auth/token/lookup-self", nil); st == 200 || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	opens(t, "through the standby", realClient(t, s.Addr, s.CAFile, tok, mount, key), blob, b)

	var asked []string
	front := s.Front(t, func(w http.ResponseWriter, r *http.Request, pass func()) {
		asked = append(asked, r.URL.Path)
		r.Header.Set("X-Vault-No-Request-Forwarding", "true")
		pass()
	})
	refuses(t, "a standby that redirects", realClient(t, front, "", tok, mount, key), blob, wrapport.ErrBackendResponse, "redirect (status 307)")
	if len(asked) != 1 {
		t.Errorf("after the redirect the client asked again: %v", asked)
	}
	v.Stop()
	// it still names the node that is gone (307) or says there is none (503, 500)
	if got, err := realClient(t, s.Addr, s.CAFile, tok, mount, key).Unwrap(context.Background(), blob, realWC); err == nil {
		got.Destroy()
		t.Error("a standby without an active node unwrapped")
	} else if !errors.Is(err, wrapport.ErrBackendUnavailable) && !strings.Contains(err.Error(), "active node") {
		t.Errorf("a standby without an active node: %v", err)
	}
}

// Answers of a real server damaged on the way by a proxy.
//
// spec: SPO-Xunlock-SEC-010
func TestRealVaultBehindAHostileProxy(t *testing.T) {
	for at, v := range adminServers(t) {
		t.Run(at, func(t *testing.T) {
			mount, key, policy := v.Transit(t, aesKey)
			tok := v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"})
			blob, b := mustWrap(t, realClient(t, v.Addr, v.CAFile, tok, mount, key))
			for _, step := range []string{"lookup-self", "/keys/", "/decrypt/"} {
				for name, c := range map[string]struct {
					damage func(w http.ResponseWriter, body []byte)
					kind   error
				}{
					"nothing changed": {func(w http.ResponseWriter, b []byte) { _, _ = w.Write(b) }, nil},
					"huge":            {func(w http.ResponseWriter, b []byte) { _, _ = w.Write(b); stream(w, 8<<20) }, wrapport.ErrBackendResponse},
					"huge, padded with spaces": {func(w http.ResponseWriter, b []byte) {
						_, _ = w.Write(b)
						_, _ = w.Write(bytes.Repeat([]byte(" "), 1<<20))
					}, wrapport.ErrBackendResponse},
					"cut in half": {func(w http.ResponseWriter, b []byte) { _, _ = w.Write(b[:len(b)/2]) }, wrapport.ErrBackendResponse},
					"twice":       {func(w http.ResponseWriter, b []byte) { _, _ = w.Write(b); _, _ = w.Write(b) }, wrapport.ErrBackendResponse},
					"a page":      {func(w http.ResponseWriter, b []byte) { _, _ = io.WriteString(w, "<html>sign in</html>") }, wrapport.ErrBackendResponse},
					"empty":       {func(w http.ResponseWriter, b []byte) {}, wrapport.ErrBackendResponse},
					"a length it does not keep": {func(w http.ResponseWriter, b []byte) {
						w.Header().Set("Content-Length", fmt.Sprint(len(b)+10))
						_, _ = w.Write(b)
					}, wrapport.ErrBackendUnavailable},
					"never ends": {func(w http.ResponseWriter, b []byte) {
						w.WriteHeader(200)
						for range 100 {
							_, _ = w.Write([]byte(" "))
							w.(http.Flusher).Flush()
							time.Sleep(50 * time.Millisecond)
						}
					}, wrapport.ErrBackendUnavailable},
				} {
					front := v.Front(t, func(w http.ResponseWriter, r *http.Request, pass func()) {
						if !strings.Contains(r.URL.Path, step) {
							pass()
							return
						}
						body, _ := io.ReadAll(r.Body)
						c.damage(w, v.Raw(r.Method, strings.TrimPrefix(r.URL.Path, "/v1/"), r.Header.Get("X-Vault-Token"), body))
					})
					cl, err := NewVault(wrapport.BackendRef{Kind: wrapport.BackendVaultTransit, Address: front, Key: mount + "/" + key},
						VaultOptions{AllowLoopbackHTTP: true, Timeout: time.Second, Getenv: env("VAULT_TOKEN", tok)})
					if err != nil {
						t.Fatal(err)
					}
					if c.kind == nil {
						opens(t, step+" "+name, cl, blob, b)
					} else {
						refuses(t, step+" "+name, cl, blob, c.kind, "")
					}
					cl.Close()
				}
			}
		})
	}
}

// What the operator of the server learns from its audit log: when, from which
// address, with which token (its accessor, policies and display name in clear)
// and which key; the token, B, the associated data and the ciphertext only as
// HMACs under a key of the server.
//
// spec: SPO-Xunlock-SEC-720
func TestRealVaultAuditLog(t *testing.T) {
	v := realsvc.Servers(t, true)["own"]
	v.EnableAudit(t)
	mount, key, policy := v.Transit(t, aesKey)
	tok := v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m", "display_name": "operator"})
	c := realClient(t, v.Addr, v.CAFile, tok, mount, key)
	before := len(readFile(t, v.Audit))
	blob, b := mustWrap(t, c)
	opens(t, "unwrap", c, blob, b)
	log := string(readFile(t, v.Audit)[before:])

	ad, _ := realWC.Encode()
	for name, s := range map[string]string{
		"the token": tok, "B in base64": base64.StdEncoding.EncodeToString(b), "B in hex": hex.EncodeToString(b), "B": string(b),
		"the associated data": base64.StdEncoding.EncodeToString(ad), "the genesis nonce": hex.EncodeToString(realWC.GenesisNonce),
		"the slot id": hex.EncodeToString(realWC.SlotID), "the ciphertext": string(blob),
	} {
		if strings.Contains(log, s) {
			t.Errorf("the audit log holds %s in clear", name)
		}
	}
	var paths []string
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var e struct {
			Type string `json:"type"`
			Auth struct {
				DisplayName string   `json:"display_name"`
				Policies    []string `json:"policies"`
			} `json:"auth"`
			Request struct {
				Path      string            `json:"path"`
				Remote    string            `json:"remote_address"`
				Namespace any               `json:"namespace"`
				Data      map[string]string `json:"data"`
			} `json:"request"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if e.Type != "request" {
			continue
		}
		paths = append(paths, e.Request.Path)
		if e.Request.Remote != "127.0.0.1" || !slices.Contains(e.Auth.Policies, policy) || e.Auth.DisplayName != "token-operator" {
			t.Errorf("the entry does not say who asked: %s", line)
		}
		for k, val := range e.Request.Data {
			if !strings.HasPrefix(val, "hmac-sha256:") {
				t.Errorf("%s of %s is in clear", k, e.Request.Path)
			}
		}
	}
	if want := []string{"auth/token/lookup-self", mount + "/keys/" + key, mount + "/encrypt/" + key, mount + "/decrypt/" + key}; !slices.Equal(paths, want) {
		t.Errorf("the calls the log has: %v, want %v", paths, want)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A server before 1.13 names associated_data as a parameter it ignored; the
// wrap is refused.
//
// spec: SPO-Xunlock-PRE-047
func TestRealVaultTooOld(t *testing.T) {
	bin := os.Getenv("SPO_TEST_VAULT_OLD_BIN")
	if bin == "" {
		t.Skip("set SPO_TEST_VAULT_OLD_BIN to a vault binary before 1.13")
	}
	v := realsvc.Start(t, bin, "file")
	mount, key, policy := v.Transit(t, aesKey)
	c := realClient(t, v.Addr, v.CAFile, v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "10m"}), mount, key)
	buf, _ := testB(t)
	if _, err := c.Wrap(context.Background(), buf, realWC); !errors.Is(err, wrapport.ErrBackendResponse) || !strings.Contains(err.Error(), "associated_data") {
		t.Errorf("a server without associated_data: %v", err)
	}
}
