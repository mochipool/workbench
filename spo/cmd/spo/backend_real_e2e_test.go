package main

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mochipool/workbench/spo/test/realsvc"
	"tailscale.com/tstest/integration"
)

// realVaultTOML is the [vault] section for a real server.
func realVaultTOML(addr, ca, mount, key string) string {
	s := "\n[vault]\naddress = \"" + addr + "\"\nmount = \"" + mount + "\"\nkey = \"" + key + "\"\n"
	if ca != "" {
		s += "ca_file = \"" + ca + "\"\n"
	}
	if strings.HasPrefix(addr, "http://") {
		s += "allow_loopback_http = true\n"
	}
	return s
}

func setVault(t *testing.T, dir, section string) {
	t.Helper()
	p := filepath.Join(dir, "config.toml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	base, _, _ := strings.Cut(string(b), "\n[vault]\n")
	if err := os.WriteFile(p, []byte(base+section), 0o600); err != nil {
		t.Fatal(err)
	}
}

func addVaultSlot(t *testing.T, dir string) (id string) {
	t.Helper()
	_, pfd := fdIn(t, testPass+"\n")
	_, npfd := fdIn(t, compositePassE2E+"\n")
	out, err := exec(t, nil, "-C", dir, "--passphrase-fd", pfd, "workspace", "slot", "add-backend", "--backend", "vault", "--with", "passphrase", "--new-passphrase-fd", npfd)
	if err != nil {
		t.Fatalf("add-backend: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`added composite slot ([0-9a-f]{32})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no slot id in %q", out)
	}
	return m[1]
}

func throughBackend(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	_, fd := fdIn(t, compositePassE2E+"\n")
	return exec(t, nil, append([]string{"-C", dir, "--unlock", "backend", "--passphrase-fd", fd}, args...)...)
}

// The life of a Vault slot at the command layer against a real server: add it,
// unlock through it, serve, rotate the Transit key, replace the slot, lose the
// token, seal the server; and what the audit log of the server has of all that.
//
// spec: SPO-Xunlock-OUT-022, SPO-Xunlock-OUT-020, SPO-Xunlock-OUT-721, SPO-Xunlock-SEC-720
func TestRealVaultThroughTheCommandLayer(t *testing.T) {
	for at, v := range realsvc.Servers(t, false) {
		t.Run(at, func(t *testing.T) {
			if v.Audit != "" {
				v.EnableAudit(t)
			}
			mount, key, policy := v.Transit(t, map[string]any{"type": "aes256-gcm96"})
			newToken := func() string {
				return v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "30m"})
			}
			tok := newToken()
			t.Setenv("VAULT_TOKEN", tok)
			derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
			t.Cleanup(func() { derpRegion = nil })
			w := newPartyWorld(t, true)
			dir := w.bob
			if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setVault(t, dir, realVaultTOML(v.Addr, v.CAFile, mount, key))
			id := addVaultSlot(t, dir)
			ok := func(what string) {
				t.Helper()
				if out, err := throughBackend(t, dir, "store", "verify"); err != nil {
					t.Fatalf("%s: %v\n%s", what, err, out)
				}
			}
			fails := func(what, says string, secrets ...string) {
				t.Helper()
				out, err := throughBackend(t, dir, "store", "verify")
				if err == nil || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "vault-transit") || !strings.Contains(err.Error(), "--unlock passphrase") {
					t.Errorf("%s: %v", what, err)
				}
				if err != nil {
					notLeaked(t, err.Error()+out, append(secrets, compositePassE2E, tok)...)
				}
			}
			ok("the first unlock")

			_, cfd := fdIn(t, compositePassE2E+"\n")
			s := startBg(t, dir, "--unlock", "backend", "--passphrase-fd", cfd, "serve", "--shelley-genesis", w.r.genesis)
			s.waitFor(t, "asking vault-transit")
			s.waitFor(t, `Serving as "bob"`)
			s.stop(t)
			notLeaked(t, s.out.String(), tok, compositePassE2E)

			v.Must(t, "POST", mount+"/keys/"+key+"/rotate", map[string]any{})
			ok("after a rotation of the Transit key")
			// the slot follows the new version when it is removed and added again
			_, rec := template(t)
			_, pfd := fdIn(t, testPass+"\n")
			_, rfd := fdIn(t, rec+"\n")
			rf, rkfd := fdOut(t)
			if out, err := exec(t, nil, "-C", dir, "--passphrase-fd", pfd, "workspace", "slot", "remove", id[:8], "--recovery-key-in-fd", rfd, "--recovery-key-fd", rkfd); err != nil {
				t.Fatalf("remove: %v\n%s", err, out)
			}
			_ = contents(rf)
			addVaultSlot(t, dir)
			v.Must(t, "POST", mount+"/keys/"+key+"/config", map[string]any{"min_decryption_version": 2})
			ok("the old version retired, the slot made again")
			v.Must(t, "POST", mount+"/keys/"+key+"/rotate", map[string]any{})
			v.Must(t, "POST", mount+"/keys/"+key+"/config", map[string]any{"min_decryption_version": 3})
			fails("the slot's version retired", "min_decryption_version")
			v.Must(t, "POST", mount+"/keys/"+key+"/config", map[string]any{"min_decryption_version": 2})

			v.Must(t, "POST", "auth/token/revoke", map[string]any{"token": tok})
			fails("a revoked token", "does not accept the token")
			tok2 := newToken()
			t.Setenv("VAULT_TOKEN", tok2)
			ok("another token")

			if v.Audit != "" {
				log, err := os.ReadFile(v.Audit)
				if err != nil {
					t.Fatal(err)
				}
				for name, s := range map[string]string{"the first token": tok, "the second token": tok2, "the composite's passphrase": compositePassE2E, "the workspace's passphrase": testPass,
					"the slot id": id, "a ciphertext": `"vault:v`, "the workspace's directory": dir} {
					if strings.Contains(string(log), s) {
						t.Errorf("the audit log has %s in clear", name)
					}
				}
				v.Seal(t)
				fails("a sealed server", "sealed", tok2)
				if out, err := withPass(t, dir, testPass, "store", "verify"); err != nil {
					t.Errorf("the passphrase while Vault is sealed: %v\n%s", err, out)
				}
				v.Unseal(t)
				ok("unsealed")
			}
		})
	}
}

// Using a cold key makes no call to a real server beyond the unlock.
//
// spec: SPO-Xunlock-SEC-015
func TestRealVaultUsingAColdKeyAsksNothingMore(t *testing.T) {
	for at, v := range realsvc.Servers(t, false) {
		t.Run(at, func(t *testing.T) {
			mount, key, policy := v.Transit(t, map[string]any{"type": "aes256-gcm96"})
			t.Setenv("VAULT_TOKEN", v.NewToken(t, map[string]any{"policies": []string{policy}, "ttl": "30m"}))
			var n atomic.Int32
			front := v.Front(t, func(w http.ResponseWriter, r *http.Request, pass func()) { n.Add(1); pass() })
			dir := copyWorkspace(t)
			setVault(t, dir, realVaultTOML(front, "", mount, key))
			addVaultSlot(t, dir)
			const cold = "a passphrase for the cold keys only"
			calls := func(args ...string) int32 {
				t.Helper()
				_, cfd := fdIn(t, cold+"\n")
				before := n.Load()
				if out, err := throughBackend(t, dir, append([]string{"--cold-passphrase-fd", cfd}, args...)...); err != nil {
					t.Fatalf("%v: %v\n%s", args, err, out)
				}
				return n.Load() - before
			}
			if n := calls("pool", "vrf", "generate", poolName); n != 3 {
				t.Errorf("an unlock is %d calls, not the lookup, the key read and the decrypt", n)
			}
			for _, args := range [][]string{{"pool", "keys", "generate", poolName}, {"pool", "kes", "generate", poolName},
				{"pool", "opcert", "issue", poolName, "--offline", "--shelley-genesis", writeGenesis(t)}} {
				if n := calls(args...); n != 3 {
					t.Errorf("%v: %d calls, the unlock alone is 3", args, n)
				}
			}
		})
	}
}
