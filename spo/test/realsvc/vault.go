// Package realsvc drives the real services of the opt-in tests: a Vault (or
// OpenBao) server the operator names, or one this package starts from a binary,
// on loopback, with TLS under a test CA. Nothing here is used by the default
// suite, and nothing is dialed but the configured endpoint and what the package
// started itself.
//
// The variables are described in docs/development/real-service-tests.md.
package realsvc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/platform/execx"
)

// The variables of the Vault tests.
const (
	// VaultAddr is the address of a running server (https, or http to a
	// loopback IP address), VaultToken a token for it and VaultCACert the PEM file
	// of its CA when the system roots do not have it. A root token of a throwaway
	// server lets the tests make mounts, keys, policies and tokens of their own;
	// any other token is used as it is, on the key VaultKey names
	// (<mount>/<name>).
	VaultAddr   = "SPO_TEST_VAULT_ADDR"
	VaultToken  = "SPO_TEST_VAULT_TOKEN"
	VaultCACert = "SPO_TEST_VAULT_CACERT"
	VaultKey    = "SPO_TEST_VAULT_KEY"
	// VaultBin is the path of a vault (or bao) binary: the tests start servers of
	// their own with it, which they can seal, stop and audit.
	VaultBin = "SPO_TEST_VAULT_BIN"
)

// Vault is a server a test administers through its API.
type Vault struct {
	Addr, CAFile string
	// Token administers the server (a root token), or is the one token there is
	// when Admin is false.
	Token string
	Admin bool
	// Audit is the file of the file audit device; "" for a server that was not
	// started here.
	Audit string
	// Namespace is sent with every call of Do; In sets it.
	Namespace string
	// Version is what sys/health says.
	Version string

	hc     *http.Client
	cfg    string
	bin    string
	unseal string
	dir    string
	// stop ends the server process and waits for it; nil when none runs
	stop func()
	// said is what the last process wrote, once it ended
	said string
}

// Servers returns the servers the environment names, by name; none skips the
// test. When needOwn, only a server started here will do.
func Servers(t *testing.T, needOwn bool) map[string]*Vault {
	t.Helper()
	out := map[string]*Vault{}
	if bin := os.Getenv(VaultBin); bin != "" {
		out["own"] = Start(t, bin, "raft")
	}
	if addr := os.Getenv(VaultAddr); addr != "" && !needOwn {
		out["at-address"] = attach(t, addr)
	}
	if len(out) == 0 {
		if needOwn {
			t.Skipf("needs a Vault server it can seal, stop and audit: set %s to a vault or bao binary (docs/development/real-service-tests.md)", VaultBin)
		}
		t.Skipf("needs a real Vault: set %s and %s, or %s to a vault or bao binary (docs/development/real-service-tests.md)", VaultAddr, VaultToken, VaultBin)
	}
	return out
}

func attach(t *testing.T, addr string) *Vault {
	t.Helper()
	v := &Vault{Addr: strings.TrimSuffix(addr, "/"), Token: os.Getenv(VaultToken), CAFile: os.Getenv(VaultCACert)}
	if v.Token == "" {
		t.Fatalf("%s is set and %s is not", VaultAddr, VaultToken)
	}
	v.hc = client(t, v.CAFile)
	st, out := v.Do(t, v.Token, "GET", "auth/token/lookup-self", nil)
	if st != 200 {
		t.Fatalf("the server at %s does not accept the token of %s (status %d)", VaultAddr, VaultToken, st)
	}
	pol, _ := out["data"].(map[string]any)["policies"].([]any)
	v.Admin = slices.Contains(pol, any("root"))
	if !v.Admin && os.Getenv(VaultKey) == "" {
		t.Fatalf("the token of %s is not a root token: name the Transit key it may use in %s as <mount>/<name>", VaultToken, VaultKey)
	}
	_, h := v.Do(t, "", "GET", "sys/health", nil)
	v.Version, _ = h["version"].(string)
	t.Logf("the server at the address of %s is version %s", VaultAddr, v.Version)
	return v
}

func client(t *testing.T, caFile string) *http.Client {
	t.Helper()
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			t.Fatal(err)
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(b) {
			t.Fatalf("%s holds no certificate", caFile)
		}
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tc}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// Do makes one API call and returns the status and the JSON answer.
func (v *Vault) Do(t *testing.T, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	st, out, err := v.do(token, method, path, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return st, out
}

func (v *Vault) do(token, method, path string, body any) (int, map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, v.Addr+"/v1/"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if v.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.Namespace)
	}
	resp, err := v.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	return resp.StatusCode, out, nil
}

// Raw makes one call with a body as it is and returns the answer's bytes; nil
// when there was none.
func (v *Vault) Raw(method, path, token string, body []byte) []byte {
	req, err := http.NewRequest(method, v.Addr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := v.hc.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b
}

// Must makes an administrator's call that has to succeed.
func (v *Vault) Must(t *testing.T, method, path string, body any) map[string]any {
	t.Helper()
	st, out := v.Do(t, v.Token, method, path, body)
	if st < 200 || st > 299 {
		t.Fatalf("%s %s: status %d %v", method, path, st, out["errors"])
	}
	return out
}

// In makes a namespace of the test's own and returns the server as seen from it;
// a server without namespaces (Vault's community edition) skips the test.
func (v *Vault) In(t *testing.T) *Vault {
	t.Helper()
	name := Name("spo-ns")
	if st, out := v.Do(t, v.Token, "POST", "sys/namespaces/"+name, map[string]any{}); st > 299 {
		t.Skipf("this server has no namespaces: status %d %v", st, out["errors"])
	}
	t.Cleanup(func() { _, _, _ = v.do(v.Token, "DELETE", "sys/namespaces/"+name, nil) })
	in := *v
	in.Namespace = name
	return &in
}

// Name is a name nothing else on the server has.
func Name(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%x", prefix, b)
}

// Transit mounts a Transit engine of the test's own with one key and a policy
// that allows what docs/how-to/unlock-with-vault-or-kms.md says and no more.
// It returns the mount, the key's name and the policy's; all are removed at the
// end of the test.
func (v *Vault) Transit(t *testing.T, key map[string]any) (mount, name, policy string) {
	t.Helper()
	if !v.Admin {
		t.Skip("needs a root token of a throwaway server")
	}
	mount, name, policy = Name("spo-transit"), "spo-unlock", Name("spo-unlock")
	v.Must(t, "POST", "sys/mounts/"+mount, map[string]any{"type": "transit"})
	v.Must(t, "POST", mount+"/keys/"+name, key)
	v.Policy(t, policy, DocumentedPolicy(mount, name))
	t.Cleanup(func() { _, _, _ = v.do(v.Token, "DELETE", "sys/mounts/"+mount, nil) })
	return mount, name, policy
}

// DocumentedPolicy is the policy of the how-to.
func DocumentedPolicy(mount, name string) string {
	return fmt.Sprintf(`path "%[1]s/keys/%[2]s" { capabilities = ["read"] }
path "%[1]s/encrypt/%[2]s" { capabilities = ["update"] }
path "%[1]s/decrypt/%[2]s" { capabilities = ["update"] }
`, mount, name)
}

// Policy writes an ACL policy.
func (v *Vault) Policy(t *testing.T, name, rules string) {
	t.Helper()
	v.Must(t, "PUT", "sys/policies/acl/"+name, map[string]any{"policy": rules})
	t.Cleanup(func() { _, _, _ = v.do(v.Token, "DELETE", "sys/policies/acl/"+name, nil) })
}

// NewToken creates a token with the options of auth/token/create.
func (v *Vault) NewToken(t *testing.T, opts map[string]any) string {
	t.Helper()
	auth, _ := v.Must(t, "POST", "auth/token/create", opts)["auth"].(map[string]any)
	tok, _ := auth["client_token"].(string)
	if tok == "" {
		t.Fatal("no token was made")
	}
	return tok
}

// AppRole logs in with a role of its own that has the policy, and returns the
// token.
func (v *Vault) AppRole(t *testing.T, policy string) string {
	t.Helper()
	m := Name("spo-approle")
	v.Must(t, "POST", "sys/auth/"+m, map[string]any{"type": "approle"})
	t.Cleanup(func() { _, _, _ = v.do(v.Token, "DELETE", "sys/auth/"+m, nil) })
	v.Must(t, "POST", "auth/"+m+"/role/spo", map[string]any{"token_policies": []string{policy}, "token_ttl": "10m", "secret_id_num_uses": 1})
	id := v.Must(t, "GET", "auth/"+m+"/role/spo/role-id", nil)["data"].(map[string]any)["role_id"]
	sid := v.Must(t, "POST", "auth/"+m+"/role/spo/secret-id", map[string]any{})["data"].(map[string]any)["secret_id"]
	st, out := v.Do(t, "", "POST", "auth/"+m+"/login", map[string]any{"role_id": id, "secret_id": sid})
	if st != 200 {
		t.Fatalf("the AppRole login: status %d %v", st, out["errors"])
	}
	return out["auth"].(map[string]any)["client_token"].(string)
}

// Start starts a server from a vault or bao binary, not in dev mode: storage
// "raft" or "file", TLS with a certificate for 127.0.0.1 under a CA made here,
// initialised and unsealed with one key share, and a file audit device. It is
// stopped at the end of the test.
func Start(t *testing.T, bin, storage string) *Vault {
	t.Helper()
	dir := t.TempDir()
	ca := newCA(t, dir)
	v := server(t, bin, dir, storage, "a", ca)
	st, out := v.Do(t, "", "PUT", "sys/init", map[string]any{"secret_shares": 1, "secret_threshold": 1})
	if st != 200 {
		t.Fatalf("init: status %d %v", st, out["errors"])
	}
	v.unseal = out["keys_base64"].([]any)[0].(string)
	v.Token, v.Admin = out["root_token"].(string), true
	v.Unseal(t)
	_, h := v.Do(t, "", "GET", "sys/health", nil)
	v.Version, _ = h["version"].(string)
	t.Logf("started %s %s on %s storage with TLS", filepath.Base(bin), v.Version, storage)
	return v
}

// Standby starts a second node of a raft server and returns it, unsealed, as a
// standby.
func (v *Vault) Standby(t *testing.T) *Vault {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(v.dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := server(t, v.bin, v.dir, "raft", "b", parseCA(t, v.dir, b))
	ca, err := os.ReadFile(v.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	s.Token, s.Admin, s.unseal = v.Token, true, v.unseal
	if st, out := s.Do(t, "", "POST", "sys/storage/raft/join", map[string]any{"leader_api_addr": v.Addr, "leader_ca_cert": string(ca)}); st != 200 {
		t.Fatalf("raft join: status %d %v", st, out["errors"])
	}
	s.unsealUntil(t, "a standby", func(st int) bool { return st == 429 })
	return s
}

// Seal seals the server; Unseal opens it again and waits until it is active.
func (v *Vault) Seal(t *testing.T) { t.Helper(); v.Must(t, "PUT", "sys/seal", nil) }

// Unseal unseals the server and waits until it answers as the active node.
func (v *Vault) Unseal(t *testing.T) {
	t.Helper()
	v.unsealUntil(t, "active", func(st int) bool { return st == 200 })
}

func (v *Vault) unsealUntil(t *testing.T, what string, ok func(int) bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		st, _, err := v.do("", "GET", "sys/health", nil)
		if err == nil && ok(st) {
			return
		}
		if err == nil && st == 503 {
			_, _, _ = v.do("", "PUT", "sys/unseal", map[string]any{"key": v.unseal})
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the server did not become %s\n%s", what, v.log())
}

// log ends the server and returns the end of what it wrote.
func (v *Vault) log() string {
	v.Stop()
	return v.said[max(0, len(v.said)-4000):]
}

// Stop ends the server process; Run starts it again, sealed.
func (v *Vault) Stop() {
	if v.stop != nil {
		v.stop()
		v.stop = nil
	}
}

// Run starts the server process and waits until it answers.
func (v *Vault) Run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, err := execx.OS{}.Run(ctx, execx.Cmd{Path: v.bin, Args: execx.Lits("server", "-config="+v.cfg), Env: v.env()})
		v.said = fmt.Sprintf("%s%s%v", r.Stdout, r.Stderr, err)
	}()
	v.stop = func() { cancel(); <-done }
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, err := v.do("", "GET", "sys/health", nil); err == nil {
			return
		}
		select {
		case <-done:
			t.Fatalf("%s: the server ended\n%s", VaultBin, v.log())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("the server did not answer\n%s", v.log())
}

func (v *Vault) env() []string {
	return []string{"HOME=" + filepath.Dir(v.cfg), "PATH=" + os.Getenv("PATH")}
}

func server(t *testing.T, bin, dir, storage, node string, ca *authority) *Vault {
	t.Helper()
	home := filepath.Join(dir, node)
	data := filepath.Join(home, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := ca.issue(t, home)
	api, cluster := freePort(t), freePort(t)
	audit := filepath.Join(home, "audit.log")
	// the audit device is declared here because OpenBao takes one from its
	// configuration only; Vault ignores the block and gets it through the API
	st := fmt.Sprintf("storage \"file\" {\n  path = %q\n}\n", data)
	if storage == "raft" {
		st = fmt.Sprintf("storage \"raft\" {\n  path = %q\n  node_id = %q\n}\n", data, node)
	}
	cfg := fmt.Sprintf(`disable_mlock = true
ui = false
api_addr = "https://%[1]s"
cluster_addr = "https://%[2]s"
%[3]slistener "tcp" {
  address = "%[1]s"
  cluster_address = "%[2]s"
  tls_cert_file = %[4]q
  tls_key_file = %[5]q
}
`, api, cluster, st, cert, key)
	p := filepath.Join(home, "server.hcl")
	v := &Vault{Addr: "https://" + api, CAFile: ca.file, Audit: audit, bin: bin, cfg: p, dir: dir, hc: client(t, ca.file)}
	ver, err := execx.OS{}.Run(t.Context(), execx.Cmd{Path: bin, Args: execx.Lits("version"), Env: v.env()})
	if err != nil {
		t.Fatalf("%s: %v", VaultBin, err)
	}
	if strings.HasPrefix(string(ver.Stdout), "OpenBao") {
		cfg += fmt.Sprintf("audit \"file\" \"file\" {\n  options {\n    file_path = %q\n  }\n}\n", audit)
	}
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	v.Run(t)
	t.Cleanup(v.Stop)
	return v
}

// EnableAudit turns the file audit device on where it is not declared in the
// configuration.
func (v *Vault) EnableAudit(t *testing.T) {
	t.Helper()
	if v.Audit == "" {
		t.Skip("the audit file of a server that was not started here cannot be read")
	}
	if _, err := os.Stat(v.Audit); err == nil {
		return
	}
	v.Must(t, "PUT", "sys/audit/file", map[string]any{"type": "file", "options": map[string]string{"file_path": v.Audit}})
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	file string
}

// NewCA makes a CA nobody trusts and returns its PEM file.
func NewCA(t *testing.T) string { t.Helper(); return newCA(t, t.TempDir()).file }

func newCA(t *testing.T, dir string) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "spo test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", der)
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "ca.key"), "PRIVATE KEY", kb)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert: cert, key: key, file: filepath.Join(dir, "ca.pem")}
}

func parseCA(t *testing.T, dir string, keyPEM []byte) *authority {
	t.Helper()
	kb, _ := pem.Decode(keyPEM)
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert: c, key: k.(*ecdsa.PrivateKey), file: filepath.Join(dir, "ca.pem")}
}

// issue writes a server certificate for 127.0.0.1 only.
func (a *authority) issue(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "spo test vault"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "PRIVATE KEY", kb)
	return certFile, keyFile
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Front starts a loopback proxy in front of the server that hands each request
// to between, which may answer itself or pass the request on. It returns the
// address of the proxy (plain http).
func (v *Vault) Front(t *testing.T, between func(w http.ResponseWriter, r *http.Request, pass func())) string {
	t.Helper()
	noFollow := *v.hc
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		between(w, r, func() {
			req, err := http.NewRequestWithContext(r.Context(), r.Method, v.Addr+r.URL.Path, r.Body)
			if err != nil {
				return
			}
			req.Header = r.Header.Clone()
			resp, err := noFollow.Do(req)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				if k != "Content-Length" {
					w.Header()[k] = vs
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		})
	})}
	go srv.Serve(l)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
	})
	return "http://" + l.Addr().String()
}
