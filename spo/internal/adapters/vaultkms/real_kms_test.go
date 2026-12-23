package vaultkms

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
	"github.com/mochipool/workbench/spo/test/realsvc"
)

const kmsHint = "(docs/development/real-service-tests.md)"

// realKMS is the service the environment names, with the caller's credentials.
type realKMS struct {
	endpoint, arn string
	getenv        func(string) string
	// throwaway: an emulator on loopback, where a test may make and break keys
	throwaway bool
}

func kmsFromEnv(t *testing.T) realKMS {
	t.Helper()
	k := realKMS{endpoint: strings.TrimSuffix(os.Getenv(realsvc.KMSEndpoint), "/"), arn: os.Getenv(realsvc.KMSKeyARN), getenv: os.Getenv}
	if k.endpoint == "" {
		t.Skipf("needs a KMS: set %s to an emulator, or to the public endpoint of a key's region with %s and short-lived AWS credentials %s", realsvc.KMSEndpoint, realsvc.KMSKeyARN, kmsHint)
	}
	u, err := url.Parse(k.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	k.throwaway = loopbackIP(u.Hostname())
	switch {
	case os.Getenv(realsvc.KMSAccessKey) != "":
		k.getenv = env("AWS_ACCESS_KEY_ID", os.Getenv(realsvc.KMSAccessKey), "AWS_SECRET_ACCESS_KEY", os.Getenv(realsvc.KMSSecretKey), "AWS_SESSION_TOKEN", os.Getenv(realsvc.KMSSessionToken))
	case k.throwaway:
		k.getenv = env("AWS_ACCESS_KEY_ID", "ASIAEMULATORONLY0001", "AWS_SECRET_ACCESS_KEY", "emulator", "AWS_SESSION_TOKEN", "emulator")
	}
	if k.arn == "" {
		if !k.throwaway {
			t.Fatalf("%s is not a loopback address: the tests make no key there; name one in %s %s", realsvc.KMSEndpoint, realsvc.KMSKeyARN, kmsHint)
		}
		k.arn = k.newKey(t, map[string]any{})
	}
	return k
}

// do is one signed call of the test itself, in a region.
func (k realKMS) do(t *testing.T, region, action string, in any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(in)
	u, _ := url.Parse(k.endpoint)
	sk := secret.Take([]byte(k.getenv("AWS_SECRET_ACCESS_KEY")))
	defer sk.Destroy()
	target, tok := "TrentService."+action, k.getenv("AWS_SESSION_TOKEN")
	auth, date, err := sign(sigInput{Method: "POST", Host: u.Host, Path: "/", Headers: map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": target},
		Payload: body, Region: region, Service: "kms", Time: time.Now(), KeyID: k.getenv("AWS_ACCESS_KEY_ID"), Secret: sk, Token: tok})
	if err != nil {
		t.Fatal(err)
	}
	c, err := newConn(k.endpoint, "", 20*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	st, b, err := c.call(context.Background(), "POST", "/", http.Header{"Content-Type": {"application/x-amz-json-1.1"}, "X-Amz-Target": {target}, "X-Amz-Date": {date},
		"X-Amz-Security-Token": {tok}, "Authorization": {auth}}, body)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return st, out
}

func (k realKMS) newKey(t *testing.T, in map[string]any) string {
	t.Helper()
	st, out := k.do(t, "eu-west-1", "CreateKey", in)
	if st != 200 {
		t.Fatalf("CreateKey: %d %v", st, out)
	}
	return out["KeyMetadata"].(map[string]any)["Arn"].(string)
}

func (k realKMS) client(t *testing.T, endpoint, arn string, getenv func(string) string) *KMS {
	t.Helper()
	c, err := NewKMS(wrapport.BackendRef{Kind: wrapport.BackendAWSKMS, Address: endpoint, Key: arn},
		KMSOptions{PrivateEndpoint: endpoint, AllowLoopbackHTTP: k.throwaway, Timeout: 15 * time.Second, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// spec: SPO-Xunlock-IF-007, SPO-Xunlock-IF-010
func TestRealKMSPassesTheContract(t *testing.T) {
	k := kmsFromEnv(t)
	porttest.KeyWrapContract(t, porttest.KeyWrapSubject{Backend: k.client(t, k.endpoint, k.arn, k.getenv),
		Secrets: []string{k.getenv("AWS_SECRET_ACCESS_KEY"), k.getenv("AWS_SESSION_TOKEN")}})
}

// The states of a key, as the service words them.
//
// spec: SPO-Xunlock-PRE-041, SPO-Xunlock-OUT-720
func TestRealKMSKeyStates(t *testing.T) {
	k := kmsFromEnv(t)
	if !k.throwaway {
		t.Skip("makes, disables and deletes keys: an emulator on loopback only")
	}
	if os.Getenv(realsvc.KMSKeyARN) != "" {
		t.Skipf("%s names the one key to use", realsvc.KMSKeyARN)
	}
	arn := k.newKey(t, map[string]any{})
	region := strings.Split(arn, ":")[3]
	c := k.client(t, k.endpoint, arn, k.getenv)
	blob, b := mustWrap(t, c)
	opens(t, "an enabled key", c, blob, b)

	other := k.newKey(t, map[string]any{})
	refuses(t, "a blob of another key", k.client(t, k.endpoint, other, k.getenv), blob, wrapport.ErrBackendRefused, "")
	asym := k.newKey(t, map[string]any{"KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"})
	buf, _ := testB(t)
	if _, err := k.client(t, k.endpoint, asym, k.getenv).Wrap(context.Background(), buf, realWC); err == nil {
		// AWS documents InvalidKeyUsageException here; LocalStack encrypts and
		// echoes the algorithm it was asked for
		t.Log("differs from AWS: this emulator encrypted with an asymmetric key and SYMMETRIC_DEFAULT")
	} else {
		t.Logf("an asymmetric key: %v", err)
	}

	must := func(action string, in map[string]any) {
		t.Helper()
		in["KeyId"] = arn
		if st, out := k.do(t, region, action, in); st != 200 {
			t.Fatalf("%s: %d %v", action, st, out)
		}
	}
	must("DisableKey", map[string]any{})
	refuses(t, "a disabled key", c, blob, wrapport.ErrBackendConfig, "DisabledException")
	must("EnableKey", map[string]any{})
	opens(t, "enabled again", c, blob, b)
	if st, _ := k.do(t, region, "RotateKeyOnDemand", map[string]any{"KeyId": arn}); st == 200 {
		opens(t, "after a rotation", c, blob, b)
	} else {
		t.Logf("RotateKeyOnDemand: status %d", st)
	}
	must("ScheduleKeyDeletion", map[string]any{"PendingWindowInDays": 7})
	refuses(t, "a key scheduled for deletion", c, blob, wrapport.ErrBackendConfig, "")
	must("CancelKeyDeletion", map[string]any{})
	must("EnableKey", map[string]any{})
	opens(t, "the deletion cancelled", c, blob, b)

	refuses(t, "the key of another region", k.client(t, k.endpoint, strings.Replace(arn, region, "us-west-2", 1), k.getenv), blob, wrapport.ErrBackendConfig, "NotFoundException")
}

// A service that checks signatures: the wrong secret, the wrong session token,
// a session whose policy has no kms:Decrypt.
//
// spec: SPO-Xunlock-IF-010, SPO-Xunlock-OUT-720
func TestRealKMSRefusesCredentials(t *testing.T) {
	k := kmsFromEnv(t)
	c := k.client(t, k.endpoint, k.arn, k.getenv)
	blob, b := mustWrap(t, c)
	opens(t, "the credentials given", c, blob, b)
	with := func(name, value string) func(string) string {
		return func(n string) string {
			if n == name {
				return value
			}
			return k.getenv(n)
		}
	}
	wrong := k.client(t, k.endpoint, k.arn, with("AWS_SECRET_ACCESS_KEY", "notTheSecretAccessKey"))
	if got, err := wrong.Unwrap(context.Background(), blob, realWC); err == nil {
		got.Destroy()
		if !k.throwaway {
			t.Fatal("the service took a wrong secret key")
		}
		t.Skip("this emulator does not verify signatures")
	}
	// moto words these refusals as another protocol does, with status 403
	says := func(text string) string {
		if k.throwaway {
			return ""
		}
		return text
	}
	refuses(t, "a wrong secret key", wrong, blob, wrapport.ErrBackendCredential, says("clock"))
	refuses(t, "a wrong session token", k.client(t, k.endpoint, k.arn, with("AWS_SESSION_TOKEN", "notTheToken")), blob, wrapport.ErrBackendCredential, "")
	refuses(t, "an unknown key id", k.client(t, k.endpoint, k.arn, with("AWS_ACCESS_KEY_ID", "ASIAZZZZZZZZZZZZZZZZ")), blob, wrapport.ErrBackendCredential, "")
	late := k.client(t, k.endpoint, k.arn, k.getenv)
	late.o.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	if got, err := late.Unwrap(context.Background(), blob, realWC); err == nil && k.throwaway {
		got.Destroy()
		t.Log("this emulator does not check the time of a request")
	} else {
		refuses(t, "a clock an hour slow", late, blob, wrapport.ErrBackendCredential, "clock")
	}
	if s := strings.SplitN(os.Getenv(realsvc.KMSNoDecrypt), ",", 3); len(s) == 3 {
		nd := k.client(t, k.endpoint, k.arn, env("AWS_ACCESS_KEY_ID", s[0], "AWS_SECRET_ACCESS_KEY", s[1], "AWS_SESSION_TOKEN", s[2]))
		refuses(t, "a policy without kms:Decrypt", nd, blob, wrapport.ErrBackendCredential, says("AccessDeniedException"))
	}
}

// A web identity exchanged at the emulator's STS, and the call with what it gave.
//
// spec: SPO-Xunlock-IF-011
func TestRealKMSThroughAWebIdentity(t *testing.T) {
	k := kmsFromEnv(t)
	sts, role := os.Getenv(realsvc.STSEndpoint), os.Getenv(realsvc.KMSRole)
	if sts == "" || role == "" {
		t.Skipf("set %s and %s %s", realsvc.STSEndpoint, realsvc.KMSRole, kmsHint)
	}
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte("eyJhbGciOiJub25lIn0.eyJzdWIiOiJzcG8ifQ."), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewKMS(wrapport.BackendRef{Kind: wrapport.BackendAWSKMS, Address: k.endpoint, Key: k.arn}, KMSOptions{PrivateEndpoint: k.endpoint, PrivateSTSEndpoint: sts,
		AllowLoopbackHTTP: true, RoleARN: role, WebIdentityTokenFile: f, Timeout: 15 * time.Second, Getenv: env()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	blob, b := mustWrap(t, c)
	opens(t, "with assumed credentials", c, blob, b)
}

// A proxy in front that throttles and fails in AWS's words, then passes on.
//
// spec: SPO-Xunlock-SEC-010
func TestRealKMSBehindAFaultyFront(t *testing.T) {
	k := kmsFromEnv(t)
	if !k.throwaway {
		t.Skip("an emulator on loopback only: the credentials go through a proxy")
	}
	blob, _ := mustWrap(t, k.client(t, k.endpoint, k.arn, k.getenv))
	for _, c := range []struct {
		name   string
		status int
		body   string
		kind   error
		says   string
	}{
		{"throttled", 400, `{"__type":"ThrottlingException","message":"Rate exceeded"}`, wrapport.ErrBackendUnavailable, "ThrottlingException"},
		{"internal", 500, `{"__type":"KMSInternalException"}`, wrapport.ErrBackendUnavailable, "KMSInternalException"},
		{"a gateway", 502, `<html></html>`, wrapport.ErrBackendUnavailable, "502"},
		{"huge", 200, `{"Plaintext":"` + strings.Repeat("A", 1<<20) + `"}`, wrapport.ErrBackendResponse, ""},
		{"a redirect", 301, "", wrapport.ErrBackendResponse, "redirect"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", k.endpoint)
			w.WriteHeader(c.status)
			_, _ = io.Copy(w, bytes.NewReader([]byte(c.body)))
		}))
		refuses(t, c.name, k.client(t, srv.URL, k.arn, k.getenv), blob, c.kind, c.says)
		srv.Close()
	}
}
