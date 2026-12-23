package s3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/test/s3stand"
)

const testRole = "arn:aws:iam::123456789012:role/backup"

func stsAnswer(expires time.Time) string {
	return "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>" +
		"<AccessKeyId>" + testKeyID + "</AccessKeyId><SecretAccessKey>" + testSecret + "</SecretAccessKey><SessionToken>" + testToken + "</SessionToken>" +
		"<Expiration>" + expires.UTC().Format(time.RFC3339) + "</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
}

// webEnv is the environment of a web identity whose STS is h. The STS server
// has the same test certificate as the stand-in, so one CA bundle serves both.
func webEnv(t *testing.T, h http.HandlerFunc) map[string]string {
	t.Helper()
	sts := httptest.NewTLSServer(h)
	t.Cleanup(sts.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("header.payload.signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_CREDENTIAL_EXPIRATION": "",
		"AWS_ROLE_ARN": testRole, "AWS_WEB_IDENTITY_TOKEN_FILE": token, "AWS_ENDPOINT_URL_STS": sts.URL,
	}
}

// spec: SPO-Xbackup-SEC-004
func TestS3WebIdentity(t *testing.T) {
	srv, _ := newSrv(t)
	var form url.Values
	over := webEnv(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(b))
		io.WriteString(w, stsAnswer(time.Now().Add(time.Hour)))
	})
	s := newStore(t, srv, over, "")
	if form != nil || len(srv.Records()) != 0 {
		t.Fatal("construction made a request")
	}
	if err := put(s, "a/x", "x"); err != nil {
		t.Fatal(err)
	}
	if form.Get("Action") != "AssumeRoleWithWebIdentity" || form.Get("RoleArn") != testRole || form.Get("WebIdentityToken") != "header.payload.signature" || form.Get("RoleSessionName") != "spo-backup" {
		t.Fatalf("%v", form)
	}
}

// spec: SPO-Xbackup-SEC-004, SPO-Xbackup-SEC-009
func TestS3WebIdentityRefusals(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
	}
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want error
		word string
	}{
		"refused":       {answer(403, "<ErrorResponse/>"), nil, "STS refused"},
		"expired token": {answer(400, "<ErrorResponse><Error><Code>ExpiredTokenException</Code></Error></ErrorResponse>"), ErrCredentialsExpired, "re-authenticate"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.invalid/", http.StatusTemporaryRedirect)
		}, nil, "STS refused"},
		"too long":   {answer(200, stsAnswer(time.Now().Add(13*time.Hour))), ErrCredentialsTooLong, "12 hours"},
		"not xml":    {answer(200, "nonsense"), nil, "credentials"},
		"over bound": {answer(200, strings.Repeat("x", maxSTSAnswer+1)), nil, "bound"},
	} {
		srv, _ := newSrv(t)
		err := put(newStore(t, srv, webEnv(t, c.h), ""), "a/x", "x")
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.word) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "header.payload") || strings.Contains(err.Error(), testSecret)) {
			t.Errorf("%s: a secret is in the error: %v", name, err)
		}
		if len(srv.Records()) != 0 {
			t.Errorf("%s: a request reached the store", name)
		}
	}
}

// spec: SPO-Xbackup-SEC-004, SPO-Xbackup-SEC-011
func TestS3WebIdentityConfiguration(t *testing.T) {
	srv, _ := newSrv(t)
	base := webEnv(t, func(http.ResponseWriter, *http.Request) {})
	for name, c := range map[string][2]string{
		"no role":       {"AWS_ROLE_ARN", ""},
		"relative path": {"AWS_WEB_IDENTITY_TOKEN_FILE", "token"},
		"session name":  {"AWS_ROLE_SESSION_NAME", "a b"},
		"plain http":    {"AWS_ENDPOINT_URL_STS", "http://127.0.0.1:9"},
	} {
		over := map[string]string{}
		for k, v := range base {
			over[k] = v
		}
		over[c[0]] = c[1]
		if _, err := New(context.Background(), "bkt", "", envOf(t, srv, over)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a key pair in the environment comes first: a static one is refused, not
	// passed over for the web identity
	over := map[string]string{}
	for k, v := range base {
		over[k] = v
	}
	over["AWS_ACCESS_KEY_ID"], over["AWS_SECRET_ACCESS_KEY"] = "AKIASTATIC", "static"
	if err := put(newStore(t, srv, over, ""), "a", "x"); !errors.Is(err, ErrStaticCredentials) {
		t.Errorf("%v", err)
	}
	// a token file another user could write is not read
	over["AWS_ACCESS_KEY_ID"], over["AWS_SECRET_ACCESS_KEY"] = "", ""
	os.Chmod(base["AWS_WEB_IDENTITY_TOKEN_FILE"], 0o666)
	if err := put(newStore(t, srv, over, ""), "a", "x"); err == nil || !strings.Contains(err.Error(), "token file") {
		t.Errorf("%v", err)
	}
	if n := count(srv, s3stand.OpPut); n != 0 {
		t.Errorf("%d puts", n)
	}
}

// Review R8: AWS_ENDPOINT_URL, set for a compatible store, is not where the web
// identity token goes.
//
// spec: SPO-Xbackup-SEC-101
func TestReviewTheWebIdentityTokenNeverGoesToTheGeneralEndpoint(t *testing.T) {
	srv, _ := newSrv(t)
	var asked int
	over := webEnv(t, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		io.WriteString(w, stsAnswer(time.Now().Add(time.Hour)))
	})
	general := over["AWS_ENDPOINT_URL_STS"]
	over["AWS_ENDPOINT_URL_STS"], over["AWS_ENDPOINT_URL"] = "", general
	_, err := New(context.Background(), "bkt", "", envOf(t, srv, over))
	if !errors.Is(err, ErrAmbiguousSTS) || !strings.Contains(err.Error(), "AWS_ENDPOINT_URL_STS") {
		t.Fatalf("%v", err)
	}
	if asked != 0 {
		t.Error("the token was sent")
	}
}
