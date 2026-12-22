package s3

// The two credential sources, on the standard library: temporary credentials in
// the environment, and a web identity token exchanged at STS. Nothing else is
// read: no shared configuration or credentials file, no SSO token cache, no
// credential_process, no container or instance metadata endpoint.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/platform/mountfile"
	"github.com/mochipool/workbench/spo/internal/platform/stsweb"
)

// sources names the credential sources in every message that needs them.
const sources = "the supported sources are (1) the environment: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN and AWS_CREDENTIAL_EXPIRATION (for an AWS SSO, IAM Roles Anywhere or profile session: eval \"$(aws configure export-credentials --profile NAME --format env)\") and (2) a web identity (IRSA or Workload Identity federation): AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE. Shared configuration and credentials files, the SSO token cache, credential_process, ECS or EKS Pod Identity and EC2 instance roles are not read"

// ErrNoCredentials is returned when neither supported source is configured.
var ErrNoCredentials = errors.New("no AWS credentials in a supported source: " + sources)

const (
	maxTokenFile   = 16 << 10
	maxSTSAnswer   = 64 << 10
	stsDuration    = 3600 // seconds asked for
	stsTimeout     = 30 * time.Second
	defaultSession = "spo-backup"
)

// envCredentials is the set in the environment. The expiry is the one the tool
// that exported the set wrote beside it; a set without a session token or an
// expiry is refused by the client as not short-lived.
type envCredentials struct{ getenv func(string) string }

func (p envCredentials) Retrieve(context.Context) (s3client.Credentials, error) {
	// AWS marks a long-term access key AKIA and a temporary one ASIA. The token
	// and the expiry beside it are the operator's word, so the mark is checked.
	if strings.HasPrefix(p.getenv("AWS_ACCESS_KEY_ID"), "AKIA") {
		return s3client.Credentials{}, ErrStaticCredentials
	}
	c := s3client.Credentials{
		AccessKeyID:  p.getenv("AWS_ACCESS_KEY_ID"),
		Secret:       []byte(p.getenv("AWS_SECRET_ACCESS_KEY")),
		SessionToken: p.getenv("AWS_SESSION_TOKEN"),
	}
	if v := p.getenv("AWS_CREDENTIAL_EXPIRATION"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return s3client.Credentials{}, errors.New("AWS_CREDENTIAL_EXPIRATION is not an RFC 3339 time (for example 2030-01-02T15:04:05Z)")
		}
		c.Expires = t
	}
	return c, nil
}

type failedCredentials struct{ err error }

func (p failedCredentials) Retrieve(context.Context) (s3client.Credentials, error) {
	return s3client.Credentials{}, p.err
}

// webIdentity exchanges the token file for credentials with STS
// AssumeRoleWithWebIdentity (an unsigned call: the token is the credential).
type webIdentity struct {
	role, tokenFile, session string
	endpoint                 string // https://host[:port]/
	hc                       *http.Client
}

func (p *webIdentity) Retrieve(ctx context.Context) (s3client.Credentials, error) {
	var none s3client.Credentials
	raw, err := mountfile.Read(p.tokenFile, mountfile.Token(maxTokenFile))
	if err != nil {
		return none, fmt.Errorf("the web identity token file: %w", err)
	}
	defer stsweb.Wipe(raw)
	jwt := bytes.TrimRight(raw, "\r\n")
	if !stsweb.PrintableToken(jwt, maxTokenFile) {
		return none, fmt.Errorf("the web identity token file %s holds no token", p.tokenFile)
	}
	body := stsweb.Request(p.role, p.session, stsDuration, jwt)
	defer stsweb.Wipe(body)
	ctx, cancel := context.WithTimeout(ctx, stsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return none, errors.New("the STS request could not be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.hc.Do(req)
	if err != nil {
		return none, errors.New("STS did not answer") // the cause names the URL only
	}
	defer resp.Body.Close()
	ans, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSAnswer+1))
	defer stsweb.Wipe(ans)
	switch {
	case bytes.Contains(ans, []byte("<Code>ExpiredTokenException</Code>")):
		return none, fmt.Errorf("%w (STS: the web identity token has expired)", ErrCredentialsExpired)
	case resp.StatusCode != http.StatusOK: // a redirect is not followed and lands here
		return none, fmt.Errorf("STS refused the web identity or is not available (status %d)", resp.StatusCode)
	case err != nil || len(ans) > maxSTSAnswer:
		return none, errors.New("the STS answer could not be read within its bound")
	}
	a, err := stsweb.Parse(ans, time.Now())
	if err != nil {
		return none, err
	}
	return s3client.Credentials{
		AccessKeyID:  a.KeyID,
		Secret:       bytes.Clone(ans[a.Secret[0]:a.Secret[1]]),
		SessionToken: string(ans[a.Token[0]:a.Token[1]]),
		Expires:      a.Expires,
	}, nil
}

// credentialsFrom picks the source as the environment names it. A key pair in
// the environment comes first, so that a static key there is refused rather
// than silently passed over. It reads no file and sends nothing.
func credentialsFrom(getenv func(string) string, region string, stsEndpoint func() (string, error), roots *x509.CertPool) (s3client.Provider, error) {
	if getenv("AWS_ACCESS_KEY_ID") != "" && getenv("AWS_SECRET_ACCESS_KEY") != "" {
		return envCredentials{getenv}, nil
	}
	file, role := getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), getenv("AWS_ROLE_ARN")
	if file == "" {
		return failedCredentials{ErrNoCredentials}, nil
	}
	session := getenv("AWS_ROLE_SESSION_NAME")
	if session == "" {
		session = defaultSession
	}
	switch {
	case !stsweb.ValidRoleARN(role):
		return nil, errors.New("a web identity needs AWS_ROLE_ARN to be an IAM role ARN")
	case !filepath.IsAbs(file):
		return nil, errors.New("AWS_WEB_IDENTITY_TOKEN_FILE must be an absolute path")
	case !stsweb.ValidSessionName(session):
		return nil, errors.New("AWS_ROLE_SESSION_NAME is 2 to 64 of [A-Za-z0-9_=,.@-]")
	}
	endpoint, err := stsEndpoint()
	if err != nil {
		return nil, err
	}
	if endpoint == "" {
		if endpoint, err = stsweb.RegionEndpoint("sts", region); err != nil {
			return nil, err
		}
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w (the STS endpoint: check AWS_ENDPOINT_URL_STS)", ErrInsecureEndpoint)
	}
	hc := &http.Client{
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  stsTimeout,
			MaxResponseHeaderBytes: s3client.MaxHeaderBytes,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &webIdentity{role: role, tokenFile: file, session: session, endpoint: u.String(), hc: hc}, nil
}
