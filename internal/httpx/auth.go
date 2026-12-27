// SPDX-License-Identifier: MPL-2.0

package httpx

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// AuthType identifies an outbound HTTP authentication scheme.
type AuthType string

const (
	AuthNone         AuthType = "none"
	AuthBasic        AuthType = "basic"
	AuthBearer       AuthType = "bearer"
	AuthAPIKey       AuthType = "api_key"
	AuthOAuth2Client AuthType = "oauth2_client"
	AuthOAuth2JWT    AuthType = "oauth2_jwt"
	AuthHMAC         AuthType = "hmac"
)

// AuthConfig configures outbound request authentication and token caching.
type AuthConfig struct {
	Type          AuthType
	Username      string
	Password      string
	Token         string
	Name          string // header or query param name for api_key / hmac header
	In            string // "header" (default) | "query"
	TokenURL      string
	ClientID      string
	ClientSecret  string
	Scope         string
	Audience      string
	AuthStyle     string // "basic" | "body"
	KeyID         string
	Alg           string // RS256 | RS384 | ES256 | ES384 | EdDSA
	PrivateKeyPEM string
	AssertionTTL  time.Duration
	Clock         clock.Clock
	HTTPClient    *http.Client
	Egress        *EgressPolicy // optional SSRF policy used when HTTPClient is nil
}

type tokenCacheEntry struct {
	accessToken string
	expiresAt   time.Time
}

// Authenticator applies credentials to outgoing requests with singleflight token refresh.
type Authenticator struct {
	cfg   AuthConfig
	clk   clock.Clock
	mu    sync.Mutex
	cache tokenCacheEntry
}

// NewAuthenticator creates an Authenticator from cfg.
func NewAuthenticator(cfg AuthConfig) *Authenticator {
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	if cfg.Type == "" {
		cfg.Type = AuthNone
	}
	return &Authenticator{cfg: cfg, clk: clk}
}

// SupportsRefresh reports whether 401 token refresh is supported for this AuthConfig.
func (a *Authenticator) SupportsRefresh() bool {
	return a != nil && (a.cfg.Type == AuthOAuth2Client || a.cfg.Type == AuthOAuth2JWT)
}

// Apply injects authentication headers or query parameters onto req (and optionally signs bodyBytes for HMAC).
func (a *Authenticator) Apply(ctx context.Context, req *http.Request, bodyBytes []byte, forceRefresh bool) error {
	if a == nil || a.cfg.Type == "" || a.cfg.Type == AuthNone {
		return nil
	}
	switch a.cfg.Type {
	case AuthBasic:
		raw := base64.StdEncoding.EncodeToString([]byte(a.cfg.Username + ":" + a.cfg.Password))
		req.Header.Set("Authorization", "Basic "+raw)
		return nil
	case AuthBearer:
		if a.cfg.Token == "" {
			return errs.New(errs.KindValidation, "httpx.empty_token", "bearer token is empty")
		}
		req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
		return nil
	case AuthAPIKey:
		name := strings.TrimSpace(a.cfg.Name)
		if name == "" {
			name = "X-Api-Key"
		}
		if strings.EqualFold(a.cfg.In, "query") {
			q := req.URL.Query()
			q.Set(name, a.cfg.Token)
			req.URL.RawQuery = q.Encode()
		} else {
			req.Header.Set(name, a.cfg.Token)
		}
		return nil
	case AuthHMAC:
		hdr := strings.TrimSpace(a.cfg.Name)
		if hdr == "" {
			hdr = "X-Signature-256"
		}
		req.Header.Set(hdr, SignHMAC([]byte(a.cfg.ClientSecret), bodyBytes))
		return nil
	case AuthOAuth2Client, AuthOAuth2JWT:
		tok, err := a.getToken(ctx, forceRefresh)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil
	default:
		return errs.New(errs.KindValidation, "httpx.unsupported_auth", fmt.Sprintf("unsupported auth type %q", a.cfg.Type))
	}
}

func (a *Authenticator) getToken(ctx context.Context, forceRefresh bool) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clk.Now().UTC()
	if !forceRefresh && a.cache.accessToken != "" && now.Add(30*time.Second).Before(a.cache.expiresAt) {
		return a.cache.accessToken, nil
	}
	if strings.TrimSpace(a.cfg.TokenURL) == "" {
		return "", errs.New(errs.KindValidation, "httpx.missing_token_url", "oauth2 requires token_url")
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if a.cfg.Scope != "" {
		form.Set("scope", a.cfg.Scope)
	}
	if a.cfg.Audience != "" {
		form.Set("audience", a.cfg.Audience)
	}

	if a.cfg.Type == AuthOAuth2JWT {
		assertion, err := a.BuildJWTAssertion(now)
		if err != nil {
			return "", err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	} else if !strings.EqualFold(a.cfg.AuthStyle, "basic") {
		form.Set("client_id", a.cfg.ClientID)
		if a.cfg.ClientSecret != "" {
			form.Set("client_secret", a.cfg.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "httpx.token_req_failed", "build token request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if a.cfg.Type == AuthOAuth2Client && strings.EqualFold(a.cfg.AuthStyle, "basic") {
		req.SetBasicAuth(a.cfg.ClientID, a.cfg.ClientSecret)
	}

	hc := a.cfg.HTTPClient
	if hc == nil {
		pol := EgressPolicy{AllowAnyPublic: true}
		if a.cfg.Egress != nil {
			pol = *a.cfg.Egress
		}
		if _, err := pol.ValidateURL(a.cfg.TokenURL); err != nil {
			return "", err
		}
		tr := &http.Transport{
			DialContext:           pol.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableCompression:    true,
		}
		hc = &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				if len(via) >= defaultMaxRedirects {
					return errs.New(errs.KindValidation, "httpx.too_many_redirects", fmt.Sprintf("exceeded max redirects (%d)", defaultMaxRedirects))
				}
				if _, err := pol.ValidateURL(r.URL.String()); err != nil {
					return err
				}
				stripRedirectCredentials(r, via, "")
				return nil
			},
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", errs.Wrap(errs.KindBusy, "httpx.token_fetch_failed", "request oauth2 token", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", errs.Wrap(errs.KindBusy, "httpx.token_read_failed", "read oauth2 token response", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", errs.New(errs.KindUnauthenticated, "httpx.token_rejected", fmt.Sprintf("token endpoint returned HTTP %d", resp.StatusCode))
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.AccessToken == "" {
		return "", errs.New(errs.KindInternal, "httpx.token_decode_failed", "invalid token endpoint response")
	}
	ttl := time.Duration(payload.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	a.cache = tokenCacheEntry{
		accessToken: payload.AccessToken,
		expiresAt:   now.Add(ttl),
	}
	return a.cache.accessToken, nil
}

// BuildJWTAssertion signs a SMART/OAuth2 client assertion using go-jose/v4.
func (a *Authenticator) BuildJWTAssertion(now time.Time) (string, error) {
	priv, err := parsePrivateKeyPEM(a.cfg.PrivateKeyPEM)
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "httpx.invalid_private_key", "parse JWT client private key", err)
	}
	alg := jose.SignatureAlgorithm(strings.TrimSpace(a.cfg.Alg))
	if alg == "" {
		switch priv.(type) {
		case *rsa.PrivateKey:
			alg = jose.RS384
		case *ecdsa.PrivateKey:
			alg = jose.ES384
		case ed25519.PrivateKey:
			alg = jose.EdDSA
		default:
			return "", errs.New(errs.KindValidation, "httpx.unsupported_key", "unsupported private key type")
		}
	}
	sopts := &jose.SignerOptions{}
	if a.cfg.KeyID != "" {
		sopts.WithHeader("kid", a.cfg.KeyID)
	}
	sopts.WithType("JWT")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: priv}, sopts)
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "httpx.signer_init_failed", "create JWS signer", err)
	}

	ttl := a.cfg.AssertionTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	var jtiBytes [16]byte
	_, _ = rand.Read(jtiBytes[:])
	aud := a.cfg.Audience
	if aud == "" {
		aud = a.cfg.TokenURL
	}
	claims := map[string]any{
		"iss": a.cfg.ClientID,
		"sub": a.cfg.ClientID,
		"aud": aud,
		"jti": hex.EncodeToString(jtiBytes[:]),
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
	}
	rawClaims, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(rawClaims)
	if err != nil {
		return "", errs.Wrap(errs.KindInternal, "httpx.jwt_sign_failed", "sign JWT assertion", err)
	}
	return obj.CompactSerialize()
}

// SignHMAC returns "sha256=<hex>" for body signed with secret.
func SignHMAC(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SignHMACWithTimestamp returns "sha256=<hex>" for "<timestamp>.<body>" signed with secret.
func SignHMACWithTimestamp(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACWebhookWithTimestamp verifies a timestamped webhook signature ("sha256=<hex>" or raw hex)
// over "<timestamp>.<body>" and enforces |now - ts| <= maxSkew (default 5 minutes).
func VerifyHMACWebhookWithTimestamp(secret []byte, signatureHeader, timestampHeader string, body []byte, now time.Time, maxSkew time.Duration) bool {
	if len(secret) == 0 {
		return false
	}
	sigHex := strings.TrimSpace(signatureHeader)
	tsStr := strings.TrimSpace(timestampHeader)
	if sigHex == "" || tsStr == "" {
		return false
	}
	if maxSkew <= 0 {
		maxSkew = 5 * time.Minute
	}
	ts, err := parseWebhookTimestamp(tsStr)
	if err != nil {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := now.Sub(ts)
	if skew < 0 {
		skew = -skew
	}
	if skew > maxSkew {
		return false
	}
	if strings.HasPrefix(strings.ToLower(sigHex), "sha256=") {
		sigHex = sigHex[len("sha256="):]
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(tsStr))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func parseWebhookTimestamp(s string) (time.Time, error) {
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(secs, 0).UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid webhook timestamp")
}

// VerifyHMACWebhook performs constant-time HMAC-SHA256 verification supporting "sha256=<hex>" or raw hex.
func VerifyHMACWebhook(secret []byte, signatureHeader string, body []byte) bool {
	if len(secret) == 0 || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	sigHex := strings.TrimSpace(signatureHeader)
	if strings.HasPrefix(strings.ToLower(sigHex), "sha256=") {
		sigHex = sigHex[len("sha256="):]
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func parsePrivateKeyPEM(pemStr string) (any, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("missing PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported PEM private key format")
}
