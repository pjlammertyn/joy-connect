// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

const oidcStateCookieAAD = "oidc.state"

// OIDCAuthenticator validates OIDC Authorization Code + PKCE callbacks via coreos/go-oidc/v3.
type OIDCAuthenticator struct {
	cfg        config.OIDCConfig
	httpClient *http.Client
	provider   *oidc.Provider
	oauth2Cfg  oauth2.Config
	verifier   *oidc.IDTokenVerifier
}

// NewOIDCAuthenticator performs OIDC discovery and prepares verifier and OAuth2 client settings.
func NewOIDCAuthenticator(ctx context.Context, cfg config.OIDCConfig, redirectURL, clientSecret string, httpClient *http.Client) (*OIDCAuthenticator, error) {
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		return nil, errs.New(errs.KindValidation, "missing_oidc_issuer", "OIDC issuer URL is required")
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errs.New(errs.KindValidation, "missing_oidc_client_id", "OIDC client_id is required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	pCtx := oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(pCtx, issuer)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "oidc_discovery_failed", "discover OIDC provider", err)
	}
	oauthCfg := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})
	return &OIDCAuthenticator{
		cfg:        cfg,
		httpClient: httpClient,
		provider:   provider,
		oauth2Cfg:  oauthCfg,
		verifier:   verifier,
	}, nil
}

// StartURL constructs the PKCE S256 authorization redirect URL.
func (a *OIDCAuthenticator) StartURL(_ context.Context, state, nonce, codeChallenge string) (string, error) {
	if strings.TrimSpace(state) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(codeChallenge) == "" {
		return "", errs.New(errs.KindValidation, "invalid_oidc_start_params", "state, nonce, and code_challenge are required")
	}
	url := a.oauth2Cfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return url, nil
}

// AuthenticateCallback exchanges authorization code with PKCE verifier, verifies ID token & nonce, and extracts mapped roles.
func (a *OIDCAuthenticator) AuthenticateCallback(ctx context.Context, code, codeVerifier, expectedNonce string) (ExternalIdentity, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(codeVerifier) == "" {
		return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "invalid_oidc_callback", "authorization code and verifier are required")
	}
	oCtx := context.WithValue(ctx, oauth2.HTTPClient, a.httpClient)
	tok, err := a.oauth2Cfg.Exchange(oCtx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return ExternalIdentity{}, errs.Wrap(errs.KindUnauthenticated, "oidc_exchange_failed", "exchange OIDC authorization code", err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "missing_id_token", "OIDC token response did not include id_token")
	}
	vCtx := oidc.ClientContext(ctx, a.httpClient)
	idToken, err := a.verifier.Verify(vCtx, rawIDToken)
	if err != nil {
		return ExternalIdentity{}, errs.Wrap(errs.KindUnauthenticated, "invalid_id_token", "verify OIDC id_token", err)
	}
	if expectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(expectedNonce)) != 1 {
			return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "oidc_nonce_mismatch", "OIDC id_token nonce mismatch")
		}
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return ExternalIdentity{}, errs.Wrap(errs.KindUnauthenticated, "oidc_claims_decode", "decode OIDC claims", err)
	}
	acr, _ := claims["acr"].(string)
	acrMatched := false
	if reqACR := strings.TrimSpace(a.cfg.RequiredACR); reqACR != "" {
		if subtle.ConstantTimeCompare([]byte(acr), []byte(reqACR)) != 1 {
			return ExternalIdentity{}, errs.New(errs.KindForbidden, "oidc_acr_required", fmt.Sprintf("OIDC acr %q does not meet required_acr %q", acr, reqACR))
		}
		acrMatched = true
	}

	emailVerified, _ := claims["email_verified"].(bool)
	username := ""
	for _, key := range []string{"preferred_username", "email", "sub"} {
		if key == "email" && !emailVerified {
			continue
		}
		if s, ok := claims[key].(string); ok && strings.TrimSpace(s) != "" {
			username = strings.TrimSpace(s)
			break
		}
	}
	if username == "" {
		username = idToken.Subject
	}

	extID := idToken.Subject
	if iss := strings.TrimSpace(idToken.Issuer); iss != "" {
		extID = iss + "|" + idToken.Subject
	}

	mfaSatisfied := acrMatched || oidcClaimsIndicateMFA(claims, acr)

	rawRoles := extractDottedStringSlice(claims, a.cfg.RoleClaim)
	mapped := mapExternalStrings(rawRoles, a.cfg.RoleMap)
	if len(mapped) == 0 && len(a.cfg.DefaultRoles) > 0 {
		mapped = append(mapped, a.cfg.DefaultRoles...)
	}

	return ExternalIdentity{
		Source:       "oidc",
		ExternalID:   extID,
		Username:     username,
		Roles:        uniqueStrings(mapped),
		Groups:       rawRoles,
		MFASatisfied: mfaSatisfied,
	}, nil
}

func oidcClaimsIndicateMFA(claims map[string]any, acr string) bool {
	if amr := extractDottedStringSlice(claims, "amr"); len(amr) > 0 {
		for _, m := range amr {
			switch strings.ToLower(strings.TrimSpace(m)) {
			case "mfa", "otp", "totp", "hwk", "swk", "fido", "pop":
				return true
			}
		}
	}
	la := strings.ToLower(strings.TrimSpace(acr))
	if la != "" && (strings.Contains(la, "mfa") || strings.Contains(la, "aal2") || strings.Contains(la, "aal3")) {
		return true
	}
	return false
}

// GeneratePKCEVerifier creates a 43-char base64url PKCE verifier backed by src.
func GeneratePKCEVerifier(src rnd.Source) (string, error) {
	if src == nil {
		src = rnd.Crypto()
	}
	var buf [32]byte
	if _, err := src.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

// PKCEChallengeS256 computes the BASE64URL-ENCODE(SHA256(verifier)) PKCE S256 challenge.
func PKCEChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// OIDCStatePayload stores anti-CSRF state, nonce, PKCE verifier, app target, and expiration.
type OIDCStatePayload struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	App          string `json:"app"`
	ExpiresAtNs  int64  `json:"expires_at_ns"`
}

// SealOIDCStateCookie encrypts and authenticates an OIDCStatePayload with the active KeyRing key.
func SealOIDCStateCookie(ring *secrets.KeyRing, src rnd.Source, p OIDCStatePayload) (string, error) {
	if ring == nil {
		return "", errs.New(errs.KindInternal, "missing_keyring", "secret keyring is required for OIDC state cookie")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	env, err := secrets.Encrypt(oidcStateCookieAAD, raw, ring.Active(), src)
	if err != nil {
		return "", err
	}
	wire, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

// OpenOIDCStateCookie verifies and decrypts a sealed OIDC state cookie value.
func OpenOIDCStateCookie(ring *secrets.KeyRing, token string, now time.Time) (OIDCStatePayload, error) {
	if ring == nil {
		return OIDCStatePayload{}, errs.New(errs.KindInternal, "missing_keyring", "secret keyring is required for OIDC state cookie")
	}
	wire, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		return OIDCStatePayload{}, errs.New(errs.KindUnauthenticated, "invalid_oidc_state", "malformed OIDC state cookie")
	}
	var env secrets.Envelope
	if err := json.Unmarshal(wire, &env); err != nil {
		return OIDCStatePayload{}, errs.New(errs.KindUnauthenticated, "invalid_oidc_state", "invalid OIDC state envelope")
	}
	plain, err := secrets.Decrypt(oidcStateCookieAAD, env, ring)
	if err != nil {
		return OIDCStatePayload{}, errs.New(errs.KindUnauthenticated, "invalid_oidc_state", "failed to authenticate OIDC state cookie")
	}
	var p OIDCStatePayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return OIDCStatePayload{}, errs.New(errs.KindUnauthenticated, "invalid_oidc_state", "corrupt OIDC state payload")
	}
	if p.ExpiresAtNs > 0 && now.UnixNano() > p.ExpiresAtNs {
		return OIDCStatePayload{}, errs.New(errs.KindUnauthenticated, "oidc_state_expired", "OIDC login state has expired")
	}
	return p, nil
}

func extractDottedStringSlice(claims map[string]any, dotted string) []string {
	path := strings.TrimSpace(dotted)
	if path == "" {
		path = "roles"
	}
	var cur any = claims
	for _, seg := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[seg]
		if !ok {
			return nil
		}
	}
	switch v := cur.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return uniqueStrings(v)
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{strings.TrimSpace(v)}
	default:
		return nil
	}
}

func mapExternalStrings(inputs []string, mapping map[string][]string) []string {
	var out []string
	for _, item := range inputs {
		if roles, ok := mapping[item]; ok {
			out = append(out, roles...)
		} else if len(mapping) == 0 && !errors.Is(nil, nil) {
			_ = item
		}
	}
	return uniqueStrings(out)
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}
