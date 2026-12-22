// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/pquerna/otp/totp"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hdrJSON)
	p := base64.RawURLEncoding.EncodeToString(payJSON)
	signingInput := h + "." + p
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(cryptorand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func setupExternalAuthService(t *testing.T, ldp LDAPProvider, ldpCfg config.LDAPConfig) (*Service, *clock.Fake, *secrets.KeyRing) {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000000, 0))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "ext_auth.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(t.TempDir(), "ext_aud.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	az, _ := authz.NewStore(db, clk, idg)
	_ = az.SeedBuiltInRoles(ctx)

	var mk [32]byte
	for i := range mk {
		mk[i] = byte(i + 1)
	}
	ring, err := secrets.NewKeyRing(secrets.MasterKey{ID: 1, Key: mk})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(Options{
		DB:      db,
		Authz:   az,
		KeyRing: ring,
		Audit:   aud,
		Config: config.AuthConfig{
			Local:           true,
			BreakglassAdmin: "breakadmin",
			LDAP:            ldpCfg,
		},
		LDAP:           ldp,
		Clock:          clk,
		IDGen:          idg,
		Argon2Override: &Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, KeyLen: 32, SaltLen: 16},
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, clk, ring
}

func TestOIDCAuthenticatorPKCEClaimsNonceACRandJIT(t *testing.T) {
	ctx := context.Background()
	priv, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://idp.joy.local"
	var nextNonce = "nonce-1"
	var nextACR = "urn:mfa:gold"
	var nextChallenge string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/authorize",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		verifier := r.Form.Get("code_verifier")
		if PKCEChallengeS256(verifier) != nextChallenge {
			http.Error(w, "invalid pkce verifier", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		idTok := signTestRS256JWT(t, priv, "k1", map[string]any{
			"iss":                issuer,
			"sub":                "oidc-sub-42",
			"aud":                "joy-client",
			"exp":                now.Add(5 * time.Minute).Unix(),
			"iat":                now.Unix(),
			"nonce":              nextNonce,
			"acr":                nextACR,
			"preferred_username": "alice.oidc",
			"realm_access": map[string]any{
				"roles": []string{"joy-operators", "unrelated"},
			},
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-123",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idTok,
		})
	})

	httpCli := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	oidcCfg := config.OIDCConfig{
		Enabled:      true,
		Issuer:       issuer,
		ClientID:     "joy-client",
		RoleClaim:    "realm_access.roles",
		JIT:          true,
		DefaultRoles: []string{"viewer"},
		RequiredACR:  "urn:mfa:gold",
		RoleMap:      map[string][]string{"joy-operators": {"operator"}},
	}
	authObj, err := NewOIDCAuthenticator(ctx, oidcCfg, "https://app.local/api/v1/auth/oidc/callback", "sec", httpCli)
	if err != nil {
		t.Fatalf("NewOIDCAuthenticator: %v", err)
	}

	verifier, err := GeneratePKCEVerifier(rnd.Crypto())
	if err != nil {
		t.Fatal(err)
	}
	challenge := PKCEChallengeS256(verifier)
	nextChallenge = challenge
	startURL, err := authObj.StartURL(ctx, "st-1", "nonce-1", challenge)
	if err != nil {
		t.Fatal(err)
	}
	parsedStart, _ := url.Parse(startURL)
	if parsedStart.Query().Get("code_challenge_method") != "S256" || parsedStart.Query().Get("nonce") != "nonce-1" {
		t.Fatalf("unexpected OIDC start URL: %s", startURL)
	}

	extID, err := authObj.AuthenticateCallback(ctx, "auth-code-1", verifier, "nonce-1")
	if err != nil {
		t.Fatalf("AuthenticateCallback: %v", err)
	}
	if extID.Username != "alice.oidc" || len(extID.Roles) != 1 || extID.Roles[0] != "operator" {
		t.Fatalf("unexpected ExternalIdentity: %+v", extID)
	}

	// Wire with Service.LoginExternal (JIT enabled + disabled + sealed cookie test)
	svc, clk, ring := setupExternalAuthService(t, nil, config.LDAPConfig{})
	if _, err := svc.LoginExternal(ctx, extID, AppViewer, "127.0.0.1", "ua", false, nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected JIT=false rejection, got %v", err)
	}
	res, err := svc.LoginExternal(ctx, extID, AppViewer, "127.0.0.1", "ua", true, []string{"viewer"})
	if err != nil || res.Session == nil || res.User.AuthSource != "oidc" {
		t.Fatalf("LoginExternal = (%+v, %v)", res, err)
	}
	// Sealed OIDC state cookie roundtrip + tamper + expiry
	sealed, err := SealOIDCStateCookie(ring, rnd.Crypto(), OIDCStatePayload{
		State: "st-1", Nonce: "nonce-1", CodeVerifier: verifier, App: AppDesigner, ExpiresAtNs: clk.Now().Add(5 * time.Minute).UnixNano(),
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenOIDCStateCookie(ring, sealed, clk.Now())
	if err != nil || opened.State != "st-1" || opened.CodeVerifier != verifier {
		t.Fatalf("OpenOIDCStateCookie = (%+v, %v)", opened, err)
	}
	if _, err := OpenOIDCStateCookie(ring, "tampered", clk.Now()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected tamper failure")
	}
	if _, err := OpenOIDCStateCookie(ring, sealed, clk.Now().Add(10*time.Minute)); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expiry failure")
	}

	// Nonce mismatch & ACR mismatch rejections
	if _, err := authObj.AuthenticateCallback(ctx, "auth-code-1", verifier, "wrong-nonce"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected nonce mismatch err, got %v", err)
	}
	nextACR = "urn:mfa:weak"
	if _, err := authObj.AuthenticateCallback(ctx, "auth-code-1", verifier, "nonce-1"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected ACR mismatch forbidden err, got %v", err)
	}
}

type mockLDAPClient struct {
	ldap.Client
	binds       []string
	searchFilt  []string
	entries     []*ldap.Entry
	groupEntry  []*ldap.Entry
	userBindErr error
	startTLSErr error
}

func (m *mockLDAPClient) Close() error             { return nil }
func (m *mockLDAPClient) SetTimeout(time.Duration) {}
func (m *mockLDAPClient) StartTLS(*tls.Config) error {
	return m.startTLSErr
}
func (m *mockLDAPClient) Bind(username, password string) error {
	m.binds = append(m.binds, username)
	if strings.Contains(username, "uid=alice") && m.userBindErr != nil {
		return m.userBindErr
	}
	return nil
}
func (m *mockLDAPClient) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	m.searchFilt = append(m.searchFilt, req.Filter)
	if strings.Contains(req.BaseDN, "ou=groups") {
		return &ldap.SearchResult{Entries: m.groupEntry}, nil
	}
	return &ldap.SearchResult{Entries: m.entries}, nil
}

func TestLDAPAuthenticatorSecurityInjectionAndBreakglass(t *testing.T) {
	ctx := context.Background()

	// Fail-closed TLS checks
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldap://ldap.local:389", UserBaseDN: "dc=x"}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("plaintext ldap without StartTLS/IUnderstand should fail")
	}
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldaps://ldap.local:636"}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("missing user_base_dn should fail")
	}

	mockCli := &mockLDAPClient{
		entries: []*ldap.Entry{
			ldap.NewEntry("uid=alice,ou=users,dc=joy,dc=local", map[string][]string{
				"uid":      {"alice"},
				"memberOf": {"cn=hl7-ops,ou=groups,dc=joy,dc=local"},
			}),
		},
		groupEntry: []*ldap.Entry{
			ldap.NewEntry("cn=nested-admins,ou=groups,dc=joy,dc=local", map[string][]string{"cn": {"nested-admins"}}),
		},
	}

	cfg := config.LDAPConfig{
		Enabled:      true,
		URL:          "ldap://ldap.local:389",
		StartTLS:     true,
		BindDN:       "cn=svc,dc=joy,dc=local",
		UserBaseDN:   "ou=users,dc=joy,dc=local",
		GroupBaseDN:  "ou=groups,dc=joy,dc=local",
		NestedGroups: true,
		JIT:          true,
		GroupMap:     map[string][]string{"nested-admins": {"operator"}},
	}
	ldp, err := NewLDAPAuthenticator(cfg, "bind-secret", WithLDAPDialer(func(context.Context, string, *tls.Config) (ldap.Client, error) {
		return mockCli, nil
	}))
	if err != nil {
		t.Fatalf("NewLDAPAuthenticator: %v", err)
	}

	// Empty password must fail immediately (no anonymous bind)
	if _, err := ldp.Authenticate(ctx, "alice", ""); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("empty password must fail")
	}

	// Injection character escaping test in filter
	extID, err := ldp.Authenticate(ctx, "alice*)(|(uid=*", "pass-123")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(mockCli.searchFilt) == 0 || !strings.Contains(mockCli.searchFilt[0], `\2a\29`) {
		t.Fatalf("expected LDAP filter metacharacters escaped, got filters=%v", mockCli.searchFilt)
	}
	if extID.Source != "ldap" || len(extID.Roles) != 1 || extID.Roles[0] != "operator" {
		t.Fatalf("unexpected LDAP identity: %+v", extID)
	}

	// Wire into Service.Login + test breakglass local admin when LDAP bind fails
	mockCli.userBindErr = errors.New("ldap down")
	svc, _, _ := setupExternalAuthService(t, ldp, cfg)
	if _, err := svc.CreateUser(ctx, CreateUserInput{Username: "breakadmin", Password: "BreakGlass-Strong-2026!"}); err != nil {
		t.Fatal(err)
	}
	uBA, _ := svc.GetUserByUsername(ctx, "breakadmin")
	if err := svc.authz.PutBindings(ctx, uBA.ID, []authz.Binding{{PrincipalID: uBA.ID, RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "test"); err != nil {
		t.Fatal(err)
	}

	if res, err := svc.Login(ctx, LoginInput{Username: "breakadmin", Password: "BreakGlass-Strong-2026!", App: AppDesigner}); err != nil || res.Session == nil {
		t.Fatalf("breakglass local login failed while LDAP active: %+v %v", res, err)
	}

	// Happy path LDAP login through Service.Login
	mockCli.userBindErr = nil
	if res, err := svc.Login(ctx, LoginInput{Username: "alice", Password: "user-pass", App: AppViewer}); err != nil || res.User.AuthSource != "ldap" {
		t.Fatalf("LDAP Service.Login failed: %+v %v", res, err)
	}
}

func TestExternalAuthValidationAndErrorBranches(t *testing.T) {
	ctx := context.Background()

	// NewOIDCAuthenticator validation & discovery errors
	if _, err := NewOIDCAuthenticator(ctx, config.OIDCConfig{ClientID: "c1"}, "https://app/cb", "s", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing_oidc_issuer validation, got %v", err)
	}
	if _, err := NewOIDCAuthenticator(ctx, config.OIDCConfig{Issuer: "https://idp.local"}, "https://app/cb", "s", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing_oidc_client_id validation, got %v", err)
	}
	failHTTP := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusInternalServerError)
		return rec.Result(), nil
	})}
	if _, err := NewOIDCAuthenticator(ctx, config.OIDCConfig{Issuer: "https://idp.local", ClientID: "c1"}, "https://app/cb", "s", failHTTP); err == nil {
		t.Fatalf("expected discovery failure")
	}

	// StartURL validation, extractDottedStringSlice, and OIDC state cookie invalid inputs
	var nilAuth *OIDCAuthenticator
	_ = nilAuth
	dummyAuth := &OIDCAuthenticator{}
	if _, err := dummyAuth.StartURL(ctx, "", "n", "c"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid_oidc_start_params, got %v", err)
	}
	if _, err := dummyAuth.AuthenticateCallback(ctx, "", "v", "n"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid_oidc_callback, got %v", err)
	}
	gotSlice := extractDottedStringSlice(map[string]any{
		"realm_access": map[string]any{"roles": []any{"admin", 123, "viewer"}},
		"single":       "operator",
	}, "realm_access.roles")
	if len(gotSlice) != 2 || gotSlice[0] != "admin" {
		t.Fatalf("extractDottedStringSlice nested = %v", gotSlice)
	}
	if gotSingle := extractDottedStringSlice(map[string]any{"single": "operator"}, "single"); len(gotSingle) != 1 || gotSingle[0] != "operator" {
		t.Fatalf("extractDottedStringSlice single = %v", gotSingle)
	}
	if gotMiss := extractDottedStringSlice(map[string]any{}, "a.b"); gotMiss != nil {
		t.Fatalf("expected nil on missing claim path, got %v", gotMiss)
	}
	if _, err := SealOIDCStateCookie(nil, nil, OIDCStatePayload{}); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected nil keyring error, got %v", err)
	}
	if _, err := OpenOIDCStateCookie(nil, "x", time.Now()); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected nil keyring error on open, got %v", err)
	}

	// NewLDAPAuthenticator validation & CA errors
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("missing url should fail")
	}
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "http://ldap.local", UserBaseDN: "dc=x"}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("bad scheme should fail")
	}
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldaps://ldap.local", UserBaseDN: "dc=x", CAFile: filepath.Join(t.TempDir(), "missing.pem")}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("missing CA file should fail")
	}
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badCA, []byte("not-a-cert"), 0o600)
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldaps://ldap.local", UserBaseDN: "dc=x", CAFile: badCA}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("invalid CA PEM should fail")
	}

	// Plaintext with i_understand=true + dialer/search error branches
	plainCfg := config.LDAPConfig{URL: "ldap://ldap.local:389", UserBaseDN: "ou=users,dc=joy,dc=local", InsecureAllowPlaintext: true, IUnderstand: true}
	ldpDialErr, err := NewLDAPAuthenticator(plainCfg, "p", WithLDAPDialer(func(context.Context, string, *tls.Config) (ldap.Client, error) {
		return nil, errors.New("dial err")
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ldpDialErr.Authenticate(ctx, "alice", "pw"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected dial error unavailable, got %v", err)
	}
	emptyCLI := &mockLDAPClient{}
	ldpEmpty, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldap://ldap.local:389", StartTLS: true, UserBaseDN: "ou=users,dc=joy,dc=local"}, "p", WithLDAPDialer(func(context.Context, string, *tls.Config) (ldap.Client, error) {
		return emptyCLI, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	emptyCLI.startTLSErr = errors.New("tls handshake fail")
	if _, err := ldpEmpty.Authenticate(ctx, "alice", "pw"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected StartTLS err, got %v", err)
	}
	emptyCLI.startTLSErr = nil
	if _, err := ldpEmpty.Authenticate(ctx, "alice", "pw"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected user not found err, got %v", err)
	}

	// LoginExternal edge cases: invalid app, empty id, JIT disabled, auth_source mismatch, disabled user, repeat login without JIT
	svc, clk, ring := setupExternalAuthService(t, nil, config.LDAPConfig{})
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", Username: "u"}, "badapp", "127.0.0.1", "ua", true, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid app validation, got %v", err)
	}
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc"}, AppDesigner, "127.0.0.1", "ua", true, nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid_external_identity, got %v", err)
	}
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-x", Username: "no-jit"}, AppDesigner, "127.0.0.1", "ua", false, nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected user_not_provisioned when jit=false, got %v", err)
	}
	res1, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-rep", Username: "repeat-u", Roles: []string{"admin"}}, "", "127.0.0.1", "ua", true, nil)
	if err != nil || res1.Session == nil {
		t.Fatalf("first LoginExternal failed: %v", err)
	}
	// Existing external user repeat login + empty Roles falling back to defaultRoles
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-rep", Username: "repeat-u"}, AppDesigner, "127.0.0.1", "ua", true, []string{"admin"}); err != nil {
		t.Fatalf("repeat LoginExternal failed: %v", err)
	}
	// Auth source mismatch (oidc user via ldap)
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "ldap", ExternalID: "ldap-1", Username: "repeat-u"}, AppDesigner, "127.0.0.1", "ua", true, nil); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected auth_source_mismatch conflict, got %v", err)
	}
	// Disabled user rejection
	if err := svc.SetUserStatus(ctx, res1.User.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-rep", Username: "repeat-u"}, AppDesigner, "127.0.0.1", "ua", true, nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected disabled external user err, got %v", err)
	}

	// Additional LDAP branches: sAMAccountName canonical fallback, NestedGroups=false, bind failure, multiple entries, DefaultRoles
	ldapMulti := &mockLDAPClient{
		entries: []*ldap.Entry{
			ldap.NewEntry("cn=u1,dc=joy,dc=local", map[string][]string{"sAMAccountName": {"samuser"}}),
			ldap.NewEntry("cn=u2,dc=joy,dc=local", map[string][]string{"sAMAccountName": {"samuser2"}}),
		},
	}
	ldpSimpleCfg := config.LDAPConfig{
		URL: "ldaps://ldap.local:636", UserBaseDN: "ou=users,dc=joy,dc=local",
		GroupBaseDN: "ou=groups,dc=joy,dc=local", NestedGroups: false,
		DefaultRoles: []string{"viewer"}, BindDN: "cn=svc,dc=joy,dc=local",
	}
	ldpMulti, err := NewLDAPAuthenticator(ldpSimpleCfg, "p", WithLDAPDialer(func(context.Context, string, *tls.Config) (ldap.Client, error) {
		return ldapMulti, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ldpMulti.Authenticate(ctx, "samuser", "pw"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected ambiguous 2-entry fail, got %v", err)
	}
	ldapMulti.entries = ldapMulti.entries[:1]
	ldapMulti.groupEntry = []*ldap.Entry{ldap.NewEntry("cn=g1,ou=groups,dc=joy,dc=local", map[string][]string{"cn": {"g1"}})}
	if ext, err := ldpMulti.Authenticate(ctx, "samuser", "pw"); err != nil || ext.Username != "samuser" || len(ext.Roles) != 1 || ext.Roles[0] != "viewer" {
		t.Fatalf("sAMAccountName / DefaultRoles LDAP = (%+v, %v)", ext, err)
	}
	ldapMulti.userBindErr = errors.New("bad bind")
	ldapMulti.entries[0].DN = "uid=alice,dc=joy,dc=local"
	if _, err := ldpMulti.Authenticate(ctx, "alice", "bad"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected user bind fail, got %v", err)
	}

	// Additional OIDC AuthenticateCallback error branches & syncExternalRoleBindings empty/unknown roles
	priv, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const iss = "https://err.idp.local"
	nB64 := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	var tokenMode string
	httpCli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"issuer": iss, "authorization_endpoint": iss + "/auth",
				"token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"keys": []map[string]any{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": nB64, "e": eB64}},
			})
		case "/token":
			rec.Header().Set("Content-Type", "application/json")
			switch tokenMode {
			case "http_err":
				rec.WriteHeader(http.StatusBadRequest)
			case "no_id_token":
				_ = json.NewEncoder(rec).Encode(map[string]any{"access_token": "at", "token_type": "Bearer"})
			case "bad_id_token":
				_ = json.NewEncoder(rec).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": "not-a-jwt"})
			default:
				idt := signTestRS256JWT(t, priv, "k1", map[string]any{
					"iss": iss, "sub": "sub-def", "aud": "cli-err",
					"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": "n1",
				})
				_ = json.NewEncoder(rec).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idt})
			}
		}
		return rec.Result(), nil
	})}
	oidcErrAuth, err := NewOIDCAuthenticator(ctx, config.OIDCConfig{
		Issuer: iss, ClientID: "cli-err", DefaultRoles: []string{"viewer"},
	}, "https://app/cb", "", httpCli)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"http_err", "no_id_token", "bad_id_token"} {
		tokenMode = mode
		if _, err := oidcErrAuth.AuthenticateCallback(ctx, "c", "v", "n1"); !errs.HasKind(err, errs.KindUnauthenticated) {
			t.Fatalf("OIDC mode %s err = %v", mode, err)
		}
	}
	tokenMode = "ok"
	extDef, err := oidcErrAuth.AuthenticateCallback(ctx, "c", "v", "n1")
	if err != nil || extDef.Username != "sub-def" || len(extDef.Roles) != 1 || extDef.Roles[0] != "viewer" {
		t.Fatalf("OIDC fallback username/roles = (%+v, %v)", extDef, err)
	}

	// Bootstrap flow + recovery codes + password reset + user lifecycle edges to cover Service branches
	if _, _, err := svc.EnsureBootstrapToken(ctx); err != nil {
		t.Fatal(err)
	}
	// Duplicate bootstrap attempt fails
	if _, err := svc.CompleteBootstrap(ctx, "wrong-tok", "adm2", "StrongBootstrapPass-2026!"); err == nil {
		t.Fatal("expected CompleteBootstrap failure when already bootstrapped")
	}
	u2, err := svc.CreateUser(ctx, CreateUserInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.authz.PutBindings(ctx, u2.ID, []authz.Binding{{PrincipalID: u2.ID, RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "test"); err != nil {
		t.Fatal(err)
	}
	u3, err := svc.CreateUser(ctx, CreateUserInput{Username: "viewusr", Password: "Viewer-Strong-Pass-99!"})
	if err != nil {
		t.Fatal(err)
	}
	enroll, err := svc.BeginTOTPEnrollment(ctx, u2.ID, "JoyConnect")
	if err != nil {
		t.Fatal(err)
	}
	// Invalid TOTP confirm fails cleanly, then valid TOTP confirms, then DisableTOTP
	if _, _, err := svc.ConfirmTOTPEnrollment(ctx, u2.ID, "000000", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid TOTP code err, got %v", err)
	}
	validCode, err := totp.GenerateCode(enroll.Secret, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := svc.CreateSession(ctx, u2.ID, AppDesigner, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	recCodes, rotated, err := svc.ConfirmTOTPEnrollment(ctx, u2.ID, validCode, sess2.ID)
	if err != nil || len(recCodes) != 10 || rotated == nil || rotated.ID == sess2.ID {
		t.Fatalf("ConfirmTOTPEnrollment = (%d, %+v, %v)", len(recCodes), rotated, err)
	}
	// Login using TOTP challenge, wrong TOTP/recovery code, valid recovery code, regenerate codes, then disable TOTP
	chalRes, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", App: AppDesigner})
	if err != nil || !chalRes.MFARequired {
		t.Fatalf("expected MFARequired challenge, got (%+v, %v)", chalRes, err)
	}
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", TOTPCode: "000000", App: AppDesigner}); err == nil {
		t.Fatal("expected wrong TOTP code failure")
	}
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", RecoveryCode: "WRONG-CODE", App: AppDesigner}); err == nil {
		t.Fatal("expected wrong recovery code failure")
	}
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", RecoveryCode: recCodes[0], App: AppDesigner}); err != nil {
		t.Fatalf("Login with recovery code failed: %v", err)
	}
	// Login with valid generated TOTP code as well
	clk.Advance(35 * time.Second)
	validCode2, _ := totp.GenerateCode(enroll.Secret, clk.Now())
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", TOTPCode: validCode2, App: AppDesigner}); err != nil {
		t.Fatalf("Login with TOTP code failed: %v", err)
	}
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "wrong", App: AppDesigner}); err == nil {
		t.Fatal("expected wrong password rejection")
	}
	// Reuse of spent recovery code must fail
	if _, err := svc.Login(ctx, LoginInput{Username: "totpusr", Password: "Initial-Strong-Pass-99!", RecoveryCode: recCodes[0], App: AppDesigner}); err == nil {
		t.Fatal("expected spent recovery code rejection")
	}
	if _, err := svc.BeginTOTPEnrollment(ctx, "no-such-user", "JoyConnect"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("BeginTOTPEnrollment missing = %v", err)
	}
	if _, _, err := svc.ConfirmTOTPEnrollment(ctx, "no-such-user", "000000", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("ConfirmTOTPEnrollment missing = %v", err)
	}
	if err := svc.DisableTOTP(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("DisableTOTP missing = %v", err)
	}
	if _, err := svc.ChangePassword(ctx, "no-such-user", "a", "b", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("ChangePassword missing = %v", err)
	}
	if err := svc.ResetPassword(ctx, "no-such-user", "b", false, ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("ResetPassword missing = %v", err)
	}
	if _, err := svc.RegenerateRecoveryCodes(ctx, u2.ID); err != nil {
		t.Fatalf("RegenerateRecoveryCodes existing = %v", err)
	}
	if err := svc.DisableTOTP(ctx, u2.ID); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if _, err := svc.ChangePassword(ctx, u2.ID, "Initial-Strong-Pass-99!", "Changed-Strong-Pass-100!", ""); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if err := svc.ResetPassword(ctx, u2.ID, "Reset-Strong-Pass-101!", true, "test"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	// Deleting last active admin fails; deleting non-admin viewer succeeds
	if err := svc.DeleteUser(ctx, u2.ID, "test"); !errs.HasKind(err, errs.KindValidation) && !errs.HasKind(err, errs.KindConflict) && err == nil {
		t.Fatalf("expected last_admin_protected error deleting %s", u2.ID)
	}
	if err := svc.DeleteUser(ctx, u3.ID, "test"); err != nil {
		t.Fatalf("DeleteUser viewer: %v", err)
	}
	if _, _, err := svc.AuthenticateSession(ctx, "bogus-session-token", ""); err == nil {
		t.Fatal("expected bogus session rejection")
	}
	if _, err := svc.RotateSession(ctx, "bogus-session-id", nil); err == nil {
		t.Fatal("expected bogus rotate rejection")
	}
	if err := svc.UnlockUser(ctx, u2.ID); err != nil {
		t.Fatalf("UnlockUser: %v", err)
	}
	if err := svc.UnlockUser(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("UnlockUser missing = %v", err)
	}
	if _, err := svc.CreateAPIToken(ctx, CreateTokenInput{UserID: "no-such-user", Name: "t", Scopes: []authz.Perm{authz.PermFlowRead}}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("CreateAPIToken missing user = %v", err)
	}
	if _, _, err := svc.AuthenticateAPIToken(ctx, "jc_tok_bogus", "127.0.0.1"); err == nil {
		t.Fatal("expected bogus API token rejection")
	}
	if _, err := svc.ListAPITokens(ctx, u2.ID); err != nil {
		t.Fatalf("ListAPITokens: %v", err)
	}
	if err := svc.RevokeAPIToken(ctx, "no-such-tok", u2.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("RevokeAPIToken missing = %v", err)
	}
	if err := svc.RevokeAllSessions(ctx, u2.ID, "test"); err != nil {
		t.Fatalf("RevokeAllSessions: %v", err)
	}
	if _, err := svc.RegenerateRecoveryCodes(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("RegenerateRecoveryCodes missing = %v", err)
	}
	if err := svc.DeleteUser(ctx, "no-such-user", "system"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("DeleteUser missing = %v", err)
	}
	if err := svc.syncExternalRoleBindings(ctx, res1.User.ID, []string{"nonexistent-role"}, "oidc"); err != nil {
		t.Fatalf("syncExternalRoleBindings unknown role err = %v", err)
	}
	// API token CIDR check + invalid LDAP URL + missing StartURL / Seal / Open edges
	if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "://bad", UserBaseDN: "dc=x"}, "p"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("invalid LDAP URL err = %v", err)
	}
	if _, _, err := svc.AuthenticateAPIToken(ctx, "", "127.0.0.1"); err == nil {
		t.Fatal("expected empty token error")
	}
	tCidr, err := svc.CreateAPIToken(ctx, CreateTokenInput{
		UserID: u2.ID, Name: "cidr-tok", Scopes: []authz.Perm{authz.PermFlowRead},
		IPAllow: []string{"10.0.0.0/8"}, CreatedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateAPIToken(ctx, "Bearer "+tCidr.Plaintext, "192.168.1.5"); err == nil {
		t.Fatal("expected CIDR mismatch rejection")
	}
	if _, _, err := svc.AuthenticateAPIToken(ctx, "Bearer "+tCidr.Plaintext, "bad-ip"); err == nil {
		t.Fatal("expected invalid IP rejection")
	}
	if _, _, err := svc.AuthenticateAPIToken(ctx, "Bearer "+tCidr.Plaintext, "10.1.2.3"); err != nil {
		t.Fatalf("valid CIDR auth err = %v", err)
	}
	if err := svc.RevokeAPIToken(ctx, tCidr.Token.ID, u2.ID); err != nil {
		t.Fatalf("RevokeAPIToken: %v", err)
	}
	if err := ValidateCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
	if err := ValidateCIDRs([]string{"10.0.0.0/8", "2001:db8::/32"}); err != nil {
		t.Fatalf("valid CIDRs err = %v", err)
	}
	// LoginExternal viewer role check + locked-out user error branch
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-rep", Username: "repeat-u", Roles: []string{"viewer"}}, AppViewer, "127.0.0.1", "ua", true, nil); err == nil {
		t.Fatal("expected disabled external repeat-u error on viewer app")
	}
	if _, err := svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-viewer", Username: "ext-viewer", Roles: []string{"viewer"}}, AppDesigner, "127.0.0.1", "ua", true, nil); err == nil {
		t.Fatal("expected missing designer access for viewer role")
	}

	// Lockout threshold (recordFailedAttempt) + invalid SetUserStatus + NewService nil guards + CreateUser invalid input
	if _, err := NewService(Options{}); !errs.HasKind(err, errs.KindValidation) && err == nil {
		t.Fatal("expected NewService nil DB validation error")
	}
	if err := svc.SetUserStatus(ctx, u2.ID, "bogus-status"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("invalid status = %v", err)
	}
	if _, err := svc.CreateUser(ctx, CreateUserInput{Username: "  "}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("empty username = %v", err)
	}
	if _, err := svc.CreateUser(ctx, CreateUserInput{Username: "shortpw", Password: "123"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("weak password = %v", err)
	}
	// Trigger failed attempt counter + lockout on totpusr
	for i := 0; i < 6; i++ {
		_, _ = svc.Login(ctx, LoginInput{Username: "totpusr", Password: "definitely-wrong-password", App: AppDesigner})
	}
	_ = svc.ResetPassword(ctx, u2.ID, "short", false, "")

	// ChangePassword with keepSessionID rotation + SetUserStatus on last active admin + service account TOTP/password rejection
	svcSess, err := svc.CreateSession(ctx, u2.ID, AppDesigner, "local", false, false, "127.0.0.1", "ua")
	if err == nil {
		_, _ = svc.ChangePassword(ctx, u2.ID, "Reset-Strong-Pass-101!", "Rotated-Strong-Pass-102!", svcSess.ID)
	}
	if err := svc.SetUserStatus(ctx, "no-such-user", StatusDisabled); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("SetUserStatus missing = %v", err)
	}
	if err := svc.SetUserStatus(ctx, u2.ID, StatusDisabled); err != nil {
		t.Fatalf("SetUserStatus disable: %v", err)
	}
	_ = svc.SetUserStatus(ctx, u2.ID, StatusActive)
	svcAcct, err := svc.CreateUser(ctx, CreateUserInput{Username: "svc-mfa-test", PrincipalType: PrincipalTypeService})
	if err == nil {
		if _, err := svc.BeginTOTPEnrollment(ctx, svcAcct.ID, "JoyConnect"); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("service account TOTP = %v", err)
		}
		if err := svc.ResetPassword(ctx, svcAcct.ID, "Any-Password-2026!", false, ""); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("service account password reset = %v", err)
		}
		if _, err := svc.ChangePassword(ctx, svcAcct.ID, "a", "b", ""); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("service account ChangePassword = %v", err)
		}
		_ = svc.DeleteUser(ctx, svcAcct.ID, "test")
	}
	// NewService default Clock/Rand/IDGen + nil KeyRing BeginTOTPEnrollment + ListSessions/ListUsers
	noRingSvc, err := NewService(Options{DB: svc.db, Argon2Override: &Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noRingSvc.BeginTOTPEnrollment(ctx, u2.ID, "Joy"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected missing_keyring error, got %v", err)
	}
	if _, err := svc.ListUsers(ctx); err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if _, err := svc.ListSessions(ctx, u2.ID); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	// OpenOIDCStateCookie decode/payload errors, extractDottedStringSlice edge types, and valid LDAP CAFile PEM
	if _, err := OpenOIDCStateCookie(ring, "!!!", time.Now()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid base64 OIDC state err, got %v", err)
	}
	if _, err := OpenOIDCStateCookie(ring, base64.RawURLEncoding.EncodeToString([]byte("not-json")), time.Now()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid JSON envelope OIDC state err, got %v", err)
	}
	if env, err := secrets.Encrypt(oidcStateCookieAAD, []byte("{bad"), ring.Active(), nil); err == nil {
		wire, _ := json.Marshal(env)
		if _, err := OpenOIDCStateCookie(ring, base64.RawURLEncoding.EncodeToString(wire), time.Now()); !errs.HasKind(err, errs.KindUnauthenticated) {
			t.Fatalf("expected corrupt OIDC payload err, got %v", err)
		}
	}
	if s := extractDottedStringSlice(map[string]any{"roles": []string{"a", "b"}}, ""); len(s) != 2 {
		t.Fatalf("extractDottedStringSlice []string = %v", s)
	}
	if s := extractDottedStringSlice(map[string]any{"x": "   "}, "x"); s != nil {
		t.Fatalf("extractDottedStringSlice blank string = %v", s)
	}
	if s := extractDottedStringSlice(map[string]any{"x": 42}, "x"); s != nil {
		t.Fatalf("extractDottedStringSlice int = %v", s)
	}
	if s := extractDottedStringSlice(map[string]any{"x": "leaf"}, "x.y"); s != nil {
		t.Fatalf("extractDottedStringSlice non-map = %v", s)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ldap.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	if der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &priv.PublicKey, priv); err == nil {
		caFile := filepath.Join(t.TempDir(), "ldap-ca.pem")
		_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		if _, err := NewLDAPAuthenticator(config.LDAPConfig{URL: "ldaps://ldap.local:636", UserBaseDN: "dc=joy,dc=local", CAFile: caFile}, "p"); err != nil {
			t.Fatalf("NewLDAPAuthenticator with valid CAFile: %v", err)
		}
	}
}
