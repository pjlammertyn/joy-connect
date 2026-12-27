package vfs

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/cloudsoda/go-smb2"
	krbclient "github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

const (
	SMBAuthModeNTLM     = "ntlm"
	SMBAuthModeKerberos = "kerberos"
)

var aes256EnctypeIDs = []int32{
	etypeID.AES256_CTS_HMAC_SHA1_96,
	etypeID.AES256_CTS_HMAC_SHA384_192,
}

var aes256EnctypeNames = []string{
	"aes256-cts-hmac-sha1-96",
	"aes256-cts-hmac-sha384-192",
}

func normalizeSMBAuthMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", SMBAuthModeNTLM:
		return SMBAuthModeNTLM, nil
	case SMBAuthModeKerberos:
		return SMBAuthModeKerberos, nil
	default:
		return "", fmt.Errorf("%w: unsupported smb auth_mode %q (allowed: ntlm, kerberos)", ErrProtocol, mode)
	}
}

func resolveKerberosPrincipalAndRealm(cfg Config) (string, string, error) {
	rawUser := strings.TrimSpace(cfg.Username)
	if rawUser == "" {
		return "", "", fmt.Errorf("%w: smb username (kerberos principal) is required for kerberos auth_mode", ErrAuth)
	}
	if strings.ContainsAny(rawUser, " \t\r\n") {
		return "", "", fmt.Errorf("%w: smb kerberos principal contains invalid whitespace", ErrAuth)
	}

	realm := strings.TrimSpace(cfg.Realm)
	user := rawUser
	if strings.Contains(rawUser, "@") {
		u, uRealm, ok := strings.Cut(rawUser, "@")
		u = strings.TrimSpace(u)
		uRealm = strings.TrimSpace(uRealm)
		if !ok || u == "" || uRealm == "" || strings.Contains(uRealm, "@") {
			return "", "", fmt.Errorf("%w: malformed kerberos principal %q", ErrAuth, rawUser)
		}
		if realm != "" && !strings.EqualFold(realm, uRealm) {
			return "", "", fmt.Errorf("%w: kerberos principal realm %q does not match configured realm %q", ErrAuth, uRealm, realm)
		}
		if realm == "" {
			realm = uRealm
		}
		user = u
	}

	if realm == "" {
		return "", "", fmt.Errorf("%w: smb kerberos realm is required for kerberos auth_mode", ErrAuth)
	}
	if strings.ContainsAny(realm, " \t\r\n") {
		return "", "", fmt.Errorf("%w: smb kerberos realm contains invalid whitespace", ErrAuth)
	}
	return user, realm, nil
}

// ResolveAndValidateSPN enforces fail-closed SMB service principal verification.
func ResolveAndValidateSPN(spn, host, realm string) (string, error) {
	spn = strings.TrimSpace(spn)
	host = strings.TrimSpace(host)
	realm = strings.TrimSpace(realm)

	if spn == "" {
		if net.ParseIP(host) != nil {
			return "", fmt.Errorf("%w: explicit cifs/<hostname> spn is required when smb host %q is an IP address", ErrAuth, host)
		}
		spn = "cifs/" + host
	}

	if strings.ContainsAny(spn, " \t\r\n\\*?\x00") {
		return "", fmt.Errorf("%w: invalid characters in smb kerberos spn %q", ErrAuth, spn)
	}

	coreSPN := spn
	if strings.Contains(spn, "@") {
		left, spnRealm, ok := strings.Cut(spn, "@")
		if !ok || strings.TrimSpace(left) == "" || strings.TrimSpace(spnRealm) == "" || strings.Contains(spnRealm, "@") {
			return "", fmt.Errorf("%w: malformed smb kerberos spn %q", ErrAuth, spn)
		}
		if realm != "" && !strings.EqualFold(strings.TrimSpace(spnRealm), realm) {
			return "", fmt.Errorf("%w: smb spn realm %q does not match configured realm %q", ErrAuth, spnRealm, realm)
		}
		coreSPN = strings.TrimSpace(left)
	}

	service, instance, ok := strings.Cut(coreSPN, "/")
	if !ok || strings.Contains(instance, "/") || !strings.EqualFold(service, "cifs") || strings.TrimSpace(instance) == "" {
		return "", fmt.Errorf("%w: smb kerberos spn %q must have form cifs/<hostname>", ErrAuth, spn)
	}
	return "cifs/" + strings.TrimSpace(instance), nil
}

func isAES256Enctype(id int32) bool {
	return id == etypeID.AES256_CTS_HMAC_SHA1_96 || id == etypeID.AES256_CTS_HMAC_SHA384_192
}

func containsAES256(ids []int32) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if isAES256Enctype(id) {
			return true
		}
	}
	return false
}

func loadKrb5Config(spec, realm string) (*krbconfig.Config, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: krb5_conf (file path or inline krb5.conf) is required for kerberos auth_mode", ErrAuth)
	}

	var (
		cfg *krbconfig.Config
		err error
	)
	if strings.ContainsAny(trimmed, "\n\r[") {
		cfg, err = krbconfig.NewFromString(trimmed)
	} else {
		cfg, err = krbconfig.Load(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: failed to load krb5_conf: %v", ErrAuth, err)
	}

	if cfg.LibDefaults.AllowWeakCrypto {
		return nil, fmt.Errorf("%w: krb5_conf allow_weak_crypto=true is prohibited", ErrAuth)
	}
	if !containsAES256(cfg.LibDefaults.DefaultTktEnctypeIDs) || !containsAES256(cfg.LibDefaults.DefaultTGSEnctypeIDs) {
		return nil, fmt.Errorf("%w: krb5_conf must allow AES-256-CTS session keys", ErrAuth)
	}

	// Enforce AES-256-CTS session keys fail-closed; never negotiate RC4 or DES.
	cfg.LibDefaults.AllowWeakCrypto = false
	cfg.LibDefaults.DefaultTktEnctypeIDs = append([]int32(nil), aes256EnctypeIDs...)
	cfg.LibDefaults.DefaultTGSEnctypeIDs = append([]int32(nil), aes256EnctypeIDs...)
	cfg.LibDefaults.PermittedEnctypeIDs = append([]int32(nil), aes256EnctypeIDs...)
	cfg.LibDefaults.DefaultTktEnctypes = append([]string(nil), aes256EnctypeNames...)
	cfg.LibDefaults.DefaultTGSEnctypes = append([]string(nil), aes256EnctypeNames...)
	cfg.LibDefaults.PermittedEnctypes = append([]string(nil), aes256EnctypeNames...)
	if cfg.LibDefaults.DefaultRealm == "" {
		cfg.LibDefaults.DefaultRealm = realm
	}

	realmFound := false
	for _, r := range cfg.Realms {
		if strings.EqualFold(r.Realm, realm) && len(r.KDC) > 0 {
			realmFound = true
			break
		}
	}
	if !realmFound && !cfg.LibDefaults.DNSLookupKDC {
		return nil, fmt.Errorf("%w: krb5_conf defines no KDC for realm %q and dns_lookup_kdc is disabled", ErrAuth, realm)
	}
	return cfg, nil
}

func decodeKeytabBytes(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: kerberos keytab is empty", ErrAuth)
	}
	b := []byte(trimmed)
	if len(b) >= 2 && b[0] == 0x05 && (b[1] == 0x01 || b[1] == 0x02) {
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, trimmed)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
		decoded, err := enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("%w: invalid kerberos keytab encoding (expected base64 or MIT keytab binary)", ErrAuth)
}

func resolveKeytab(ctx context.Context, cfg Config, secrets SecretResolver) (*keytab.Keytab, bool, error) {
	hasSecretRef := strings.TrimSpace(cfg.KeytabSecret) != ""
	hasInline := strings.TrimSpace(cfg.KeytabBase64) != ""
	if !hasSecretRef && !hasInline {
		return nil, false, nil
	}

	var raw string
	if hasSecretRef {
		resolved, err := resolveSecretValue(ctx, "", cfg.KeytabSecret, secrets)
		if err != nil {
			return nil, true, err
		}
		raw = resolved
	} else {
		raw = cfg.KeytabBase64
	}

	keytabBytes, err := decodeKeytabBytes(raw)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		for i := range keytabBytes {
			keytabBytes[i] = 0
		}
	}()

	kt := keytab.New()
	if err := kt.Unmarshal(keytabBytes); err != nil {
		return nil, true, fmt.Errorf("%w: invalid kerberos keytab: %v", ErrAuth, err)
	}
	if len(kt.Entries) == 0 {
		return nil, true, fmt.Errorf("%w: kerberos keytab contains no entries", ErrAuth)
	}

	hasAES256 := false
	for _, entry := range kt.Entries {
		if isAES256Enctype(entry.Key.KeyType) {
			hasAES256 = true
			break
		}
	}
	if !hasAES256 {
		return nil, true, fmt.Errorf("%w: kerberos keytab contains no AES-256-CTS keys", ErrAuth)
	}
	return kt, true, nil
}

type kerberosClientManager struct {
	mu     sync.Mutex
	client *krbclient.Client
	spn    string
	realm  string
}

func newKerberosClientManager(ctx context.Context, cfg Config, secrets SecretResolver) (*kerberosClientManager, error) {
	user, realm, err := resolveKerberosPrincipalAndRealm(cfg)
	if err != nil {
		return nil, err
	}
	spn, err := ResolveAndValidateSPN(cfg.SPN, cfg.Host, realm)
	if err != nil {
		return nil, err
	}
	krbCfg, err := loadKrb5Config(cfg.Krb5Conf, realm)
	if err != nil {
		return nil, err
	}

	kt, hasKeytab, err := resolveKeytab(ctx, cfg, secrets)
	if err != nil {
		return nil, err
	}

	var cl *krbclient.Client
	if hasKeytab {
		cl = krbclient.NewWithKeytab(user, realm, kt, krbCfg, krbclient.DisablePAFXFAST(cfg.DisablePAFXFAST))
	} else {
		password, err := resolveSecretValue(ctx, cfg.Password, cfg.PasswordRef, secrets)
		if err != nil {
			return nil, err
		}
		if password == "" {
			return nil, fmt.Errorf("%w: kerberos auth requires keytab_secret/keytab_base64 or password", ErrAuth)
		}
		cl = krbclient.NewWithPassword(user, realm, password, krbCfg, krbclient.DisablePAFXFAST(cfg.DisablePAFXFAST))
	}

	// Acquire initial TGT immediately; fail closed rather than falling back to NTLM.
	if err := cl.Login(); err != nil {
		cl.Destroy()
		return nil, fmt.Errorf("%w: kerberos kdc login failed (no NTLM fallback): %v", ErrAuth, err)
	}

	return &kerberosClientManager{
		client: cl,
		spn:    spn,
		realm:  realm,
	}, nil
}

func (m *kerberosClientManager) initiator(ctx context.Context) (smb2.Initiator, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapSMBErr(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client == nil {
		return nil, fmt.Errorf("%w: kerberos client is destroyed", ErrAuth)
	}
	if err := m.client.AffirmLogin(); err != nil {
		return nil, fmt.Errorf("%w: kerberos TGT renewal/login failed (no NTLM fallback): %v", ErrAuth, err)
	}
	return &smb2.Krb5Initiator{
		Client:    m.client,
		TargetSPN: m.spn,
	}, nil
}

func (m *kerberosClientManager) Destroy() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		m.client.Destroy()
		m.client = nil
	}
}

func isKerberosErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "kerberos") ||
		strings.Contains(msg, "krb") ||
		strings.Contains(msg, "spnego") ||
		strings.Contains(msg, "service ticket") ||
		strings.Contains(msg, "ap-req") ||
		strings.Contains(msg, "ap-rep") ||
		errors.Is(err, ErrAuth)
}
