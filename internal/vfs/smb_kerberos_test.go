package vfs

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

func buildTestKeytabBytes(t *testing.T, principal, realm string, etype int32) []byte {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(principal, realm, "test-secret-passphrase", time.Now().UTC(), 1, etype); err != nil {
		t.Fatalf("AddEntry(%d): %v", etype, err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatalf("Marshal keytab: %v", err)
	}
	return b
}

func TestValidateSMBConfigKerberos(t *testing.T) {
	baseCfg := Config{
		Host:         "fileserver.corp.example.com",
		Share:        "inbound",
		AuthMode:     SMBAuthModeKerberos,
		Username:     "svc-joy",
		Realm:        "CORP.EXAMPLE.COM",
		SPN:          "cifs/fileserver.corp.example.com",
		Krb5Conf:     "[libdefaults]\n  default_realm = CORP.EXAMPLE.COM\n[realms]\n  CORP.EXAMPLE.COM = {\n    kdc = 127.0.0.1:88\n  }\n",
		KeytabSecret: "${secret:smb_keytab}",
	}

	if _, _, err := ValidateSMBConfig(baseCfg); err != nil {
		t.Fatalf("valid kerberos config failed: %v", err)
	}

	// Principal@REALM infers realm and omits explicit SPN for hostname.
	inferred := baseCfg
	inferred.Username = "svc-joy@CORP.EXAMPLE.COM"
	inferred.Realm = ""
	inferred.SPN = ""
	if _, _, err := ValidateSMBConfig(inferred); err != nil {
		t.Fatalf("inferred realm kerberos config failed: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr error
	}{
		{
			name:    "invalid auth_mode",
			mutate:  func(c *Config) { c.AuthMode = "digest" },
			wantErr: ErrProtocol,
		},
		{
			name:    "guest blocked in kerberos mode",
			mutate:  func(c *Config) { c.AllowGuest = true; c.IUnderstand = true },
			wantErr: ErrAuth,
		},
		{
			name:    "missing principal",
			mutate:  func(c *Config) { c.Username = "" },
			wantErr: ErrAuth,
		},
		{
			name:    "missing realm",
			mutate:  func(c *Config) { c.Realm = "" },
			wantErr: ErrAuth,
		},
		{
			name:    "mismatched principal realm vs config realm",
			mutate:  func(c *Config) { c.Username = "svc@OTHER.COM" },
			wantErr: ErrAuth,
		},
		{
			name:    "bare IP host requires explicit SPN",
			mutate:  func(c *Config) { c.Host = "10.0.0.15"; c.SPN = "" },
			wantErr: ErrAuth,
		},
		{
			name:    "wrong SPN service prefix",
			mutate:  func(c *Config) { c.SPN = "http/fileserver.corp.example.com" },
			wantErr: ErrAuth,
		},
		{
			name:    "wildcard SPN rejected",
			mutate:  func(c *Config) { c.SPN = "cifs/*" },
			wantErr: ErrAuth,
		},
		{
			name:    "mismatched SPN realm rejected",
			mutate:  func(c *Config) { c.SPN = "cifs/fileserver.corp.example.com@OTHER.REALM" },
			wantErr: ErrAuth,
		},
		{
			name:    "missing krb5_conf rejected",
			mutate:  func(c *Config) { c.Krb5Conf = "" },
			wantErr: ErrAuth,
		},
		{
			name: "missing credentials rejected",
			mutate: func(c *Config) {
				c.KeytabSecret = ""
				c.KeytabBase64 = ""
				c.Password = ""
				c.PasswordRef = ""
			},
			wantErr: ErrAuth,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseCfg
			tc.mutate(&c)
			_, _, err := ValidateSMBConfig(c)
			if err == nil {
				t.Fatalf("expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoadKrb5ConfigAES256Enforcement(t *testing.T) {
	validInline := `[libdefaults]
  default_realm = CORP.EXAMPLE.COM
[realms]
  CORP.EXAMPLE.COM = {
    kdc = 127.0.0.1:88
  }
`
	cfg, err := loadKrb5Config(validInline, "CORP.EXAMPLE.COM")
	if err != nil {
		t.Fatalf("loadKrb5Config inline failed: %v", err)
	}
	if cfg.LibDefaults.AllowWeakCrypto {
		t.Fatal("expected AllowWeakCrypto=false")
	}
	if len(cfg.LibDefaults.DefaultTktEnctypeIDs) != 2 ||
		cfg.LibDefaults.DefaultTktEnctypeIDs[0] != etypeID.AES256_CTS_HMAC_SHA1_96 {
		t.Fatalf("unexpected DefaultTktEnctypeIDs: %v", cfg.LibDefaults.DefaultTktEnctypeIDs)
	}
	if len(cfg.LibDefaults.DefaultTGSEnctypeIDs) != 2 ||
		cfg.LibDefaults.DefaultTGSEnctypeIDs[0] != etypeID.AES256_CTS_HMAC_SHA1_96 {
		t.Fatalf("unexpected DefaultTGSEnctypeIDs: %v", cfg.LibDefaults.DefaultTGSEnctypeIDs)
	}

	// File path loading
	confPath := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(confPath, []byte(validInline), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKrb5Config(confPath, "CORP.EXAMPLE.COM"); err != nil {
		t.Fatalf("loadKrb5Config file failed: %v", err)
	}

	// allow_weak_crypto = true must fail closed
	weakInline := "[libdefaults]\n  allow_weak_crypto = true\n[realms]\n  CORP.EXAMPLE.COM = {\n    kdc = 127.0.0.1:88\n  }\n"
	if _, err := loadKrb5Config(weakInline, "CORP.EXAMPLE.COM"); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for allow_weak_crypto=true, got %v", err)
	}

	// RC4-only enctypes must fail closed
	rc4Only := "[libdefaults]\n  default_tkt_enctypes = rc4-hmac\n  default_tgs_enctypes = rc4-hmac\n[realms]\n  CORP.EXAMPLE.COM = {\n    kdc = 127.0.0.1:88\n  }\n"
	if _, err := loadKrb5Config(rc4Only, "CORP.EXAMPLE.COM"); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for rc4-only enctypes, got %v", err)
	}

	// Missing KDC and dns_lookup_kdc=false must fail closed
	noKDC := "[libdefaults]\n  dns_lookup_kdc = false\n[realms]\n  OTHER.EXAMPLE.COM = {\n    kdc = 127.0.0.1:88\n  }\n"
	if _, err := loadKrb5Config(noKDC, "CORP.EXAMPLE.COM"); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for missing realm KDC, got %v", err)
	}
}

func TestResolveKeytab(t *testing.T) {
	ctx := context.Background()
	aesBytes := buildTestKeytabBytes(t, "svc-joy", "CORP.EXAMPLE.COM", etypeID.AES256_CTS_HMAC_SHA1_96)
	b64 := base64.StdEncoding.EncodeToString(aesBytes)

	// Resolved from SecretResolver (${secret:...})
	kt, ok, err := resolveKeytab(ctx, Config{KeytabSecret: "${secret:smb_kt}"}, func(_ context.Context, name string) (string, error) {
		if name != "${secret:smb_kt}" {
			t.Fatalf("unexpected secret name %q", name)
		}
		return b64, nil
	})
	if err != nil || !ok || len(kt.Entries) != 1 {
		t.Fatalf("resolveKeytab secret failed: ok=%v err=%v", ok, err)
	}
	if kt.Entries[0].Key.KeyType != etypeID.AES256_CTS_HMAC_SHA1_96 {
		t.Fatalf("unexpected keytab enctype: %d", kt.Entries[0].Key.KeyType)
	}

	// Inline KeytabBase64
	if _, ok, err := resolveKeytab(ctx, Config{KeytabBase64: b64}, nil); err != nil || !ok {
		t.Fatalf("resolveKeytab inline b64 failed: ok=%v err=%v", ok, err)
	}

	// Raw keytab binary stored directly as secret string
	if _, ok, err := resolveKeytab(ctx, Config{KeytabSecret: "${secret:raw_kt}"}, func(context.Context, string) (string, error) {
		return string(aesBytes), nil
	}); err != nil || !ok {
		t.Fatalf("resolveKeytab raw binary failed: ok=%v err=%v", ok, err)
	}

	// RC4-only keytab must be rejected fail-closed
	rc4Bytes := buildTestKeytabBytes(t, "svc-joy", "CORP.EXAMPLE.COM", etypeID.RC4_HMAC)
	rc4B64 := base64.StdEncoding.EncodeToString(rc4Bytes)
	if _, _, err := resolveKeytab(ctx, Config{KeytabBase64: rc4B64}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for rc4-only keytab, got %v", err)
	}

	// Corrupt keytab must fail closed
	if _, _, err := resolveKeytab(ctx, Config{KeytabBase64: "not-valid-base64!!!"}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for corrupt keytab, got %v", err)
	}
}

func TestOpenSMBKerberosFailClosedNoNTLMFallback(t *testing.T) {
	// Reserve an ephemeral closed UDP/TCP port so KDC fails immediately without network delay.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedKDCAddr := ln.Addr().String()
	_ = ln.Close()

	dialCalled := false
	aesBytes := buildTestKeytabBytes(t, "svc-joy", "CORP.EXAMPLE.COM", etypeID.AES256_CTS_HMAC_SHA1_96)
	krbConf := "[libdefaults]\n  default_realm = CORP.EXAMPLE.COM\n  udp_preference_limit = 1\n  dns_lookup_kdc = false\n[realms]\n  CORP.EXAMPLE.COM = {\n    kdc = " + closedKDCAddr + "\n  }\n"

	cfg := Config{
		Host:         "127.0.0.1",
		Port:         445,
		Share:        "inbound",
		AuthMode:     SMBAuthModeKerberos,
		Username:     "svc-joy",
		Realm:        "CORP.EXAMPLE.COM",
		SPN:          "cifs/fileserver.corp.example.com",
		Krb5Conf:     krbConf,
		KeytabBase64: base64.StdEncoding.EncodeToString(aesBytes),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("unexpected NTLM/SMB dial attempt")
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	_, openErr := OpenSMB(ctx, cfg, nil)
	if !errors.Is(openErr, ErrAuth) {
		t.Fatalf("expected ErrAuth on KDC failure, got %v", openErr)
	}
	if !strings.Contains(openErr.Error(), "no NTLM fallback") {
		t.Fatalf("expected explicit no-NTLM-fallback message, got %v", openErr)
	}
	if dialCalled {
		t.Fatal("SMB transport was dialed despite Kerberos KDC failure (silent fallback attempted)")
	}
}

func TestKerberosClientManagerDestroy(t *testing.T) {
	var mgr kerberosClientManager
	mgr.Destroy()
	_, err := mgr.initiator(context.Background())
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth after Destroy, got %v", err)
	}
}
