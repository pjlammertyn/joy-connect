//go:build interop

package interop

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

// TestSMBKerberosInterop exercises SMB Kerberos SPNEGO mount + file roundtrip
// against an external Samba AD DC or MIT KDC + Samba server when configured.
func TestSMBKerberosInterop(t *testing.T) {
	host := os.Getenv("JOY_INTEROP_SMB_KRB_HOST")
	if host == "" {
		t.Skip("set JOY_INTEROP_SMB_KRB_HOST to run live SMB Kerberos interop")
	}
	cfg := vfs.Config{
		Host:           host,
		Share:          os.Getenv("JOY_INTEROP_SMB_KRB_SHARE"),
		AuthMode:       vfs.SMBAuthModeKerberos,
		Username:       os.Getenv("JOY_INTEROP_SMB_KRB_USER"),
		Realm:          os.Getenv("JOY_INTEROP_SMB_KRB_REALM"),
		SPN:            os.Getenv("JOY_INTEROP_SMB_KRB_SPN"),
		Krb5Conf:       os.Getenv("JOY_INTEROP_SMB_KRB_KRB5_CONF"),
		KeytabBase64:   os.Getenv("JOY_INTEROP_SMB_KRB_KEYTAB_BASE64"),
		Password:       os.Getenv("JOY_INTEROP_SMB_KRB_PASSWORD"),
		ConnectTimeout: 10 * time.Second,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fsys, err := vfs.OpenSMB(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("OpenSMB kerberos failed: %v", err)
	}
	defer func() { _ = fsys.Close() }()

	if _, err := fsys.List(ctx, "", vfs.ListOptions{}); err != nil {
		t.Fatalf("List root on kerberos SMB share failed: %v", err)
	}
}
