//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestInteropOpenLDAPLive(t *testing.T) {
	rawURL := envOrDefault("INTEROP_LDAP_URL", "ldap://127.0.0.1:1389")
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("invalid INTEROP_LDAP_URL %q: %v", rawURL, err)
	}
	_ = requireTCP(t, "INTEROP_LDAP_HOSTPORT", parsed.Host)

	bindDN := envOrDefault("INTEROP_LDAP_BIND_DN", "cn=admin,dc=joytest,dc=local")
	bindPass := envOrDefault("INTEROP_LDAP_BIND_PASS", "joyadmin")
	userBase := envOrDefault("INTEROP_LDAP_USER_BASE", "ou=users,dc=joytest,dc=local")
	groupBase := envOrDefault("INTEROP_LDAP_GROUP_BASE", "ou=groups,dc=joytest,dc=local")
	testUser := envOrDefault("INTEROP_LDAP_TEST_USER", "alice")
	testPass := envOrDefault("INTEROP_LDAP_TEST_PASS", "alicepass")

	cfg := config.LDAPConfig{
		Enabled:                true,
		URL:                    rawURL,
		InsecureAllowPlaintext: parsed.Scheme == "ldap",
		IUnderstand:            parsed.Scheme == "ldap",
		Timeout:                config.Duration(10 * time.Second),
		BindDN:                 bindDN,
		UserBaseDN:             userBase,
		UserFilter:             "(uid=%s)",
		GroupBaseDN:            groupBase,
		GroupFilter:            "(member=%s)",
		GroupAttr:              "memberOf",
		GroupMap: map[string][]string{
			"integrators": {"operator"},
		},
		DefaultRoles: []string{"viewer"},
	}

	ldp, err := auth.NewLDAPAuthenticator(cfg, bindPass)
	if err != nil {
		t.Fatalf("NewLDAPAuthenticator: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	id, err := ldp.Authenticate(ctx, testUser, testPass)
	if err != nil {
		t.Fatalf("LDAP Authenticate(%s): %v", testUser, err)
	}
	if id.Username != testUser || len(id.Roles) == 0 || id.Roles[0] != "operator" {
		t.Fatalf("unexpected LDAP identity: %+v", id)
	}

	if _, err := ldp.Authenticate(ctx, testUser, "wrong-password"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected KindUnauthenticated for wrong password, got %v", err)
	}
	if _, err := ldp.Authenticate(ctx, testUser, ""); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected KindUnauthenticated for empty password, got %v", err)
	}
}
