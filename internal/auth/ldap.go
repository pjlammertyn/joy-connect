// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// LDAPOption configures LDAPAuthenticator.
type LDAPOption func(*LDAPAuthenticator)

// WithLDAPDialer injects a custom ldap.Client dialer (primarily for unit tests).
func WithLDAPDialer(fn func(ctx context.Context, targetURL string, tlsCfg *tls.Config) (ldap.Client, error)) LDAPOption {
	return func(a *LDAPAuthenticator) {
		a.dialFn = fn
	}
}

// LDAPAuthenticator implements LDAP/AD bind + search authentication via go-ldap/ldap/v3.
type LDAPAuthenticator struct {
	cfg          config.LDAPConfig
	bindPassword string
	tlsCfg       *tls.Config
	isPlainLDAP  bool
	dialFn       func(ctx context.Context, targetURL string, tlsCfg *tls.Config) (ldap.Client, error)
}

// NewLDAPAuthenticator validates TLS security posture and prepares an LDAPAuthenticator.
func NewLDAPAuthenticator(cfg config.LDAPConfig, bindPassword string, opts ...LDAPOption) (*LDAPAuthenticator, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, errs.New(errs.KindValidation, "missing_ldap_url", "LDAP URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "invalid_ldap_url", "parse LDAP URL", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "ldaps" && scheme != "ldap" {
		return nil, errs.New(errs.KindValidation, "invalid_ldap_scheme", fmt.Sprintf("unsupported LDAP scheme %q (want ldaps or ldap)", scheme))
	}
	if scheme == "ldap" && !cfg.StartTLS && !(cfg.InsecureAllowPlaintext && cfg.IUnderstand) {
		return nil, errs.New(errs.KindValidation, "ldap_tls_required", "plaintext ldap:// without start_tls=true requires insecure_allow_plaintext=true and i_understand=true")
	}
	if strings.TrimSpace(cfg.UserBaseDN) == "" {
		return nil, errs.New(errs.KindValidation, "missing_ldap_base_dn", "LDAP user_base_dn is required")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CAFile) != "" {
		pemBytes, rErr := os.ReadFile(cfg.CAFile)
		if rErr != nil {
			return nil, errs.Wrap(errs.KindValidation, "ldap_ca_read_failed", "read LDAP CA file", rErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errs.New(errs.KindValidation, "ldap_ca_parse_failed", "no valid certificates in LDAP CA file")
		}
		tlsCfg.RootCAs = pool
	}
	if host := parsed.Hostname(); host != "" {
		tlsCfg.ServerName = host
	}

	auth := &LDAPAuthenticator{
		cfg:          cfg,
		bindPassword: bindPassword,
		tlsCfg:       tlsCfg,
		isPlainLDAP:  scheme == "ldap",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(auth)
		}
	}
	if auth.dialFn == nil {
		timeout := time.Duration(cfg.Timeout)
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		auth.dialFn = func(_ context.Context, targetURL string, tcfg *tls.Config) (ldap.Client, error) {
			dialer := &net.Dialer{Timeout: timeout}
			if !auth.isPlainLDAP {
				return ldap.DialURL(targetURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tcfg))
			}
			return ldap.DialURL(targetURL, ldap.DialWithDialer(dialer))
		}
	}
	return auth, nil
}

// Authenticate verifies username + password via LDAP search and user bind, returning mapped roles.
func (a *LDAPAuthenticator) Authenticate(ctx context.Context, username, password string) (ExternalIdentity, error) {
	uname := strings.TrimSpace(username)
	if uname == "" || password == "" {
		// Reject empty password to prevent LDAP anonymous-bind bypass.
		return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "username and password are required")
	}

	conn, err := a.dialFn(ctx, a.cfg.URL, a.tlsCfg)
	if err != nil {
		return ExternalIdentity{}, errs.Wrap(errs.KindInternal, "ldap_connect_failed", "connect to LDAP directory", err)
	}
	defer func() { _ = conn.Close() }()

	if timeout := time.Duration(a.cfg.Timeout); timeout > 0 {
		conn.SetTimeout(timeout)
	}
	if a.isPlainLDAP && a.cfg.StartTLS {
		if err := conn.StartTLS(a.tlsCfg); err != nil {
			return ExternalIdentity{}, errs.Wrap(errs.KindInternal, "ldap_starttls_failed", "upgrade LDAP connection via StartTLS", err)
		}
	}

	if strings.TrimSpace(a.cfg.BindDN) != "" {
		if err := conn.Bind(a.cfg.BindDN, a.bindPassword); err != nil {
			return ExternalIdentity{}, errs.Wrap(errs.KindInternal, "ldap_service_bind_failed", "LDAP service account bind failed", err)
		}
	}

	filterTmpl := strings.TrimSpace(a.cfg.UserFilter)
	if filterTmpl == "" {
		filterTmpl = "(|(uid=%s)(sAMAccountName=%s))"
	}
	escapedUser := ldap.EscapeFilter(uname)
	userFilter := strings.ReplaceAll(filterTmpl, "%s", escapedUser)

	groupAttr := strings.TrimSpace(a.cfg.GroupAttr)
	if groupAttr == "" {
		groupAttr = "memberOf"
	}
	searchReq := ldap.NewSearchRequest(
		a.cfg.UserBaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2, 0, false,
		userFilter,
		[]string{"dn", "uid", "sAMAccountName", "cn", groupAttr},
		nil,
	)
	sr, err := conn.Search(searchReq)
	if err != nil {
		return ExternalIdentity{}, errs.Wrap(errs.KindInternal, "ldap_user_search_failed", "search LDAP user", err)
	}
	if len(sr.Entries) != 1 {
		return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}

	entry := sr.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}

	var groups []string
	groups = append(groups, entry.GetEqualFoldAttributeValues(groupAttr)...)
	if strings.TrimSpace(a.cfg.GroupBaseDN) != "" {
		gFilterTmpl := strings.TrimSpace(a.cfg.GroupFilter)
		if gFilterTmpl == "" {
			if a.cfg.NestedGroups {
				gFilterTmpl = "(member:1.2.840.113556.1.4.1941:=%s)"
			} else {
				gFilterTmpl = "(member=%s)"
			}
		}
		gFilter := strings.ReplaceAll(gFilterTmpl, "%s", ldap.EscapeFilter(entry.DN))
		gReq := ldap.NewSearchRequest(
			a.cfg.GroupBaseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0, 0, false,
			gFilter,
			[]string{"cn", "dn"},
			nil,
		)
		if gr, gErr := conn.Search(gReq); gErr == nil {
			for _, ge := range gr.Entries {
				groups = append(groups, ge.DN)
				if cn := ge.GetAttributeValue("cn"); cn != "" {
					groups = append(groups, cn)
				}
			}
		}
	}

	groups = uniqueStrings(groups)
	mapped := mapExternalStrings(groups, a.cfg.GroupMap)
	if len(mapped) == 0 && len(a.cfg.DefaultRoles) > 0 {
		mapped = append(mapped, a.cfg.DefaultRoles...)
	}

	canonicalUser := uname
	for _, attr := range []string{"uid", "sAMAccountName"} {
		if v := strings.TrimSpace(entry.GetEqualFoldAttributeValue(attr)); v != "" {
			canonicalUser = v
			break
		}
	}

	return ExternalIdentity{
		Source:     "ldap",
		ExternalID: entry.DN,
		Username:   canonicalUser,
		Roles:      uniqueStrings(mapped),
		Groups:     groups,
	}, nil
}
