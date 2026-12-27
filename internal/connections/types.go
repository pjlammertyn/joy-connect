// SPDX-License-Identifier: MPL-2.0

package connections

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

// Kind enumerates supported connection profile types.
type Kind string

const (
	KindDB              Kind = "db"
	KindHTTP            Kind = "http"
	KindSMTP            Kind = "smtp"
	KindFile            Kind = "file"
	KindDICOMAE         Kind = "dicom_ae"
	KindFHIR            Kind = "fhir"
	KindGRPCDescriptors Kind = "grpc_descriptors"
	KindWSDL            Kind = "wsdl"
)

var validNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

var plaintextSecretSubstrings = []string{
	"password",
	"passwd",
	"client_secret",
	"api_key",
	"apikey",
	"private_key",
	"privatekey",
	"bearer_token",
	"access_key",
	"signing_key",
	"client_key",
	"secret",
	"passphrase",
	"credential",
	"authorization",
	"cookie",
	"token",
}

var safeSecretRefSuffixes = []string{
	"_ref", "_file", "_path", "_env", "_name", "_id", "_type", "_mode",
	"_header", "_url", "_endpoint", "_ttl", "_seconds", "_enabled",
	"_scheme", "_format", "_param", "_claim", "_field",
}

func isSensitiveConfigKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	for _, sfx := range safeSecretRefSuffixes {
		if strings.HasSuffix(lk, sfx) {
			return false
		}
	}
	for _, needle := range plaintextSecretSubstrings {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return false
}

func isSecretRef(str string) bool {
	return strings.HasPrefix(str, "secret:") || strings.HasPrefix(str, "${secret:")
}

// Profile defines a named, reusable external endpoint configuration stored without inline secrets.
type Profile struct {
	Name        string         `json:"name"`
	Kind        Kind           `json:"kind"`
	Description string         `json:"description,omitempty"`
	Enabled     bool           `json:"enabled"`
	Config      map[string]any `json:"config"`
	Revision    int            `json:"revision"`
	CreatedAtNs int64          `json:"created_at_ns"`
	UpdatedAtNs int64          `json:"updated_at_ns"`
	UpdatedBy   string         `json:"updated_by,omitempty"`
}

// Grant authorizes a flow to access a connection profile with specific capability modes.
type Grant struct {
	ID           string   `json:"id"`
	FlowID       string   `json:"flow_id"`
	ProfileName  string   `json:"profile_name"`
	Capabilities []string `json:"capabilities"`
	RequestedBy  string   `json:"requested_by,omitempty"`
	ApprovedBy   string   `json:"approved_by"`
	CreatedAtNs  int64    `json:"created_at_ns"`
}

// TestResult captures the outcome of probing a connection profile.
type TestResult struct {
	Profile   string            `json:"profile"`
	Kind      Kind              `json:"kind"`
	OK        bool              `json:"ok"`
	LatencyMs int64             `json:"latency_ms"`
	Message   string            `json:"message"`
	Details   map[string]string `json:"details,omitempty"`
}

// Validate checks profile naming, supported kind, required config keys, and rejects plaintext secrets.
func Validate(p Profile) error {
	if !validNameRe.MatchString(p.Name) {
		return errs.New(errs.KindValidation, "conn.invalid_name", fmt.Sprintf("invalid connection profile name %q", p.Name))
	}
	if !IsValidKind(p.Kind) {
		return errs.New(errs.KindValidation, "conn.invalid_kind", fmt.Sprintf("unsupported connection profile kind %q", p.Kind))
	}
	if p.Config == nil {
		return errs.New(errs.KindValidation, "conn.nil_config", "connection profile config must not be nil")
	}
	if err := checkNoPlaintextSecrets(p.Config, ""); err != nil {
		return err
	}
	switch p.Kind {
	case KindDB:
		drv := stringField(p.Config, "driver")
		switch drv {
		case "postgres", "mysql", "mssql", "sqlite":
		default:
			return errs.New(errs.KindValidation, "conn.invalid_db_driver", fmt.Sprintf("unsupported db driver %q", drv))
		}
		if drv != "sqlite" && stringField(p.Config, "host") == "" {
			return errs.New(errs.KindValidation, "conn.missing_host", "db profile requires host")
		}
		if drv == "sqlite" && stringField(p.Config, "database") == "" && stringField(p.Config, "path") == "" {
			return errs.New(errs.KindValidation, "conn.missing_database", "sqlite profile requires database or path")
		}
	case KindHTTP, KindFHIR:
		u := stringField(p.Config, "base_url")
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return errs.New(errs.KindValidation, "conn.invalid_base_url", "profile requires http:// or https:// base_url")
		}
	case KindSMTP:
		if stringField(p.Config, "host") == "" {
			return errs.New(errs.KindValidation, "conn.missing_host", "smtp profile requires host")
		}
	case KindDICOMAE:
		if stringField(p.Config, "ae_title") == "" || stringField(p.Config, "host") == "" {
			return errs.New(errs.KindValidation, "conn.missing_dicom_ae", "dicom_ae profile requires ae_title and host")
		}
	case KindFile:
		if stringField(p.Config, "scheme") == "" {
			return errs.New(errs.KindValidation, "conn.missing_scheme", "file profile requires scheme")
		}
	}
	return nil
}

// IsValidKind reports whether k is a supported connection kind.
func IsValidKind(k Kind) bool {
	switch k {
	case KindDB, KindHTTP, KindSMTP, KindFile, KindDICOMAE, KindFHIR, KindGRPCDescriptors, KindWSDL:
		return true
	default:
		return false
	}
}

// ReadOnlyDB returns true unless the profile config explicitly sets read_only=false.
func (p Profile) ReadOnlyDB() bool {
	v, ok := p.Config["read_only"]
	if !ok {
		return true
	}
	b, ok := v.(bool)
	if !ok {
		return true
	}
	return b
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// Redacted returns a copy of p with any suspicious plaintext secrets or URL userinfo masked.
func (p Profile) Redacted() Profile {
	cp := p
	if p.Config != nil {
		cp.Config = redactConfigValue(p.Config).(map[string]any)
	}
	return cp
}

func redactConfigValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveConfigKey(k) {
				if str, ok := val.(string); ok && isSecretRef(str) {
					out[k] = str
					continue
				}
				out[k] = logging.RedactedValue
				continue
			}
			out[k] = redactConfigValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactConfigValue(item)
		}
		return out
	case string:
		if strings.Contains(x, "://") {
			if u, err := url.Parse(x); err == nil && u.User != nil {
				u.User = url.User(logging.RedactedValue)
				return u.String()
			}
		}
		return x
	default:
		return v
	}
}

func checkNoPlaintextSecrets(v any, path string) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			nextPath := k
			if path != "" {
				nextPath = path + "." + k
			}
			if isSensitiveConfigKey(lk) {
				str, isStr := val.(string)
				if !isStr || !isSecretRef(str) {
					return errs.New(errs.KindValidation, "conn.plaintext_secret",
						fmt.Sprintf("field %q must reference a secret (use %s_ref or secret:<name>)", nextPath, lk))
				}
			}
			if err := checkNoPlaintextSecrets(val, nextPath); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range x {
			if err := checkNoPlaintextSecrets(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case string:
		if strings.Contains(x, "://") {
			if u, err := url.Parse(x); err == nil && u.User != nil {
				return errs.New(errs.KindValidation, "conn.plaintext_secret",
					fmt.Sprintf("field %q must not contain URL userinfo credentials", path))
			}
		}
	}
	return nil
}
