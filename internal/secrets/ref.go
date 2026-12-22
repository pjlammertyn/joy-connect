// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"regexp"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

var secretNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// ValidateName ensures a secret name contains only safe identifier characters.
func ValidateName(name string) error {
	if !secretNamePattern.MatchString(name) {
		return errs.New(errs.KindValidation, "invalid_secret_name",
			"secret name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
	}
	return nil
}

// ParseRef checks whether raw is a ${secret:<name>} reference.
// Returns (name, true, nil) for a valid reference, ("", false, nil) if raw is not a secret reference,
// or ("", false, err) if raw starts with "${secret:" or contains a malformed secret reference.
func ParseRef(raw string) (string, bool, error) {
	if !strings.HasPrefix(raw, "${secret:") {
		if strings.Contains(raw, "${secret:") {
			return "", false, errs.New(errs.KindValidation, "invalid_secret_ref", "embedded secret reference is not a standalone ${secret:name}")
		}
		return "", false, nil
	}
	if !strings.HasSuffix(raw, "}") {
		return "", false, errs.New(errs.KindValidation, "invalid_secret_ref", "unterminated secret reference")
	}
	name := strings.TrimSuffix(strings.TrimPrefix(raw, "${secret:"), "}")
	if strings.ContainsAny(name, "${}") {
		return "", false, errs.New(errs.KindValidation, "invalid_secret_ref", "nested braces in secret reference")
	}
	if err := ValidateName(name); err != nil {
		return "", false, err
	}
	return name, true, nil
}

// ExtractRefs extracts all unique ${secret:<name>} references found inside text in appearance order.
func ExtractRefs(text string) ([]string, error) {
	var refs []string
	seen := make(map[string]struct{})
	rest := text
	for {
		idx := strings.Index(rest, "${secret:")
		if idx < 0 {
			break
		}
		after := rest[idx+len("${secret:"):]
		end := strings.IndexByte(after, '}')
		if end < 0 {
			return nil, errs.New(errs.KindValidation, "invalid_secret_ref", "unterminated ${secret:...} reference")
		}
		name := after[:end]
		if err := ValidateName(name); err != nil {
			return nil, err
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			refs = append(refs, name)
		}
		rest = after[end+1:]
	}
	return refs, nil
}
