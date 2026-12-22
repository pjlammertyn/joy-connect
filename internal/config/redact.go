// SPDX-License-Identifier: MPL-2.0

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/pjlammertyn/joy-connect/internal/logging"
)

// FormatEffective encodes a configuration struct into deterministic TOML or JSON with sensitive fields redacted.
func FormatEffective(cfg any, asJSON bool) ([]byte, error) {
	var rawJSON []byte
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	var tree map[string]any
	if err := json.Unmarshal(rawJSON, &tree); err != nil {
		return nil, fmt.Errorf("unmarshal config map: %w", err)
	}
	redactMap("", tree)

	if asJSON {
		out, err := json.MarshalIndent(tree, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal redacted JSON: %w", err)
		}
		return append(out, '\n'), nil
	}

	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(tree); err != nil {
		return nil, fmt.Errorf("encode redacted TOML: %w", err)
	}
	return buf.Bytes(), nil
}

func redactMap(parentKey string, m map[string]any) {
	for k, v := range m {
		switch tv := v.(type) {
		case map[string]any:
			redactMap(k, tv)
		case []any:
			for _, elem := range tv {
				if sub, ok := elem.(map[string]any); ok {
					redactMap(k, sub)
				}
			}
		case string:
			if tv != "" && (isSensitiveConfigKey(k) || strings.EqualFold(parentKey, "headers")) {
				// Preserve unresolved ${secret:...} placeholders; redact anything else.
				if !strings.HasPrefix(tv, "${secret:") {
					m[k] = logging.RedactedValue
				}
			}
		}
		_ = parentKey
	}
}

func isSensitiveConfigKey(k string) bool {
	lk := strings.ToLower(k)
	// MasterKeyFile / MasterKeyEnv identify where the key is loaded from, not the key bytes themselves,
	// whereas literal secrets/passwords/tokens/pin hashes must be redacted.
	if lk == "master_key_file" || lk == "master_key_env" || lk == "cert_file" || lk == "key_file" || lk == "client_ca_file" || lk == "ca_file" {
		return false
	}
	for _, needle := range []string{"password", "secret", "token", "private_key", "passphrase", "pin_sha256", "dsn", "api_key", "authorization"} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return false
}
