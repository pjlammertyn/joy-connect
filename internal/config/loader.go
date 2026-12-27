// SPDX-License-Identifier: MPL-2.0

package config

import (
	"encoding"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// Environment variable names that select a TOML configuration file path when --config is omitted.
const (
	EnvEngineConfigPath   = "JOY_CONNECT_CONFIG"
	EnvDesignerConfigPath = "JOY_CONNECT_DESIGNER_CONFIG"
	EnvViewerConfigPath   = "JOY_CONNECT_VIEWER_CONFIG"
	EnvProxyConfigPath    = "JOY_CONNECT_PROXY_CONFIG"
)

// EnvLookup resolves an environment variable value. Nil defaults to os.LookupEnv.
type EnvLookup func(key string) (string, bool)

func resolveConfigPath(path, envKey string, getenv EnvLookup) string {
	if p := strings.TrimSpace(path); p != "" {
		return p
	}
	if getenv == nil {
		getenv = os.LookupEnv
	}
	if v, ok := getenv(envKey); ok {
		if p := strings.TrimSpace(v); p != "" {
			return p
		}
	}
	return ""
}

// LoadEngine loads, applies JOY_CONNECT_* env overrides, and validates EngineConfig.
// If path is empty, JOY_CONNECT_CONFIG is consulted; if both are empty, defaults + env overrides are loaded without reading a file.
func LoadEngine(path string, getenv EnvLookup) (*EngineConfig, error) {
	path = resolveConfigPath(path, EnvEngineConfigPath, getenv)
	var data []byte
	if path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured config file path
		if err != nil {
			return nil, errs.Wrap(errs.KindBadRequest, "config_read_failed", fmt.Sprintf("read config %q", path), err)
		}
		data = raw
	}
	return LoadEngineBytes(data, getenv)
}

func detectSecurityProfile(data []byte, getenv EnvLookup) string {
	if getenv == nil {
		getenv = os.LookupEnv
	}
	if v, ok := getenv("JOY_CONNECT_SECURITY_PROFILE"); ok {
		if p := strings.TrimSpace(v); p != "" {
			return strings.ToLower(p)
		}
	}
	if len(data) == 0 {
		return ""
	}
	var pre struct {
		Security struct {
			Profile string `toml:"profile"`
		} `toml:"security"`
	}
	if _, err := toml.Decode(string(data), &pre); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(pre.Security.Profile))
}

// LoadEngineBytes decodes TOML bytes into DefaultEngineConfig (or StrictProductionEngineConfig
// when security.profile is "production" or "strict"), applies JOY_CONNECT_* env overrides, and validates.
func LoadEngineBytes(data []byte, getenv EnvLookup) (*EngineConfig, error) {
	cfg := DefaultEngineConfig()
	if p := detectSecurityProfile(data, getenv); p == "production" || p == "strict" {
		cfg = StrictProductionEngineConfig()
	}
	if len(data) > 0 {
		if err := decodeStrictTOML(data, &cfg); err != nil {
			return nil, err
		}
	}
	if err := applyEnvOverrides(&cfg, "JOY_CONNECT", getenv); err != nil {
		return nil, err
	}
	if err := ValidateEngine(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadBFF loads, applies JOY_CONNECT_<APP>_* env overrides, and validates BFFConfig.
// If path is empty, JOY_CONNECT_DESIGNER_CONFIG or JOY_CONNECT_VIEWER_CONFIG is consulted.
func LoadBFF(app, path string, getenv EnvLookup) (*BFFConfig, error) {
	envKey := EnvDesignerConfigPath
	if strings.EqualFold(strings.TrimSpace(app), "viewer") {
		envKey = EnvViewerConfigPath
	}
	path = resolveConfigPath(path, envKey, getenv)
	var data []byte
	if path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured config file path
		if err != nil {
			return nil, errs.Wrap(errs.KindBadRequest, "config_read_failed", fmt.Sprintf("read config %q", path), err)
		}
		data = raw
	}
	return LoadBFFBytes(app, data, getenv)
}

// LoadBFFBytes decodes TOML bytes into DefaultBFFConfig(app), applies env overrides, and validates.
func LoadBFFBytes(app string, data []byte, getenv EnvLookup) (*BFFConfig, error) {
	cfg := DefaultBFFConfig(app)
	if len(data) > 0 {
		if err := decodeStrictTOML(data, &cfg); err != nil {
			return nil, err
		}
	}
	prefix := "JOY_CONNECT_DESIGNER"
	if strings.EqualFold(cfg.App, "viewer") {
		prefix = "JOY_CONNECT_VIEWER"
	}
	if err := applyEnvOverrides(&cfg, prefix, getenv); err != nil {
		return nil, err
	}
	if err := ValidateBFF(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadProxy loads, applies JOY_CONNECT_PROXY_* env overrides, and validates ProxyConfig.
// If path is empty, JOY_CONNECT_PROXY_CONFIG is consulted.
func LoadProxy(path string, getenv EnvLookup) (*ProxyConfig, error) {
	path = resolveConfigPath(path, EnvProxyConfigPath, getenv)
	var data []byte
	if path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured config file path
		if err != nil {
			return nil, errs.Wrap(errs.KindBadRequest, "config_read_failed", fmt.Sprintf("read config %q", path), err)
		}
		data = raw
	}
	return LoadProxyBytes(data, getenv)
}

// LoadProxyBytes decodes TOML bytes into DefaultProxyConfig, applies tunnel defaults and env overrides, and validates.
func LoadProxyBytes(data []byte, getenv EnvLookup) (*ProxyConfig, error) {
	cfg := DefaultProxyConfig()
	if len(data) > 0 {
		raw := struct {
			Logging LoggingConfig    `toml:"logging"`
			Admin   ProxyAdminConfig `toml:"admin"`
			Tunnels []toml.Primitive `toml:"tunnels"`
		}{
			Logging: cfg.Logging,
			Admin:   cfg.Admin,
		}
		md, err := toml.Decode(string(data), &raw)
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "toml_parse_error", "invalid TOML syntax", err)
		}
		cfg.Logging = raw.Logging
		cfg.Admin = raw.Admin
		if len(raw.Tunnels) > 0 {
			cfg.Tunnels = make([]ProxyTunnelConfig, len(raw.Tunnels))
			for i, prim := range raw.Tunnels {
				tun := defaultProxyTunnel()
				if err := md.PrimitiveDecode(prim, &tun); err != nil {
					return nil, errs.Wrap(errs.KindValidation, "toml_parse_error", "invalid tunnel TOML", err)
				}
				cfg.Tunnels[i] = tun
			}
		}
		if undecoded := md.Undecoded(); len(undecoded) > 0 {
			return nil, undecodedError(undecoded)
		}
	}
	if err := applyEnvOverrides(&cfg, "JOY_CONNECT_PROXY", getenv); err != nil {
		return nil, err
	}
	if err := ValidateProxy(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func decodeStrictTOML(data []byte, dst any) error {
	md, err := toml.Decode(string(data), dst)
	if err != nil {
		return errs.Wrap(errs.KindValidation, "toml_parse_error", "invalid TOML syntax", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return undecodedError(undecoded)
	}
	return nil
}

func undecodedError(keys []toml.Key) error {
	fields := make([]errs.FieldError, 0, len(keys))
	for _, k := range keys {
		fields = append(fields, errs.FieldError{
			Pointer: "/" + strings.Join(k, "/"),
			Code:    "unknown_field",
			Message: fmt.Sprintf("unknown configuration key %q", strings.Join(k, ".")),
		})
	}
	return errs.Validation("unknown configuration keys", fields...)
}

func applyEnvOverrides(cfg any, prefix string, getenv EnvLookup) error {
	if getenv == nil {
		getenv = os.LookupEnv
	}
	var fieldErrs []errs.FieldError
	walkEnvStruct(reflect.ValueOf(cfg).Elem(), prefix, nil, getenv, &fieldErrs)
	if len(fieldErrs) > 0 {
		return errs.Validation("invalid environment variable override", fieldErrs...)
	}
	return nil
}

func walkEnvStruct(v reflect.Value, envPrefix string, path []string, getenv EnvLookup, fieldErrs *[]errs.FieldError) {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		tag := sf.Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			continue
		}
		fv := v.Field(i)
		nextPath := append(append([]string(nil), path...), name)
		envKey := envPrefix + "_" + strings.ToUpper(name)

		if fv.Kind() == reflect.Struct {
			walkEnvStruct(fv, envKey, nextPath, getenv, fieldErrs)
			continue
		}

		// Skip slices of structs (e.g. proxy tunnels).
		if fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.Struct {
			continue
		}

		raw, ok := getenv(envKey)
		if !ok {
			continue
		}
		if err := assignEnvValue(fv, raw); err != nil {
			*fieldErrs = append(*fieldErrs, errs.FieldError{
				Pointer: "/" + strings.Join(nextPath, "/"),
				Code:    "invalid_env_override",
				Message: fmt.Sprintf("env %s: %v", envKey, err),
			})
		}
	}
}

func assignEnvValue(fv reflect.Value, raw string) error {
	if fv.CanAddr() {
		if tu, ok := fv.Addr().Interface().(encoding.TextUnmarshaler); ok {
			return tu.UnmarshalText([]byte(raw))
		}
	}

	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
		return nil
	case reflect.Bool:
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return err
		}
		fv.SetBool(b)
		return nil
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return err
		}
		fv.SetInt(n)
		return nil
	case reflect.Uint8, reflect.Uint32:
		u, err := strconv.ParseUint(strings.TrimSpace(raw), 10, fv.Type().Bits())
		if err != nil {
			return err
		}
		fv.SetUint(u)
		return nil
	case reflect.Float64:
		f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return err
		}
		fv.SetFloat(f)
		return nil
	case reflect.Slice:
		if fv.Type().Elem().Kind() == reflect.String {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				fv.Set(reflect.ValueOf([]string(nil)))
				return nil
			}
			parts := strings.Split(trimmed, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if s := strings.TrimSpace(p); s != "" {
					out = append(out, s)
				}
			}
			fv.Set(reflect.ValueOf(out))
			return nil
		}
	}
	return fmt.Errorf("unsupported env override type %s", fv.Type())
}
