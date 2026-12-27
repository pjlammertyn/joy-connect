// SPDX-License-Identifier: MPL-2.0

package config

import (
	"testing"
)

func TestStrictProductionSecurityProfile(t *testing.T) {
	strict := StrictProductionEngineConfig()
	if strict.Security.Profile != "production" {
		t.Fatalf("Profile = %q, want production", strict.Security.Profile)
	}
	if !strict.Security.SeparatePHIDuty || !strict.Security.RequireAccessReason {
		t.Fatalf("expected PHI duty separation and access reason enabled: %+v", strict.Security)
	}
	if len(strict.Security.FourEyes) != 4 {
		t.Fatalf("FourEyes = %v, want 4 actions", strict.Security.FourEyes)
	}
	if strict.Engine.ScriptSandbox != "wasm" {
		t.Fatalf("ScriptSandbox = %q, want wasm", strict.Engine.ScriptSandbox)
	}
	if strict.Auth.MFA != "required" {
		t.Fatalf("Auth.MFA = %q, want required", strict.Auth.MFA)
	}
	if !strict.Storage.BlobHMACAddressing {
		t.Fatal("expected BlobHMACAddressing=true in strict production profile")
	}

	// LoadEngineBytes with TOML profile = "production" applies strict defaults.
	cfg, err := LoadEngineBytes([]byte("[security]\nprofile = \"production\"\n"), nil)
	if err != nil {
		t.Fatalf("LoadEngineBytes production: %v", err)
	}
	if !cfg.Security.SeparatePHIDuty || cfg.Engine.ScriptSandbox != "wasm" || cfg.Auth.MFA != "required" || !cfg.Storage.BlobHMACAddressing {
		t.Fatalf("production defaults not applied: %+v %+v %+v %+v", cfg.Security, cfg.Engine, cfg.Auth, cfg.Storage)
	}

	// Explicit override still honored when allowed by production policy.
	cfgOverride, err := LoadEngineBytes([]byte("[security]\nprofile = \"strict\"\n[auth]\nmfa = \"required_for_roles\"\n"), nil)
	if err != nil {
		t.Fatalf("LoadEngineBytes strict override: %v", err)
	}
	if cfgOverride.Auth.MFA != "required_for_roles" {
		t.Fatalf("MFA override = %q, want required_for_roles", cfgOverride.Auth.MFA)
	}

	// Env var selects production profile even with empty TOML.
	env := func(k string) (string, bool) {
		if k == "JOY_CONNECT_SECURITY_PROFILE" {
			return "production", true
		}
		return "", false
	}
	cfgEnv, err := LoadEngineBytes(nil, env)
	if err != nil {
		t.Fatalf("LoadEngineBytes env profile: %v", err)
	}
	if !cfgEnv.Storage.BlobHMACAddressing || cfgEnv.Engine.ScriptSandbox != "wasm" {
		t.Fatalf("env production profile not applied: %+v", cfgEnv)
	}

	// Unknown profile rejected.
	if _, err := LoadEngineBytes([]byte("[security]\nprofile = \"bogus\"\n"), nil); err == nil {
		t.Fatal("expected error for unknown security.profile")
	}

	// allow_plaintext_loopback forbidden under production profile.
	if _, err := LoadEngineBytes([]byte("[security]\nprofile = \"production\"\n[server.http]\nallow_plaintext_loopback = true\n"), nil); err == nil {
		t.Fatal("expected error for allow_plaintext_loopback under production profile")
	}

	// auth.mfa = "off" forbidden under production profile.
	if _, err := LoadEngineBytes([]byte("[security]\nprofile = \"production\"\n[auth]\nmfa = \"off\"\n"), nil); err == nil {
		t.Fatal("expected error for auth.mfa=off under production profile")
	}
}
