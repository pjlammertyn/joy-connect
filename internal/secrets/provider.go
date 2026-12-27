// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// Provider loads master keys into a KeyRing.
type Provider interface {
	Load(ctx context.Context) (*KeyRing, error)
}

// FileProvider loads master key material from a local file.
// On non-Windows platforms, file permissions other than 0600/0400 are rejected.
type FileProvider struct {
	Path string
}

const maxKeyFileBytes = 1 << 20 // 1 MiB

// Load reads and parses the master key file.
func (p FileProvider) Load(_ context.Context) (*KeyRing, error) {
	if strings.TrimSpace(p.Path) == "" {
		return nil, errs.New(errs.KindValidation, "empty_key_file", "master_key_file must not be empty")
	}
	f, err := openNoFollow(p.Path)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "open_key_file", fmt.Sprintf("open master key file %q", p.Path), err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "stat_key_file", fmt.Sprintf("stat master key file %q", p.Path), err)
	}
	if !info.Mode().IsRegular() {
		return nil, errs.New(errs.KindValidation, "invalid_key_file_type", "master key path must be a regular file")
	}
	if err := validateFilePerm(runtime.GOOS, info.Mode().Perm()); err != nil {
		return nil, err
	}
	if info.Size() > maxKeyFileBytes {
		return nil, errs.New(errs.KindValidation, "key_file_too_large", fmt.Sprintf("master key file exceeds %d bytes", maxKeyFileBytes))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "read_key_file", fmt.Sprintf("read master key file %q", p.Path), err)
	}
	defer ZeroBytes(raw)
	if len(raw) > maxKeyFileBytes {
		return nil, errs.New(errs.KindValidation, "key_file_too_large", fmt.Sprintf("master key file exceeds %d bytes", maxKeyFileBytes))
	}
	return parseKeyMaterial(raw)
}

func validateFilePerm(goos string, perm fs.FileMode) error {
	if goos == "windows" {
		return nil
	}
	if perm&0o177 != 0 {
		return errs.New(errs.KindForbidden, "insecure_key_permissions",
			fmt.Sprintf("master key file permissions %04o are too permissive (require 0600)", perm))
	}
	return nil
}

// EnvProvider loads master key material from an environment variable.
type EnvProvider struct {
	VarName string
	Lookup  func(string) (string, bool)
}

// Load reads and parses the master key from EnvProvider.VarName.
func (p EnvProvider) Load(_ context.Context) (*KeyRing, error) {
	if strings.TrimSpace(p.VarName) == "" {
		return nil, errs.New(errs.KindValidation, "empty_key_env", "master_key_env must not be empty")
	}
	lookup := p.Lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	val, ok := lookup(p.VarName)
	if !ok || strings.TrimSpace(val) == "" {
		return nil, errs.New(errs.KindNotFound, "missing_key_env", fmt.Sprintf("environment variable %s is unset or empty", p.VarName))
	}
	raw := []byte(val)
	defer ZeroBytes(raw)
	return parseKeyMaterial(raw)
}

type jsonKeyRingFile struct {
	Active uint32            `json:"active"`
	Keys   map[string]string `json:"keys"`
}

func parseKeyMaterial(raw []byte) (*KeyRing, error) {
	// Raw binary 32-byte key file (e.g. head -c 32 /dev/urandom > master.key)
	if len(raw) == keySize {
		var mk MasterKey
		mk.ID = 1
		copy(mk.Key[:], raw)
		return NewKeyRing(mk)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errs.New(errs.KindValidation, "empty_key_material", "master key material is empty")
	}

	if trimmed[0] == '{' {
		var jf jsonKeyRingFile
		if err := json.Unmarshal(trimmed, &jf); err != nil {
			return nil, errs.Wrap(errs.KindValidation, "invalid_keyring_json", "parse keyring JSON", err)
		}
		if jf.Active == 0 || len(jf.Keys) == 0 {
			return nil, errs.New(errs.KindValidation, "invalid_keyring_json", "keyring JSON must define active > 0 and non-empty keys")
		}
		var active MasterKey
		var prev []MasterKey
		ids := make([]string, 0, len(jf.Keys))
		for k := range jf.Keys {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		for _, idStr := range ids {
			id64, err := strconv.ParseUint(idStr, 10, 32)
			if err != nil || id64 == 0 {
				return nil, errs.New(errs.KindValidation, "invalid_key_id", fmt.Sprintf("invalid keyring key id %q", idStr))
			}
			kb, err := decodeSingleKey([]byte(jf.Keys[idStr]))
			if err != nil {
				return nil, err
			}
			mk := MasterKey{ID: uint32(id64)}
			copy(mk.Key[:], kb)
			ZeroBytes(kb)
			if mk.ID == jf.Active {
				active = mk
			} else {
				prev = append(prev, mk)
			}
		}
		if active.ID == 0 {
			return nil, errs.New(errs.KindValidation, "missing_active_key", "active key id not present in keys map")
		}
		return NewKeyRing(active, prev...)
	}

	kb, err := decodeSingleKey(trimmed)
	if err != nil {
		return nil, err
	}
	var mk MasterKey
	mk.ID = 1
	copy(mk.Key[:], kb)
	ZeroBytes(kb)
	return NewKeyRing(mk)
}

func decodeSingleKey(trimmed []byte) ([]byte, error) {
	s := string(bytes.TrimSpace(trimmed))
	if len(s) == keySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == keySize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == keySize {
			return b, nil
		}
	}
	return nil, errs.New(errs.KindValidation, "invalid_key_format", "master key must be 32 raw bytes, 64 hex chars, base64-encoded 32 bytes, or keyring JSON")
}
