// SPDX-License-Identifier: MPL-2.0

package auth

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

//go:embed common_passwords.txt
var rawCommonPasswords string

var commonPasswords = buildCommonPasswordSet(rawCommonPasswords)

func buildCommonPasswordSet(raw string) map[string]struct{} {
	lines := strings.Split(raw, "\n")
	set := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		pw := strings.ToLower(strings.TrimSpace(line))
		if pw != "" {
			set[pw] = struct{}{}
		}
	}
	return set
}

// Argon2Params configures Argon2id password hashing (api.md §3.2).
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLen     uint32
	KeyLen      uint32
}

// DefaultArgon2Params returns the normative Argon2id defaults (m=64 MiB, t=3, p=1, 16-byte salt, 32-byte key).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB:   65536,
		Iterations:  3,
		Parallelism: 1,
		SaltLen:     16,
		KeyLen:      32,
	}
}

// Argon2ParamsFromConfig converts config.Argon2Config into Argon2Params with safe defaults.
func Argon2ParamsFromConfig(cfg config.Argon2Config) Argon2Params {
	p := DefaultArgon2Params()
	if cfg.MemoryKiB > 0 {
		p.MemoryKiB = cfg.MemoryKiB
	}
	if cfg.Iterations > 0 {
		p.Iterations = cfg.Iterations
	}
	if cfg.Parallelism > 0 {
		p.Parallelism = cfg.Parallelism
	}
	return p
}

// HashPassword hashes password with Argon2id and encodes it in standard PHC string format.
func HashPassword(password string, params Argon2Params, src rnd.Source) (string, error) {
	if params.MemoryKiB == 0 || params.Iterations == 0 || params.Parallelism == 0 {
		return "", errs.New(errs.KindValidation, "invalid_argon2_params", "argon2 memory, iterations, and parallelism must be positive")
	}
	if params.SaltLen == 0 {
		params.SaltLen = 16
	}
	if params.KeyLen == 0 {
		params.KeyLen = 32
	}
	if src == nil {
		src = rnd.Crypto()
	}

	salt, err := src.Bytes(int(params.SaltLen))
	if err != nil {
		return "", errs.Wrap(errs.KindInternal, "salt_rng_failed", "generate password salt", err)
	}
	defer secrets.ZeroBytes(salt)

	hash := argon2.IDKey([]byte(password), salt, params.Iterations, params.MemoryKiB, params.Parallelism, params.KeyLen)
	defer secrets.ZeroBytes(hash)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, params.MemoryKiB, params.Iterations, params.Parallelism, b64Salt, b64Hash), nil
}

// VerifyPassword compares a plaintext password against a PHC-encoded Argon2id hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parsed, salt, expectedHash, err := decodePHC(encoded)
	if err != nil {
		return false, err
	}
	computed := argon2.IDKey([]byte(password), salt, parsed.Iterations, parsed.MemoryKiB, parsed.Parallelism, parsed.KeyLen)
	defer secrets.ZeroBytes(computed)
	return secrets.Equal(computed, expectedHash), nil
}

// NeedsRehash reports whether encoded uses different Argon2id parameters than target.
func NeedsRehash(encoded string, target Argon2Params) bool {
	parsed, _, _, err := decodePHC(encoded)
	if err != nil {
		return true
	}
	if target.KeyLen > 0 && parsed.KeyLen != target.KeyLen {
		return true
	}
	return parsed.MemoryKiB != target.MemoryKiB ||
		parsed.Iterations != target.Iterations ||
		parsed.Parallelism != target.Parallelism
}

// ValidatePassword enforces the local password policy (api.md §3.2).
func ValidatePassword(password, username string, minLen int) error {
	if minLen <= 0 {
		minLen = 12
	}
	runes := utf8.RuneCountInString(password)
	if runes < minLen || len(password) > 128 {
		return errs.Validation("password does not meet length requirements", errs.FieldError{
			Pointer: "/password",
			Code:    "invalid_length",
			Message: fmt.Sprintf("password must be between %d characters and 128 bytes", minLen),
		})
	}
	if u := strings.TrimSpace(username); u != "" && strings.EqualFold(password, u) {
		return errs.Validation("password must not equal username", errs.FieldError{
			Pointer: "/password",
			Code:    "password_equals_username",
			Message: "password must not match username",
		})
	}
	if _, common := commonPasswords[strings.ToLower(strings.TrimSpace(password))]; common {
		return errs.Validation("password is too common", errs.FieldError{
			Pointer: "/password",
			Code:    "common_password",
			Message: "password appears in the blocked common passwords list",
		})
	}
	return nil
}

func decodePHC(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_password_hash", "malformed argon2id PHC hash")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "unsupported_argon2_version", "unsupported argon2id version")
	}

	var params Argon2Params
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_argon2_params", "malformed argon2id parameter segment")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n == 0 {
			return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_argon2_params", "invalid argon2id parameter value")
		}
		switch k {
		case "m":
			params.MemoryKiB = uint32(n)
		case "t":
			params.Iterations = uint32(n)
		case "p":
			if n > 255 {
				return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_argon2_params", "argon2id parallelism out of range")
			}
			params.Parallelism = uint8(n)
		default:
			return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_argon2_params", "unknown argon2id parameter")
		}
	}
	if params.MemoryKiB == 0 || params.Iterations == 0 || params.Parallelism == 0 {
		return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_argon2_params", "incomplete argon2id parameters")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 || len(salt) > 1024 {
		return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_password_hash", "invalid argon2id salt encoding")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 || len(hash) > 1024 {
		return Argon2Params{}, nil, nil, errs.New(errs.KindValidation, "invalid_password_hash", "invalid argon2id hash encoding")
	}
	params.SaltLen = uint32(len(salt)) // #nosec G115 -- length bounded to 1..1024
	params.KeyLen = uint32(len(hash))  // #nosec G115 -- length bounded to 1..1024
	return params, salt, hash, nil
}
