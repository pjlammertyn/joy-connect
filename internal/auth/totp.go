// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

const (
	defaultTOTPPeriod    uint = 30
	recoveryCodeAlphabet      = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// TOTPOptions configures RFC 6238 TOTP secret generation.
type TOTPOptions struct {
	Issuer      string
	AccountName string
	Algorithm   string // "SHA1" (default) or "SHA256"
	Digits      int    // 6 (default) or 8
	Period      uint   // 30 (default)
}

// TOTPEnrollment holds the one-time secret and otpauth URI returned when enrolling TOTP.
type TOTPEnrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
}

// GenerateTOTP generates a new RFC 6238 TOTP secret and otpauth:// URI via github.com/pquerna/otp.
func GenerateTOTP(opts TOTPOptions, src rnd.Source) (TOTPEnrollment, error) {
	if strings.TrimSpace(opts.AccountName) == "" {
		return TOTPEnrollment{}, errs.New(errs.KindValidation, "empty_account_name", "TOTP account name must not be empty")
	}
	issuer := strings.TrimSpace(opts.Issuer)
	if issuer == "" {
		issuer = "Joy Connect"
	}
	period := opts.Period
	if period == 0 {
		period = defaultTOTPPeriod
	}
	algo, err := parseTOTPAlgo(opts.Algorithm)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	digits, err := parseTOTPDigits(opts.Digits)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	if src == nil {
		src = rnd.Crypto()
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: opts.AccountName,
		Period:      period,
		Digits:      digits,
		Algorithm:   algo,
		Rand:        src,
	})
	if err != nil {
		return TOTPEnrollment{}, errs.Wrap(errs.KindInternal, "totp_generate_failed", "generate TOTP key", err)
	}
	return TOTPEnrollment{
		Secret: key.Secret(),
		URI:    key.URL(),
	}, nil
}

// VerifyTOTP validates code against secret at now within +/-1 step, enforcing replay protection against lastStep.
func VerifyTOTP(secret, code string, now time.Time, algo string, period uint, lastStep int64) (matchedStep int64, ok bool, err error) {
	cleanCode := strings.TrimSpace(code)
	if cleanCode == "" || strings.TrimSpace(secret) == "" {
		return 0, false, nil
	}
	if period == 0 {
		period = defaultTOTPPeriod
	}
	parsedAlgo, err := parseTOTPAlgo(algo)
	if err != nil {
		return 0, false, err
	}

	baseStep := now.UTC().Unix() / int64(period)
	valOpts := totp.ValidateOpts{
		Period:    period,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: parsedAlgo,
	}

	for _, offset := range []int64{-1, 0, 1} {
		step := baseStep + offset
		if step < 0 {
			continue
		}
		candidateTime := time.Unix(step*int64(period), 0).UTC()
		valid, valErr := totp.ValidateCustom(cleanCode, secret, candidateTime, valOpts)
		if valErr != nil {
			if valErr == otp.ErrValidateInputInvalidLength {
				return 0, false, nil
			}
			return 0, false, errs.Wrap(errs.KindInternal, "totp_validate_failed", "validate TOTP code", valErr)
		}
		if valid {
			if step <= lastStep {
				return 0, false, nil
			}
			return step, true, nil
		}
	}
	return 0, false, nil
}

// GenerateRecoveryCodes produces count single-use recovery codes (XXXX-XXXX-XXXX) and their Argon2id hashes.
func GenerateRecoveryCodes(count int, params Argon2Params, src rnd.Source) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 10
	}
	if src == nil {
		src = rnd.Crypto()
	}

	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	for i := 0; i < count; i++ {
		rawBytes, err := src.Bytes(12)
		if err != nil {
			return nil, nil, errs.Wrap(errs.KindInternal, "recovery_rng_failed", "generate recovery code", err)
		}
		var chars [12]byte
		for j := 0; j < 12; j++ {
			chars[j] = recoveryCodeAlphabet[int(rawBytes[j])%len(recoveryCodeAlphabet)]
		}
		formatted := fmt.Sprintf("%s-%s-%s", string(chars[0:4]), string(chars[4:8]), string(chars[8:12]))
		normalized := NormalizeRecoveryCode(formatted)
		hashed, err := HashPassword(normalized, params, src)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, formatted)
		hashes = append(hashes, hashed)
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode uppercases and strips hyphens and whitespace from a recovery code.
func NormalizeRecoveryCode(code string) string {
	code = strings.TrimSpace(code)
	code = strings.ReplaceAll(code, "-", "")
	code = strings.ReplaceAll(code, " ", "")
	return strings.ToUpper(code)
}

func parseTOTPAlgo(algo string) (otp.Algorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "", "SHA1":
		return otp.AlgorithmSHA1, nil
	case "SHA256":
		return otp.AlgorithmSHA256, nil
	default:
		return 0, errs.New(errs.KindValidation, "invalid_totp_algorithm", fmt.Sprintf("unsupported TOTP algorithm %q", algo))
	}
}

func parseTOTPDigits(digits int) (otp.Digits, error) {
	switch digits {
	case 0, 6:
		return otp.DigitsSix, nil
	case 8:
		return otp.DigitsEight, nil
	default:
		return 0, errs.New(errs.KindValidation, "invalid_totp_digits", fmt.Sprintf("unsupported TOTP digit count %d", digits))
	}
}
