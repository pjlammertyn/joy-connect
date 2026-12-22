// SPDX-License-Identifier: MPL-2.0

package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Duration wraps time.Duration for TOML/JSON/env text parsing (e.g. "30s", "5m", "168h").
type Duration time.Duration

// ParseDuration parses a non-negative Go duration string.
func ParseDuration(raw string) (Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("negative duration %q is not allowed", raw)
	}
	return Duration(d), nil
}

func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

func (d Duration) String() string {
	return time.Duration(d).String()
}

// ByteSize represents a non-negative byte count supporting binary (KiB/MiB/GiB/TiB) and SI (KB/MB/GB/TB) suffixes.
type ByteSize int64

var sizeUnits = []struct {
	suffix string
	mult   int64
}{
	{"TiB", 1 << 40},
	{"GiB", 1 << 30},
	{"MiB", 1 << 20},
	{"KiB", 1 << 10},
	{"TB", 1000 * 1000 * 1000 * 1000},
	{"GB", 1000 * 1000 * 1000},
	{"MB", 1000 * 1000},
	{"KB", 1000},
	{"B", 1},
}

// ParseByteSize parses a non-negative byte size string such as "64MiB", "256KiB", or "1024".
func ParseByteSize(raw string) (ByteSize, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		if strings.HasPrefix(s, "-") {
			return 0, fmt.Errorf("negative byte size %q is not allowed", raw)
		}
		s = strings.TrimPrefix(s, "+")
	}

	numEnd := 0
	for numEnd < len(s) && s[numEnd] >= '0' && s[numEnd] <= '9' {
		numEnd++
	}
	if numEnd == 0 {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}

	n, err := strconv.ParseInt(s[:numEnd], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}

	unit := strings.TrimSpace(s[numEnd:])
	if unit == "" {
		return ByteSize(n), nil
	}

	for _, u := range sizeUnits {
		if strings.EqualFold(unit, u.suffix) {
			if n > math.MaxInt64/u.mult {
				return 0, fmt.Errorf("byte size %q overflows int64", raw)
			}
			return ByteSize(n * u.mult), nil
		}
	}
	return 0, fmt.Errorf("unknown byte size unit %q in %q", unit, raw)
}

func (b *ByteSize) UnmarshalText(text []byte) error {
	parsed, err := ParseByteSize(string(text))
	if err != nil {
		return err
	}
	*b = parsed
	return nil
}

func (b ByteSize) MarshalText() ([]byte, error) {
	return []byte(b.String()), nil
}

// Int64 returns the byte count as int64.
func (b ByteSize) Int64() int64 {
	return int64(b)
}

func (b ByteSize) String() string {
	v := int64(b)
	switch {
	case v > 0 && v%(1<<40) == 0:
		return strconv.FormatInt(v/(1<<40), 10) + "TiB"
	case v > 0 && v%(1<<30) == 0:
		return strconv.FormatInt(v/(1<<30), 10) + "GiB"
	case v > 0 && v%(1<<20) == 0:
		return strconv.FormatInt(v/(1<<20), 10) + "MiB"
	case v > 0 && v%(1<<10) == 0:
		return strconv.FormatInt(v/(1<<10), 10) + "KiB"
	default:
		return strconv.FormatInt(v, 10) + "B"
	}
}

// SecretRef holds an unresolved secret placeholder (e.g. "${secret:name}").
// internal/config never resolves secret values.
type SecretRef string

// ValidateSyntax checks that if non-empty, r uses the ${secret:<name>} reference format.
func (r SecretRef) ValidateSyntax() error {
	s := string(r)
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "${secret:") || !strings.HasSuffix(s, "}") {
		return fmt.Errorf("secret reference must have form ${secret:<name>}")
	}
	name := strings.TrimSuffix(strings.TrimPrefix(s, "${secret:"), "}")
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("secret reference name must not be empty")
	}
	return nil
}
