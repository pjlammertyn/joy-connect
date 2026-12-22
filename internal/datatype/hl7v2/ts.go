// SPDX-License-Identifier: MPL-2.0

package hl7v2

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Precision indicates the semantic granularity of an HL7 TS/DTM value.
type Precision int

const (
	PrecisionYear Precision = iota + 1
	PrecisionMonth
	PrecisionDay
	PrecisionHour
	PrecisionMinute
	PrecisionSecond
	PrecisionFraction1
	PrecisionFraction2
	PrecisionFraction3
	PrecisionFraction4
)

// TS holds a parsed HL7 TS/DTM timestamp with original precision metadata.
type TS struct {
	Time      time.Time
	Precision Precision
	HasZone   bool
}

// ParseTS parses an HL7 TS/DTM string (`YYYY[MM[DD[HH[MM[SS[.S[S[S[S]]]]]]]]][+/-ZZZZ]`).
func ParseTS(s string, defaultZone *time.Location) (TS, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return TS{}, ErrEmptyTS
	}
	if defaultZone == nil {
		defaultZone = time.UTC
	}

	loc := defaultZone
	hasZone := false
	base := trimmed
	if zIdx := strings.IndexAny(trimmed, "+-"); zIdx != -1 {
		zStr := trimmed[zIdx:]
		base = trimmed[:zIdx]
		if len(zStr) != 5 {
			return TS{}, fmt.Errorf("%w: invalid timezone %q", ErrInvalidTS, zStr)
		}
		sign := 1
		if zStr[0] == '-' {
			sign = -1
		}
		zh, err1 := parseDigits(zStr[1:3])
		zm, err2 := parseDigits(zStr[3:5])
		if err1 != nil || err2 != nil || zh > 23 || zm > 59 {
			return TS{}, fmt.Errorf("%w: invalid timezone %q", ErrInvalidTS, zStr)
		}
		offset := sign * (zh*3600 + zm*60)
		loc = time.FixedZone(zStr, offset)
		hasZone = true
	}

	mainPart := base
	fracPart := ""
	hasDot := false
	if dot := strings.IndexByte(base, '.'); dot != -1 {
		hasDot = true
		mainPart = base[:dot]
		fracPart = base[dot+1:]
		if len(mainPart) != 14 || len(fracPart) < 1 || len(fracPart) > 4 {
			return TS{}, fmt.Errorf("%w: invalid fractional digits in %q", ErrInvalidTS, s)
		}
	}

	var p Precision
	switch len(mainPart) {
	case 4:
		p = PrecisionYear
	case 6:
		p = PrecisionMonth
	case 8:
		p = PrecisionDay
	case 10:
		p = PrecisionHour
	case 12:
		p = PrecisionMinute
	case 14:
		if !hasDot {
			p = PrecisionSecond
		} else {
			p = PrecisionSecond + Precision(len(fracPart))
		}
	default:
		return TS{}, fmt.Errorf("%w: invalid length in %q", ErrInvalidTS, s)
	}

	year, err := parseDigits(mainPart[0:4])
	if err != nil {
		return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
	}
	month, day, hour, minute, sec, nsec := 1, 1, 0, 0, 0, 0
	if len(mainPart) >= 6 {
		month, err = parseDigits(mainPart[4:6])
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
	}
	if len(mainPart) >= 8 {
		day, err = parseDigits(mainPart[6:8])
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
	}
	if len(mainPart) >= 10 {
		hour, err = parseDigits(mainPart[8:10])
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
	}
	if len(mainPart) >= 12 {
		minute, err = parseDigits(mainPart[10:12])
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
	}
	if len(mainPart) == 14 {
		sec, err = parseDigits(mainPart[12:14])
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
	}
	if fracPart != "" {
		fVal, err := parseDigits(fracPart)
		if err != nil {
			return TS{}, fmt.Errorf("%w: %q", ErrInvalidTS, s)
		}
		mult := 100_000_000
		for i := 1; i < len(fracPart); i++ {
			mult /= 10
		}
		nsec = fVal * mult
	}

	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return TS{}, fmt.Errorf("%w: out-of-range component in %q", ErrInvalidTS, s)
	}
	t := time.Date(year, time.Month(month), day, hour, minute, sec, nsec, loc)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day ||
		t.Hour() != hour || t.Minute() != minute || t.Second() != sec {
		return TS{}, fmt.Errorf("%w: invalid calendar date in %q", ErrInvalidTS, s)
	}
	return TS{Time: t, Precision: p, HasZone: hasZone}, nil
}

// Format formats the underlying time.Time using a standard Go time layout.
func (t TS) Format(layout string) string {
	return t.Time.Format(layout)
}

// String formats the timestamp back into HL7 TS form at its recorded Precision.
func (t TS) String() string {
	p := t.Precision
	if p == 0 {
		p = PrecisionSecond
	}
	return FormatTS(t.Time, p, t.HasZone)
}

// FormatTS formats t in HL7 TS/DTM format at precision p.
func FormatTS(t time.Time, p Precision, withZone bool) string {
	var b strings.Builder
	b.Grow(24)
	fmt.Fprintf(&b, "%04d", t.Year())
	if p >= PrecisionMonth {
		fmt.Fprintf(&b, "%02d", t.Month())
	}
	if p >= PrecisionDay {
		fmt.Fprintf(&b, "%02d", t.Day())
	}
	if p >= PrecisionHour {
		fmt.Fprintf(&b, "%02d", t.Hour())
	}
	if p >= PrecisionMinute {
		fmt.Fprintf(&b, "%02d", t.Minute())
	}
	if p >= PrecisionSecond {
		fmt.Fprintf(&b, "%02d", t.Second())
	}
	if p >= PrecisionFraction1 && p <= PrecisionFraction4 {
		digits := int(p - PrecisionSecond)
		ns := t.Nanosecond()
		div := 100_000_000
		b.WriteByte('.')
		for i := 0; i < digits; i++ {
			b.WriteByte(byte('0' + (ns/div)%10))
			div /= 10
		}
	}
	if withZone {
		_, offset := t.Zone()
		sign := '+'
		if offset < 0 {
			sign = '-'
			offset = -offset
		}
		zh := offset / 3600
		zm := (offset % 3600) / 60
		fmt.Fprintf(&b, "%c%02d%02d", sign, zh, zm)
	}
	return b.String()
}

func parseDigits(s string) (int, error) {
	if s == "" {
		return 0, ErrInvalidTS
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidTS
		}
	}
	return strconv.Atoi(s)
}
