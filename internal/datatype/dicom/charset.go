// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"fmt"
	"strings"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
)

var charsets = map[string]encoding.Encoding{
	"":               charmap.ISO8859_1,
	"ISO_IR 6":       charmap.ISO8859_1,
	"ISO_IR 100":     charmap.ISO8859_1,
	"ISO_IR 101":     charmap.ISO8859_2,
	"ISO_IR 109":     charmap.ISO8859_3,
	"ISO_IR 110":     charmap.ISO8859_4,
	"ISO_IR 144":     charmap.ISO8859_5,
	"ISO_IR 127":     charmap.ISO8859_6,
	"ISO_IR 126":     charmap.ISO8859_7,
	"ISO_IR 138":     charmap.ISO8859_8,
	"ISO_IR 148":     charmap.ISO8859_9,
	"ISO 2022 IR 87": japanese.ISO2022JP,
	"GB18030":        simplifiedchinese.GB18030,
	"GBK":            simplifiedchinese.GBK,
}

// DecodeString decodes raw DICOM byte strings according to SpecificCharacterSet (0008,0005).
func DecodeString(specificCharset string, raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	cs := firstCharset(specificCharset)
	if strings.EqualFold(cs, "ISO_IR 192") {
		return string(raw), nil
	}
	enc, ok := charsets[cs]
	if !ok {
		return "", fmt.Errorf("dicom: unsupported SpecificCharacterSet %q", cs)
	}
	out, err := enc.NewDecoder().Bytes(raw)
	if err != nil {
		return "", fmt.Errorf("dicom: decode %s: %w", cs, err)
	}
	return string(out), nil
}

// EncodeString encodes a UTF-8 string using specificCharset (falling back to ISO_IR 192 UTF-8 when unencodable).
func EncodeString(specificCharset string, utf8Str string) ([]byte, string) {
	cs := firstCharset(specificCharset)
	if cs == "" || strings.EqualFold(cs, "ISO_IR 6") {
		if isASCII(utf8Str) {
			return []byte(utf8Str), cs
		}
		return []byte(utf8Str), "ISO_IR 192"
	}
	if strings.EqualFold(cs, "ISO_IR 192") {
		return []byte(utf8Str), "ISO_IR 192"
	}
	enc, ok := charsets[cs]
	if ok {
		if encoded, err := enc.NewEncoder().Bytes([]byte(utf8Str)); err == nil {
			return encoded, cs
		}
	}
	return []byte(utf8Str), "ISO_IR 192"
}

func firstCharset(raw string) string {
	parts := strings.Split(raw, `\`)
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			return t
		}
	}
	return ""
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}
