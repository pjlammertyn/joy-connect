// SPDX-License-Identifier: MPL-2.0

package file

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// SplitBatch splits raw file bytes according to mode ("none", "hl7v2", "lines", "json_array").
func SplitBatch(mode string, data []byte, maxItems int) ([][]byte, error) {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	var items [][]byte
	var err error

	switch normalized {
	case "", BatchNone, "single":
		items = [][]byte{data}
	case BatchLines:
		items = splitLines(data)
	case BatchHL7v2:
		items, err = splitHL7v2(data)
	case BatchJSONArray:
		items, err = splitJSONArray(data)
	default:
		return nil, errs.New(errs.KindValidation, "invalid_batch_mode", fmt.Sprintf("unsupported batch mode %q", mode))
	}
	if err != nil {
		return nil, err
	}
	if maxItems > 0 && len(items) > maxItems {
		return nil, errs.New(errs.KindValidation, "batch_limit_exceeded", fmt.Sprintf("batch produced %d items, max allowed is %d", len(items), maxItems))
	}
	return items, nil
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i <= len(data); i++ {
		if i == len(data) || data[i] == '\n' {
			line := data[start:i]
			line = bytes.TrimSuffix(line, []byte("\r"))
			if len(bytes.TrimSpace(line)) > 0 {
				cp := make([]byte, len(line))
				copy(cp, line)
				out = append(out, cp)
			}
			start = i + 1
		}
	}
	return out
}

func splitHL7v2(data []byte) ([][]byte, error) {
	// Split segments preserving \r or \n boundaries while skipping FHS/BHS/BTS/FTS batch wrappers.
	rawStr := strings.ReplaceAll(string(data), "\r\n", "\r")
	rawStr = strings.ReplaceAll(rawStr, "\n", "\r")
	segs := strings.Split(rawStr, "\r")

	var out [][]byte
	var cur []string
	flushCur := func() {
		if len(cur) > 0 {
			out = append(out, []byte(strings.Join(cur, "\r")+"\r"))
			cur = nil
		}
	}

	for _, seg := range segs {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" {
			continue
		}
		upper4 := ""
		if len(trimmed) >= 4 {
			upper4 = trimmed[:4]
		}
		if len(trimmed) >= 3 && (trimmed[:3] == "FHS" || trimmed[:3] == "BHS" || trimmed[:3] == "BTS" || trimmed[:3] == "FTS") &&
			(len(trimmed) == 3 || trimmed[3] == '|' || trimmed[3] == '^') {
			continue
		}
		if len(upper4) == 4 && trimmed[:3] == "MSH" && !isASCIIAlphaNum(trimmed[3]) {
			flushCur()
			cur = append(cur, trimmed)
			continue
		}
		if len(cur) > 0 {
			cur = append(cur, trimmed)
		}
	}
	flushCur()
	if len(out) == 0 {
		return nil, errs.New(errs.KindValidation, "empty_hl7_batch", "no HL7v2 MSH messages found in batch file")
	}
	return out, nil
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func splitJSONArray(data []byte) ([][]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errs.New(errs.KindValidation, "invalid_json_array", "json_array batch requires a top-level JSON array")
	}
	var rawElems []json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&rawElems); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "invalid_json_array", "decode json_array batch", err)
	}
	out := make([][]byte, 0, len(rawElems))
	for _, el := range rawElems {
		cp := make([]byte, len(el))
		copy(cp, el)
		out = append(out, cp)
	}
	return out, nil
}
