// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// EvaluatePath evaluates a read-only FHIRPath subset expression against d.
// Supported constructs: dot navigation (`Patient.name.family`), integer index (`name[0]`),
// `.where(field='val')`, `.ofType(ResourceType)`, `.first()`, `.last()`, `.count()`, `.exists()`, `.empty()`.
func EvaluatePath(d *Document, expr string) ([]any, error) {
	if d == nil {
		return nil, fmt.Errorf("fhirpath: nil document")
	}
	raw, err := d.Serialize()
	if err != nil {
		return nil, err
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}

	steps := splitPathSteps(strings.TrimSpace(expr))
	if len(steps) == 0 {
		return []any{root}, nil
	}

	// Optional leading ResourceType qualifier (e.g., Patient.name -> name if root.resourceType == "Patient")
	cur := []any{root}
	if rootMap, ok := root.(map[string]any); ok {
		if rt, _ := rootMap["resourceType"].(string); rt != "" && steps[0] == rt {
			steps = steps[1:]
		}
	}

	for _, step := range steps {
		var next []any
		switch {
		case step == "first()":
			if len(cur) > 0 {
				next = []any{cur[0]}
			}
		case step == "last()":
			if len(cur) > 0 {
				next = []any{cur[len(cur)-1]}
			}
		case step == "count()":
			next = []any{float64(len(cur))}
		case step == "exists()":
			next = []any{len(cur) > 0}
		case step == "empty()":
			next = []any{len(cur) == 0}
		case strings.HasPrefix(step, "ofType(") && strings.HasSuffix(step, ")"):
			want := strings.TrimSpace(step[len("ofType(") : len(step)-1])
			for _, item := range cur {
				if m, ok := item.(map[string]any); ok {
					if rt, _ := m["resourceType"].(string); rt == want {
						next = append(next, m)
					}
				}
			}
		case strings.HasPrefix(step, "where(") && strings.HasSuffix(step, ")"):
			pred := step[len("where(") : len(step)-1]
			filtered, ferr := applyWhereFilter(cur, pred)
			if ferr != nil {
				return nil, ferr
			}
			next = filtered
		default:
			field, idx, hasIdx, perr := parseStepIndex(step)
			if perr != nil {
				return nil, perr
			}
			for _, item := range cur {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				val, exists := m[field]
				if !exists || val == nil {
					continue
				}
				if arr, isArr := val.([]any); isArr {
					if hasIdx {
						if idx >= 0 && idx < len(arr) {
							next = append(next, arr[idx])
						}
					} else {
						next = append(next, arr...)
					}
				} else if !hasIdx || idx == 0 {
					next = append(next, val)
				}
			}
		}
		cur = next
	}
	return cur, nil
}

func splitPathSteps(expr string) []string {
	if expr == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	depth := 0
	inQuote := false
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if ch == '\'' {
			inQuote = !inQuote
		} else if !inQuote {
			if ch == '(' || ch == '[' {
				depth++
			} else if ch == ')' || ch == ']' {
				if depth > 0 {
					depth--
				}
			} else if ch == '.' && depth == 0 {
				if cur.Len() > 0 {
					out = append(out, cur.String())
					cur.Reset()
				}
				continue
			}
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func parseStepIndex(step string) (string, int, bool, error) {
	lb := strings.IndexByte(step, '[')
	if lb < 0 {
		return step, 0, false, nil
	}
	if !strings.HasSuffix(step, "]") {
		return "", 0, false, fmt.Errorf("fhirpath: malformed index in %q", step)
	}
	idx, err := strconv.Atoi(step[lb+1 : len(step)-1])
	if err != nil {
		return "", 0, false, fmt.Errorf("fhirpath: non-integer index in %q", step)
	}
	return step[:lb], idx, true, nil
}

func applyWhereFilter(items []any, pred string) ([]any, error) {
	eqIdx := strings.IndexByte(pred, '=')
	if eqIdx <= 0 {
		return nil, fmt.Errorf("fhirpath: unsupported where predicate %q", pred)
	}
	key := strings.TrimSpace(pred[:eqIdx])
	wantRaw := strings.TrimSpace(pred[eqIdx+1:])
	want := strings.Trim(wantRaw, `"'`)

	var out []any
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fmt.Sprint(m[key]) == want {
			out = append(out, item)
		}
	}
	return out, nil
}
