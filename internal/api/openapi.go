// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

var pathParamPattern = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)

// OpenAPIInfo provides top-level metadata for the generated OpenAPI 3.1 document.
type OpenAPIInfo struct {
	Title       string
	Version     string
	Description string
}

type schemaCollector struct {
	schemas map[string]map[string]any
	names   map[reflect.Type]string
	used    map[string]reflect.Type
}

func newSchemaCollector() *schemaCollector {
	c := &schemaCollector{
		schemas: make(map[string]map[string]any),
		names:   make(map[reflect.Type]string),
		used:    make(map[string]reflect.Type),
	}
	c.schemaForType(reflect.TypeOf(errs.Problem{}))
	return c
}

// GenerateOpenAPI produces a deterministic OpenAPI 3.1.0 JSON document from the route registry (api.md §12).
func GenerateOpenAPI(reg *Registry, info OpenAPIInfo) ([]byte, error) {
	if err := reg.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(info.Title) == "" {
		info.Title = "Joy Connect API"
	}
	if strings.TrimSpace(info.Version) == "" {
		info.Version = "0.1.0"
	}

	collector := newSchemaCollector()
	paths := make(map[string]map[string]any)

	routes := reg.Routes()
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Pattern == routes[j].Pattern {
			return routes[i].Method < routes[j].Method
		}
		return routes[i].Pattern < routes[j].Pattern
	})

	for _, rt := range routes {
		pathItem, ok := paths[rt.Pattern]
		if !ok {
			pathItem = make(map[string]any)
			paths[rt.Pattern] = pathItem
		}

		op := map[string]any{
			"operationId": rt.ID,
		}
		if rt.Summary != "" {
			op["summary"] = rt.Summary
		}
		if rt.Description != "" {
			op["description"] = rt.Description
		}
		if len(rt.Tags) > 0 {
			op["tags"] = rt.Tags
		}

		params := extractParameters(rt)
		if len(params) > 0 {
			op["parameters"] = params
		}

		if rt.Request != nil {
			op["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": collector.schemaForType(rt.Request),
					},
				},
			}
		}

		responses := make(map[string]any)
		for code, typ := range rt.Responses {
			respObj := map[string]any{
				"description": http.StatusText(code),
			}
			if typ != nil {
				respObj["content"] = map[string]any{
					"application/json": map[string]any{
						"schema": collector.schemaForType(typ),
					},
				}
			}
			responses[strconv.Itoa(code)] = respObj
		}
		if len(responses) == 0 {
			defaultStatus := "200"
			if rt.Async {
				defaultStatus = "202"
			}
			responses[defaultStatus] = map[string]any{"description": http.StatusText(mustAtoi(defaultStatus))}
		}
		responses["default"] = map[string]any{
			"description": "RFC 9457 error response",
			"content": map[string]any{
				"application/problem+json": map[string]any{
					"schema": map[string]any{"$ref": "#/components/schemas/Problem"},
				},
			},
		}
		op["responses"] = responses

		if rt.Public {
			op["security"] = []any{}
		} else {
			op["x-permission"] = string(rt.Permission)
			op["security"] = []map[string][]string{
				{"cookieAuth": {}},
				{"bearerAuth": {}},
			}
		}

		pathItem[strings.ToLower(rt.Method)] = op
	}

	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       info.Title,
			"version":     info.Version,
			"description": info.Description,
		},
		"paths": paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"cookieAuth": map[string]any{
					"type": "apiKey",
					"in":   "cookie",
					"name": auth.SessionCookieName,
				},
				"bearerAuth": map[string]any{
					"type":   "http",
					"scheme": "bearer",
				},
			},
			"schemas": collector.schemas,
		},
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "openapi_marshal_failed", "marshal OpenAPI document", err)
	}
	return out, nil
}

// ValidateOpenAPI performs structural self-checks on a generated OpenAPI 3.1 document.
func ValidateOpenAPI(docJSON []byte) error {
	var root map[string]any
	if err := json.Unmarshal(docJSON, &root); err != nil {
		return fmt.Errorf("parse OpenAPI JSON: %w", err)
	}
	if root["openapi"] != "3.1.0" {
		return fmt.Errorf("unexpected openapi version %v", root["openapi"])
	}
	info, _ := root["info"].(map[string]any)
	if info == nil || info["title"] == "" || info["version"] == "" {
		return fmt.Errorf("openapi info.title and info.version are required")
	}
	paths, _ := root["paths"].(map[string]any)
	if len(paths) == 0 {
		return fmt.Errorf("openapi paths must not be empty")
	}
	comp, _ := root["components"].(map[string]any)
	schemas, _ := comp["schemas"].(map[string]any)

	seenOps := make(map[string]struct{})
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			return fmt.Errorf("path %q item is not an object", path)
		}
		for method, rawOp := range item {
			op, ok := rawOp.(map[string]any)
			if !ok {
				return fmt.Errorf("%s %s is not an operation object", method, path)
			}
			opID, _ := op["operationId"].(string)
			if opID == "" {
				return fmt.Errorf("%s %s missing operationId", method, path)
			}
			if _, dup := seenOps[opID]; dup {
				return fmt.Errorf("duplicate operationId %q", opID)
			}
			seenOps[opID] = struct{}{}
			if resps, _ := op["responses"].(map[string]any); len(resps) == 0 {
				return fmt.Errorf("%s %s missing responses", method, path)
			}
		}
	}

	return checkAllRefsResolve(root, schemas)
}

func checkAllRefsResolve(node any, schemas map[string]any) error {
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			const prefix = "#/components/schemas/"
			if !strings.HasPrefix(ref, prefix) {
				return fmt.Errorf("unsupported schema $ref %q", ref)
			}
			target := strings.TrimPrefix(ref, prefix)
			if _, exists := schemas[target]; !exists {
				return fmt.Errorf("unresolved schema $ref %q", ref)
			}
		}
		for _, child := range v {
			if err := checkAllRefsResolve(child, schemas); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := checkAllRefsResolve(child, schemas); err != nil {
				return err
			}
		}
	}
	return nil
}

func extractParameters(rt Route) []map[string]any {
	var params []map[string]any
	matches := pathParamPattern.FindAllStringSubmatch(rt.Pattern, -1)
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		name := m[1]
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		params = append(params, map[string]any{
			"name":     name,
			"in":       "path",
			"required": true,
			"schema":   map[string]any{"type": "string"},
		})
	}
	if rt.Versioned {
		params = append(params, map[string]any{
			"name":     "If-Match",
			"in":       "header",
			"required": true,
			"schema":   map[string]any{"type": "string"},
		})
	}
	if rt.Idempotent {
		params = append(params, map[string]any{
			"name":     "Idempotency-Key",
			"in":       "header",
			"required": false,
			"schema":   map[string]any{"type": "string", "maxLength": MaxIdempotencyKeyLen},
		})
	}
	return params
}

func (c *schemaCollector) schemaForType(t reflect.Type) map[string]any {
	if t == nil {
		return map[string]any{}
	}
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}

	if t == reflect.TypeOf(time.Time{}) {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if t == reflect.TypeOf(json.RawMessage{}) {
		return map[string]any{"type": "object"}
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
		return map[string]any{"type": "string", "format": "byte"}
	}

	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Slice, reflect.Array:
		return map[string]any{
			"type":  "array",
			"items": c.schemaForType(t.Elem()),
		}
	case reflect.Map:
		return map[string]any{
			"type":                 "object",
			"additionalProperties": c.schemaForType(t.Elem()),
		}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Struct:
		name := c.registerStruct(t)
		return map[string]any{"$ref": "#/components/schemas/" + name}
	default:
		return map[string]any{}
	}
}

func (c *schemaCollector) registerStruct(t reflect.Type) string {
	if existing, ok := c.names[t]; ok {
		return existing
	}
	name := t.Name()
	if name == "" {
		name = "AnonymousObject"
	}
	if prev, conflict := c.used[name]; conflict && prev != t {
		pkg := t.PkgPath()
		if idx := strings.LastIndex(pkg, "/"); idx >= 0 {
			pkg = pkg[idx+1:]
		}
		name = capitalize(pkg) + name
	}
	c.names[t] = name
	c.used[name] = t

	// Register placeholder before recursing to support self-referential types.
	obj := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
	}
	c.schemas[name] = obj

	props := make(map[string]any)
	var required []string

	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		jsonName, omitempty, skip := parseJSONTag(f)
		if skip {
			continue
		}
		props[jsonName] = c.schemaForType(f.Type)
		if !omitempty && f.Type.Kind() != reflect.Ptr && f.Type.Kind() != reflect.Slice && f.Type.Kind() != reflect.Map {
			required = append(required, jsonName)
		}
	}

	obj["properties"] = props
	if len(required) > 0 {
		obj["required"] = required
	}
	return name
}

func parseJSONTag(f reflect.StructField) (name string, omitempty bool, skip bool) {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, true
	}
	parts := strings.Split(tag, ",")
	if parts[0] != "" {
		name = parts[0]
	} else {
		name = f.Name
	}
	for _, opt := range parts[1:] {
		if opt == "omitempty" {
			omitempty = true
		}
	}
	return name, omitempty, false
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
