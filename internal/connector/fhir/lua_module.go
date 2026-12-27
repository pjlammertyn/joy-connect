// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

// LuaDeps configures dependencies for the grant-gated `fhir` Lua module.
type LuaDeps struct {
	Connections    *connections.Store
	SecretResolver func(ctx context.Context, name string) (string, error)
	HTTPTransport  http.RoundTripper
	Clock          clock.Clock
}

// NewLuaInstaller returns a modules.ExtraInstaller exposing grant-gated `fhir` operations to Lua scripts.
func NewLuaInstaller(deps LuaDeps) modules.ExtraInstaller {
	return func(L *lua.LState, env *lua.LTable, flowID string, budget *modules.CallBudget) {
		mod := L.NewTable()

		buildClient := func(ctx context.Context, profileName, capName string) (*httpx.Client, connections.Profile, error) {
			if deps.Connections == nil {
				return nil, connections.Profile{}, fmt.Errorf("connections store not configured")
			}
			if err := budget.Reserve(deps.Clock); err != nil {
				return nil, connections.Profile{}, err
			}
			prof, err := deps.Connections.Authorize(ctx, flowID, profileName, capName)
			if err != nil {
				return nil, connections.Profile{}, err
			}
			if prof.Kind != connections.KindFHIR {
				return nil, connections.Profile{}, fmt.Errorf("profile %q is not a fhir profile", profileName)
			}
			baseURL, _ := prof.Config["base_url"].(string)
			allowPrivate, _ := prof.Config["internal"].(bool)
			var allowedHosts []string
			if ah, ok := prof.Config["allowed_hosts"].([]any); ok {
				for _, item := range ah {
					if s, ok := item.(string); ok {
						allowedHosts = append(allowedHosts, s)
					}
				}
			}
			authCfg := httpx.AuthConfig{Clock: deps.Clock}
			if authRaw, ok := prof.Config["auth"].(map[string]any); ok {
				t, _ := authRaw["type"].(string)
				authCfg.Type = httpx.AuthType(t)
				authCfg.TokenURL, _ = authRaw["token_url"].(string)
				authCfg.ClientID, _ = authRaw["client_id"].(string)
				authCfg.Scope, _ = authRaw["scope"].(string)
				authCfg.KeyID, _ = authRaw["key_id"].(string)
				authCfg.Alg, _ = authRaw["alg"].(string)
				if ref, _ := authRaw["token_ref"].(string); ref != "" && deps.SecretResolver != nil {
					v, err := deps.SecretResolver(ctx, strings.TrimPrefix(ref, "secret:"))
					if err != nil {
						return nil, connections.Profile{}, fmt.Errorf("resolve secret %q: %w", ref, err)
					}
					authCfg.Token = v
				}
			}
			c := httpx.NewClient(httpx.ClientOptions{
				Egress:    httpx.EgressPolicy{BaseURL: baseURL, AllowedHosts: allowedHosts, AllowPrivate: allowPrivate},
				Auth:      authCfg,
				Transport: deps.HTTPTransport,
				Clock:     deps.Clock,
			})
			return c, prof, nil
		}

		mod.RawSetString("read", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			profName := L.CheckString(1)
			resType := L.CheckString(2)
			id := L.CheckString(3)
			c, prof, err := buildClient(ctx, profName, "read")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			base, _ := prof.Config["base_url"].(string)
			u := fmt.Sprintf("%s/%s/%s", strings.TrimRight(base, "/"), url.PathEscape(resType), url.PathEscape(id))
			resp, err := c.Do(ctx, http.MethodGet, u, map[string]string{"Accept": "application/fhir+json"}, nil)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			L.Push(lua.LString(resp.Body))
			return 1
		}))

		mod.RawSetString("create", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			profName := L.CheckString(1)
			rawJSON := L.CheckString(2)
			ifNoneExist := L.OptString(3, "")
			c, prof, err := buildClient(ctx, profName, "write")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			base, _ := prof.Config["base_url"].(string)
			ver, _ := prof.Config["version"].(string)
			sender := NewSender(c, SenderConfig{BaseURL: base, Version: fhirmodel.Version(ver)})
			res, err := sender.Send(ctx, []byte(rawJSON), ifNoneExist)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			t := L.NewTable()
			t.RawSetString("status", lua.LNumber(res.StatusCode))
			t.RawSetString("location", lua.LString(res.Location))
			t.RawSetString("body", lua.LString(res.Body))
			L.Push(t)
			return 1
		}))

		mod.RawSetString("validate", L.NewFunction(func(L *lua.LState) int {
			rawJSON := L.CheckString(1)
			ver := fhirmodel.Version(L.OptString(2, "R4"))
			doc, err := fhirmodel.Parse([]byte(rawJSON), fhirmodel.ParseOptions{Version: ver})
			if err != nil {
				L.Push(lua.LFalse)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			oo := doc.Validate()
			ooBytes, _ := json.Marshal(oo)
			L.Push(lua.LBool(oo.Valid))
			L.Push(lua.LString(ooBytes))
			return 2
		}))

		env.RawSetString("fhir", mod)
	}
}
