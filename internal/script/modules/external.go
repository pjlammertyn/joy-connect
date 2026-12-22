// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	smtp "github.com/emersion/go-smtp"
	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

func (r *Registry) installHTTPModules(L *lua.LState, env *lua.LTable, cc CallContext, budget *CallBudget) {
	doProfileRequest := func(profileName, capName, method, relPath string, headers map[string]string, body []byte) (*httpx.Response, error) {
		if r.deps.Connections == nil {
			return nil, fmt.Errorf("connections store not configured")
		}
		if err := budget.Reserve(r.deps.Clock); err != nil {
			return nil, err
		}
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, profileName, capName)
		if err != nil {
			return nil, err
		}
		client, baseURL, err := r.buildHTTPClient(cc.Context, prof)
		if err != nil {
			return nil, err
		}
		targetURL := joinBaseURL(baseURL, relPath)
		return client.Do(cc.Context, method, targetURL, headers, body)
	}

	httpMod := L.NewTable()
	httpMod.RawSetString("request", L.NewFunction(func(L *lua.LState) int {
		profName := L.CheckString(1)
		opts := L.CheckTable(2)
		method := strings.ToUpper(tableString(opts, "method", http.MethodGet))
		path := tableString(opts, "path", "")
		body := []byte(tableString(opts, "body", ""))
		headers := tableStringMap(opts.RawGetString("headers"))
		resp, err := doProfileRequest(profName, "request", method, path, headers, body)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(httpResponseToLua(L, resp))
		return 1
	}))
	env.RawSetString("http", httpMod)

	soapMod := L.NewTable()
	soapMod.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		profName := L.CheckString(1)
		action := L.CheckString(2)
		payloadXML := L.CheckString(3)
		envXML := fmt.Sprintf(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>`, payloadXML)
		headers := map[string]string{
			"Content-Type": "text/xml; charset=utf-8",
			"SOAPAction":   fmt.Sprintf("%q", action),
		}
		resp, err := doProfileRequest(profName, "call", http.MethodPost, "", headers, []byte(envXML))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		out := httpResponseToLua(L, resp)
		if fault := extractSOAPFault(resp.Body); fault != "" {
			out.RawSetString("fault", lua.LString(fault))
		}
		L.Push(out)
		return 1
	}))
	env.RawSetString("soap", soapMod)

	gqlMod := L.NewTable()
	gqlMod.RawSetString("query", L.NewFunction(func(L *lua.LState) int {
		profName := L.CheckString(1)
		queryStr := L.CheckString(2)
		var vars any
		if L.GetTop() >= 3 && L.Get(3) != lua.LNil {
			vars = luaToGo(L, L.Get(3), 0)
		}
		payload, _ := json.Marshal(map[string]any{
			"query":     queryStr,
			"variables": vars,
		})
		headers := map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
		}
		resp, err := doProfileRequest(profName, "call", http.MethodPost, "", headers, payload)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		var parsed map[string]any
		_ = json.Unmarshal(resp.Body, &parsed)
		out := httpResponseToLua(L, resp)
		if parsed != nil {
			out.RawSetString("json", goToLua(L, parsed))
		}
		L.Push(out)
		return 1
	}))
	env.RawSetString("graphql", gqlMod)
}

func (r *Registry) installMailModule(L *lua.LState, env *lua.LTable, cc CallContext, budget *CallBudget) {
	mod := L.NewTable()
	mod.RawSetString("send", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Connections == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("connections store not configured"))
			return 2
		}
		if err := budget.Reserve(r.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		profName := L.CheckString(1)
		msgTbl := L.CheckTable(2)
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, profName, "send")
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if prof.Kind != connections.KindSMTP {
			L.Push(lua.LNil)
			L.Push(lua.LString("profile is not smtp"))
			return 2
		}
		toList := tableStringSlice(msgTbl.RawGetString("to"))
		if len(toList) == 0 {
			L.Push(lua.LNil)
			L.Push(lua.LString("mail.send requires non-empty 'to' recipient list"))
			return 2
		}
		if err := validateRecipientDomains(prof, toList); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		from := tableString(msgTbl, "from", "")
		if from == "" {
			from, _ = prof.Config["from"].(string)
		}
		subject := tableString(msgTbl, "subject", "")
		body := tableString(msgTbl, "body", "")

		if err := r.sendSMTP(cc.Context, prof, from, toList, subject, body); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LTrue)
		return 1
	}))
	env.RawSetString("mail", mod)
}

func (r *Registry) installFileModule(L *lua.LState, env *lua.LTable, cc CallContext, budget *CallBudget) {
	resolvePath := func(prof connections.Profile, rel string) (string, error) {
		baseDir, _ := prof.Config["base_dir"].(string)
		if strings.TrimSpace(baseDir) == "" {
			return "", fmt.Errorf("file profile missing base_dir")
		}
		for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
			if part == ".." {
				return "", fmt.Errorf("path escapes base_dir")
			}
		}
		absBase, err := filepath.Abs(baseDir)
		if err != nil {
			return "", err
		}
		target := filepath.Join(absBase, filepath.Clean(rel))
		relCheck, err := filepath.Rel(absBase, target)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			return "", fmt.Errorf("path escapes base_dir")
		}
		return target, nil
	}

	mod := L.NewTable()
	mod.RawSetString("read", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Connections == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("connections store not configured"))
			return 2
		}
		if err := budget.Reserve(r.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, L.CheckString(1), "read")
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		target, err := resolvePath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(raw))
		return 1
	}))

	mod.RawSetString("write", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Connections == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("connections store not configured"))
			return 2
		}
		if err := budget.Reserve(r.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, L.CheckString(1), "write")
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		target, err := resolvePath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if err := os.WriteFile(target, []byte(L.CheckString(3)), 0o600); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LTrue)
		return 1
	}))

	mod.RawSetString("delete", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Connections == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("connections store not configured"))
			return 2
		}
		if err := budget.Reserve(r.deps.Clock); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		prof, err := r.deps.Connections.Authorize(cc.Context, cc.FlowID, L.CheckString(1), "delete")
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		target, err := resolvePath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if err := os.Remove(target); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LTrue)
		return 1
	}))
	env.RawSetString("file", mod)
}

func (r *Registry) buildHTTPClient(ctx context.Context, prof connections.Profile) (*httpx.Client, string, error) {
	baseURL, _ := prof.Config["base_url"].(string)
	var allowedHosts []string
	if ah, ok := prof.Config["allowed_hosts"].([]any); ok {
		for _, item := range ah {
			if s, ok := item.(string); ok {
				allowedHosts = append(allowedHosts, s)
			}
		}
	}
	allowPrivate, _ := prof.Config["internal"].(bool)

	authCfg := httpx.AuthConfig{Clock: r.deps.Clock}
	if authRaw, ok := prof.Config["auth"].(map[string]any); ok {
		t, _ := authRaw["type"].(string)
		authCfg.Type = httpx.AuthType(t)
		authCfg.Username, _ = authRaw["username"].(string)
		authCfg.Name, _ = authRaw["name"].(string)
		authCfg.In, _ = authRaw["in"].(string)
		authCfg.TokenURL, _ = authRaw["token_url"].(string)
		authCfg.ClientID, _ = authRaw["client_id"].(string)
		authCfg.Scope, _ = authRaw["scope"].(string)
		authCfg.Audience, _ = authRaw["audience"].(string)
		if ref, _ := authRaw["password_ref"].(string); ref != "" {
			if v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref)); err == nil {
				authCfg.Password = v
			}
		}
		if ref, _ := authRaw["token_ref"].(string); ref != "" {
			if v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref)); err == nil {
				authCfg.Token = v
			}
		}
		if ref, _ := authRaw["client_secret_ref"].(string); ref != "" {
			if v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref)); err == nil {
				authCfg.ClientSecret = v
			}
		}
	}

	c := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{
			BaseURL:      baseURL,
			AllowedHosts: allowedHosts,
			AllowPrivate: allowPrivate,
		},
		Auth:      authCfg,
		Transport: r.deps.HTTPTransport,
		Clock:     r.deps.Clock,
	})
	return c, baseURL, nil
}

func (r *Registry) sendSMTP(ctx context.Context, prof connections.Profile, from string, to []string, subject, body string) error {
	host, _ := prof.Config["host"].(string)
	port := 587
	if p, ok := prof.Config["port"].(float64); ok && p > 0 {
		port = int(p)
	}
	addr := fmt.Sprintf("%s:%d", host, port)

	var (
		c   *smtp.Client
		err error
	)
	sec, _ := prof.Config["security"].(string)
	if r.deps.SMTPDialer != nil {
		conn, derr := r.deps.SMTPDialer(ctx, addr)
		if derr != nil {
			return derr
		}
		c = smtp.NewClient(conn)
	} else if sec == "starttls" {
		c, err = smtp.DialStartTLS(addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
	} else if sec == "implicit" {
		c, err = smtp.DialTLS(addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
	} else {
		c, err = smtp.Dial(addr)
		if err != nil {
			return err
		}
	}
	defer func() { _ = c.Close() }()

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		from, strings.Join(to, ", "), subject, body)

	return c.SendMail(from, to, &msg)
}

func validateRecipientDomains(prof connections.Profile, to []string) error {
	allowedRaw, ok := prof.Config["allowed_recipient_domains"].([]any)
	if !ok || len(allowedRaw) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(allowedRaw))
	for _, item := range allowedRaw {
		if s, ok := item.(string); ok {
			allowed[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
		}
	}
	for _, rcpt := range to {
		at := strings.LastIndexByte(rcpt, '@')
		if at < 0 || at+1 >= len(rcpt) {
			return fmt.Errorf("invalid recipient email %q", rcpt)
		}
		dom := strings.ToLower(strings.TrimSpace(rcpt[at+1:]))
		if _, ok := allowed[dom]; !ok {
			return fmt.Errorf("recipient domain %q not allowed by smtp profile", dom)
		}
	}
	return nil
}

func joinBaseURL(baseURL, rel string) string {
	if rel == "" {
		return baseURL
	}
	if strings.HasPrefix(rel, "http://") || strings.HasPrefix(rel, "https://") {
		return rel
	}
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(rel, "/")
}

func ensureSecretPrefix(ref string) string {
	if strings.HasPrefix(ref, "secret:") || strings.HasPrefix(ref, "${secret:") {
		return ref
	}
	return "secret:" + ref
}

func httpResponseToLua(L *lua.LState, resp *httpx.Response) *lua.LTable {
	t := L.NewTable()
	t.RawSetString("status", lua.LNumber(resp.StatusCode))
	t.RawSetString("body", lua.LString(resp.Body))
	t.RawSetString("headers", goToLua(L, resp.RedactedHeaders))
	t.RawSetString("ok", lua.LBool(resp.StatusCode >= 200 && resp.StatusCode < 300))
	return t
}

func tableString(t *lua.LTable, key, def string) string {
	v := t.RawGetString(key)
	if s, ok := v.(lua.LString); ok {
		return string(s)
	}
	return def
}

func tableStringMap(v lua.LValue) map[string]string {
	tbl, ok := v.(*lua.LTable)
	if !ok {
		return nil
	}
	out := make(map[string]string)
	tbl.ForEach(func(k, val lua.LValue) {
		out[k.String()] = val.String()
	})
	return out
}

func tableStringSlice(v lua.LValue) []string {
	if s, ok := v.(lua.LString); ok && string(s) != "" {
		return []string{string(s)}
	}
	tbl, ok := v.(*lua.LTable)
	if !ok {
		return nil
	}
	out := make([]string, 0, tbl.MaxN())
	for i := 1; i <= tbl.MaxN(); i++ {
		if s, ok := tbl.RawGetInt(i).(lua.LString); ok {
			out = append(out, string(s))
		}
	}
	return out
}

func extractSOAPFault(body []byte) string {
	var env struct {
		Body struct {
			Fault struct {
				FaultString string `xml:"faultstring"`
				Reason      string `xml:"Reason>Text"`
			} `xml:"Fault"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return ""
	}
	if env.Body.Fault.FaultString != "" {
		return env.Body.Fault.FaultString
	}
	return env.Body.Fault.Reason
}
