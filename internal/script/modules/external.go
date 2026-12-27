// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	smtp "github.com/emersion/go-smtp"
	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

func isAllowedHTTPProfileKind(k connections.Kind) bool {
	return k == connections.KindHTTP || k == connections.KindFHIR || k == connections.KindWSDL
}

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
		if !isAllowedHTTPProfileKind(prof.Kind) {
			return nil, fmt.Errorf("profile %q kind %q is not allowed for http/soap/graphql", profileName, prof.Kind)
		}
		baseURL, _ := prof.Config["base_url"].(string)
		targetURL, err := joinBaseURL(baseURL, relPath)
		if err != nil {
			return nil, err
		}
		client, _, err := r.buildHTTPClient(cc.Context, prof, targetURL)
		if err != nil {
			return nil, err
		}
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
		from := tableString(msgTbl, "from", "")
		if from == "" {
			from, _ = prof.Config["from"].(string)
		}
		subject := tableString(msgTbl, "subject", "")
		body := tableString(msgTbl, "body", "")
		if err := rejectHeaderInjection("from", from); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if err := rejectHeaderInjection("subject", subject); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		parsedTo := make([]string, 0, len(toList))
		for _, rcpt := range toList {
			if err := rejectHeaderInjection("to", rcpt); err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			addr, perr := mail.ParseAddress(strings.TrimSpace(rcpt))
			if perr != nil || !strings.Contains(addr.Address, "@") {
				L.Push(lua.LNil)
				L.Push(lua.LString(fmt.Sprintf("invalid recipient email %q", rcpt)))
				return 2
			}
			parsedTo = append(parsedTo, addr.Address)
		}
		parsedFrom := from
		if strings.TrimSpace(from) != "" {
			addr, perr := mail.ParseAddress(strings.TrimSpace(from))
			if perr != nil || !strings.Contains(addr.Address, "@") {
				L.Push(lua.LNil)
				L.Push(lua.LString(fmt.Sprintf("invalid from email %q", from)))
				return 2
			}
			parsedFrom = addr.Address
		}
		if err := validateRecipientDomains(prof, parsedTo); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}

		if err := r.sendSMTP(cc.Context, prof, parsedFrom, parsedTo, subject, body); err != nil {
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
	openRootAndPath := func(prof connections.Profile, rel string) (*os.Root, string, error) {
		if prof.Kind != connections.KindFile {
			return nil, "", fmt.Errorf("profile %q is not a file profile", prof.Name)
		}
		baseDir, _ := prof.Config["base_dir"].(string)
		if strings.TrimSpace(baseDir) == "" {
			return nil, "", fmt.Errorf("file profile missing base_dir")
		}
		if strings.ContainsRune(rel, 0) {
			return nil, "", fmt.Errorf("invalid path containing NUL byte")
		}
		slashRel := filepath.ToSlash(strings.TrimSpace(rel))
		if slashRel == "" || slashRel == "." || strings.HasPrefix(slashRel, "/") || filepath.IsAbs(rel) {
			return nil, "", fmt.Errorf("invalid relative file path %q", rel)
		}
		for _, part := range strings.Split(slashRel, "/") {
			if part == ".." {
				return nil, "", fmt.Errorf("path escapes base_dir")
			}
		}
		cleanSlash := path.Clean(slashRel)
		if cleanSlash == "." || cleanSlash == "" || cleanSlash == ".." || strings.HasPrefix(cleanSlash, "../") || strings.HasPrefix(cleanSlash, "/") {
			return nil, "", fmt.Errorf("path escapes base_dir")
		}
		absBase, err := filepath.Abs(baseDir)
		if err != nil {
			return nil, "", err
		}
		root, err := os.OpenRoot(absBase)
		if err != nil {
			return nil, "", err
		}
		return root, filepath.FromSlash(cleanSlash), nil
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
		root, relPath, err := openRootAndPath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = root.Close() }()
		f, err := root.Open(relPath)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = f.Close() }()
		raw, err := io.ReadAll(io.LimitReader(f, maxDecompressBytes+1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if int64(len(raw)) > maxDecompressBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("file exceeds maximum script read size"))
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
		root, relPath, err := openRootAndPath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = root.Close() }()
		if err := mkdirAllInRoot(root, path.Dir(filepath.ToSlash(relPath))); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		f, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		data := []byte(L.CheckString(3))
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(wErr.Error()))
			return 2
		}
		if cErr != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(cErr.Error()))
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
		root, relPath, err := openRootAndPath(prof, L.CheckString(2))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = root.Close() }()
		if err := root.Remove(relPath); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LTrue)
		return 1
	}))
	env.RawSetString("file", mod)
}

func mkdirAllInRoot(root *os.Root, dirSlash string) error {
	clean := path.Clean(dirSlash)
	if clean == "." || clean == "" || clean == "/" {
		return nil
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return fmt.Errorf("path escapes base_dir")
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(filepath.FromSlash(cur), 0o700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

func (r *Registry) buildHTTPClient(ctx context.Context, prof connections.Profile, targetURL string) (*httpx.Client, string, error) {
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
	if authRaw, ok := prof.Config["auth"].(map[string]any); ok && sameOriginURL(baseURL, targetURL) {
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
			v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref))
			if err != nil {
				return nil, "", fmt.Errorf("resolve password_ref: %w", err)
			}
			authCfg.Password = v
		}
		if ref, _ := authRaw["token_ref"].(string); ref != "" {
			v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref))
			if err != nil {
				return nil, "", fmt.Errorf("resolve token_ref: %w", err)
			}
			authCfg.Token = v
		}
		if ref, _ := authRaw["client_secret_ref"].(string); ref != "" {
			v, err := r.resolveSecretRef(ctx, ensureSecretPrefix(ref))
			if err != nil {
				return nil, "", fmt.Errorf("resolve client_secret_ref: %w", err)
			}
			authCfg.ClientSecret = v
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
	if err := rejectHeaderInjection("from", from); err != nil {
		return err
	}
	if err := rejectHeaderInjection("subject", subject); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := rejectHeaderInjection("to", rcpt); err != nil {
			return err
		}
	}

	host, _ := prof.Config["host"].(string)
	port := 587
	if p, ok := prof.Config["port"].(float64); ok && p > 0 {
		port = int(p)
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	sec, _ := prof.Config["security"].(string)
	sec = strings.ToLower(strings.TrimSpace(sec))
	if sec == "" {
		sec = "starttls"
	}

	var (
		c   *smtp.Client
		err error
	)
	if r.deps.SMTPDialer != nil {
		conn, derr := r.deps.SMTPDialer(ctx, addr)
		if derr != nil {
			return derr
		}
		c = smtp.NewClient(conn)
	} else {
		dialer := &net.Dialer{}
		conn, derr := dialer.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return derr
		}
		switch sec {
		case "starttls":
			c, err = smtp.NewClientStartTLS(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err != nil {
				_ = conn.Close()
				return err
			}
		case "implicit", "tls":
			tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err = tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return err
			}
			c = smtp.NewClient(tlsConn)
		case "none", "plain", "plaintext":
			c = smtp.NewClient(conn)
		default:
			_ = conn.Close()
			return fmt.Errorf("unsupported smtp security mode %q", sec)
		}
	}
	defer func() { _ = c.Close() }()

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		from, strings.Join(to, ", "), subject, body)

	return c.SendMail(from, to, &msg)
}

func rejectHeaderInjection(field, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("invalid %s header value: control characters not allowed", field)
	}
	return nil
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
		if err := rejectHeaderInjection("to", rcpt); err != nil {
			return err
		}
		addr, err := mail.ParseAddress(strings.TrimSpace(rcpt))
		if err != nil {
			return fmt.Errorf("invalid recipient email %q", rcpt)
		}
		at := strings.LastIndexByte(addr.Address, '@')
		if at < 0 || at+1 >= len(addr.Address) {
			return fmt.Errorf("invalid recipient email %q", rcpt)
		}
		dom := strings.ToLower(strings.TrimSpace(addr.Address[at+1:]))
		if _, ok := allowed[dom]; !ok {
			return fmt.Errorf("recipient domain %q not allowed by smtp profile", dom)
		}
	}
	return nil
}

func normalizedOrigin(u *url.URL) (string, string) {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme, net.JoinHostPort(host, port)
	}
	return scheme, host
}

func sameOriginURL(baseURL, targetURL string) bool {
	bu, err := url.Parse(baseURL)
	if err != nil || bu.Scheme == "" || bu.Host == "" {
		return false
	}
	tu, err := url.Parse(targetURL)
	if err != nil || tu.Scheme == "" || tu.Host == "" {
		return false
	}
	bs, bh := normalizedOrigin(bu)
	ts, th := normalizedOrigin(tu)
	return bs == ts && bh == th
}

func joinBaseURL(baseURL, rel string) (string, error) {
	bu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || bu.Scheme == "" || bu.Host == "" {
		return "", fmt.Errorf("invalid profile base_url %q", baseURL)
	}
	bs, bh := normalizedOrigin(bu)
	if rel == "" {
		return bu.String(), nil
	}
	trimmedRel := strings.TrimSpace(rel)
	if strings.HasPrefix(trimmedRel, "//") {
		trimmedRel = bu.Scheme + ":" + trimmedRel
	}
	if strings.Contains(trimmedRel, "://") || strings.HasPrefix(strings.ToLower(trimmedRel), "http:") || strings.HasPrefix(strings.ToLower(trimmedRel), "https:") {
		tu, err := url.Parse(trimmedRel)
		if err != nil || tu.Scheme == "" || tu.Host == "" {
			return "", fmt.Errorf("invalid request URL %q", rel)
		}
		ts, th := normalizedOrigin(tu)
		if bs == "https" && ts == "http" {
			return "", fmt.Errorf("scheme downgrade from https to http is forbidden")
		}
		if ts != bs || th != bh {
			return "", fmt.Errorf("request URL origin %s://%s does not match profile base_url origin %s://%s", ts, th, bs, bh)
		}
		return tu.String(), nil
	}
	joined := strings.TrimRight(bu.String(), "/") + "/" + strings.TrimLeft(trimmedRel, "/")
	tu, err := url.Parse(joined)
	if err != nil {
		return "", fmt.Errorf("invalid request URL %q", rel)
	}
	ts, th := normalizedOrigin(tu)
	if bs == "https" && ts == "http" {
		return "", fmt.Errorf("scheme downgrade from https to http is forbidden")
	}
	if ts != bs || th != bh {
		return "", fmt.Errorf("request URL origin %s://%s does not match profile base_url origin %s://%s", ts, th, bs, bh)
	}
	return tu.String(), nil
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
