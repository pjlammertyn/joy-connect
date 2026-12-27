// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	jose "github.com/go-jose/go-jose/v4"
	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

const (
	maxDecompressBytes = 16 << 20
	maxDeepCopyDepth   = 64
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func installCSVModule(L *lua.LState, base *lua.LTable) {
	installCSVModuleWithLimits(L, base, script.DefaultLimits())
}

func installCSVModuleWithLimits(L *lua.LState, base *lua.LTable, lim script.Limits) {
	mod := L.NewTable()
	mod.RawSetString("parse", L.NewFunction(func(L *lua.LState) int {
		src := L.CheckString(1)
		if len(src) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: csv.parse input > %d bytes", lim.MaxStringBytes)
			return 0
		}
		delim := ','
		hasHeader := false
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			opts := L.CheckTable(2)
			if dv := opts.RawGetString("delimiter"); dv.Type() == lua.LTString && len(dv.String()) > 0 {
				delim = rune(dv.String()[0])
			}
			hasHeader = lua.LVAsBool(opts.RawGetString("header"))
		}
		r := csv.NewReader(strings.NewReader(src))
		r.Comma = delim
		var records [][]string
		totalCells := 0
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			totalCells += len(row)
			if len(records) >= lim.MaxTableElements || totalCells > lim.MaxTableElements {
				L.RaiseError("limit exceeded: csv.parse > %d elements", lim.MaxTableElements)
				return 0
			}
			records = append(records, row)
		}
		out := L.NewTable()
		if hasHeader && len(records) > 0 {
			hdr := records[0]
			for idx, row := range records[1:] {
				rowTbl := L.NewTable()
				for colIdx, name := range hdr {
					val := ""
					if colIdx < len(row) {
						val = row[colIdx]
					}
					rowTbl.RawSetString(name, lua.LString(val))
				}
				out.RawSetInt(idx+1, rowTbl)
			}
		} else {
			for idx, row := range records {
				rowTbl := L.NewTable()
				for colIdx, cell := range row {
					rowTbl.RawSetInt(colIdx+1, lua.LString(cell))
				}
				out.RawSetInt(idx+1, rowTbl)
			}
		}
		L.Push(out)
		return 1
	}))

	mod.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		tbl := L.CheckTable(1)
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		n := tbl.MaxN()
		for i := 1; i <= n; i++ {
			rowTbl, ok := tbl.RawGetInt(i).(*lua.LTable)
			if !ok {
				continue
			}
			cols := make([]string, 0, rowTbl.MaxN())
			for j := 1; j <= rowTbl.MaxN(); j++ {
				cols = append(cols, rowTbl.RawGetInt(j).String())
			}
			if err := w.Write(cols); err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(buf.String()))
		return 1
	}))
	base.RawSetString("csv", mod)
}

func installTextModule(L *lua.LState, base *lua.LTable) {
	installTextModuleWithLimits(L, base, script.DefaultLimits())
}

func installTextModuleWithLimits(L *lua.LState, base *lua.LTable, lim script.Limits) {
	mod := L.NewTable()
	mod.RawSetString("trim", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(strings.TrimSpace(L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("split", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		sep := L.CheckString(2)
		if len(s) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: text.split input > %d bytes", lim.MaxStringBytes)
			return 0
		}
		parts := strings.SplitN(s, sep, lim.MaxTableElements+1)
		if len(parts) > lim.MaxTableElements {
			L.RaiseError("limit exceeded: text.split > %d elements", lim.MaxTableElements)
			return 0
		}
		t := L.NewTable()
		for i, p := range parts {
			t.RawSetInt(i+1, lua.LString(p))
		}
		L.Push(t)
		return 1
	}))
	mod.RawSetString("replace", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		oldStr := L.CheckString(2)
		newStr := L.CheckString(3)
		if len(s) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: text.replace input > %d bytes", lim.MaxStringBytes)
			return 0
		}
		if len(newStr) > len(oldStr) {
			var n int64
			if oldStr == "" {
				n = int64(len([]rune(s)) + 1)
			} else {
				n = int64(strings.Count(s, oldStr))
			}
			est := int64(len(s)) + n*int64(len(newStr)-len(oldStr))
			if est > int64(lim.MaxStringBytes) {
				L.RaiseError("limit exceeded: text.replace output > %d bytes", lim.MaxStringBytes)
				return 0
			}
		}
		out := strings.ReplaceAll(s, oldStr, newStr)
		if len(out) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: text.replace output > %d bytes", lim.MaxStringBytes)
			return 0
		}
		L.Push(lua.LString(out))
		return 1
	}))
	mod.RawSetString("truncate", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		maxLen := L.CheckInt(2)
		if maxLen < 0 {
			maxLen = 0
		}
		runes := []rune(s)
		if len(runes) > maxLen {
			s = string(runes[:maxLen])
		}
		L.Push(lua.LString(s))
		return 1
	}))
	mod.RawSetString("slug", L.NewFunction(func(L *lua.LState) int {
		var b strings.Builder
		lastDash := true
		for _, r := range strings.ToLower(L.CheckString(1)) {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b.WriteRune(r)
				lastDash = false
			} else if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
		L.Push(lua.LString(strings.TrimSuffix(b.String(), "-")))
		return 1
	}))
	base.RawSetString("text", mod)
}

func installValidateModule(L *lua.LState, base *lua.LTable) {
	mod := L.NewTable()
	mod.RawSetString("not_empty", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(strings.TrimSpace(L.CheckString(1)) != ""))
		return 1
	}))
	mod.RawSetString("email", L.NewFunction(func(L *lua.LState) int {
		_, err := mail.ParseAddress(strings.TrimSpace(L.CheckString(1)))
		L.Push(lua.LBool(err == nil && strings.Contains(L.CheckString(1), "@")))
		return 1
	}))
	mod.RawSetString("uuid", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(uuidRegex.MatchString(L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("url", L.NewFunction(func(L *lua.LState) int {
		u, err := url.ParseRequestURI(L.CheckString(1))
		L.Push(lua.LBool(err == nil && u.Scheme != "" && u.Host != ""))
		return 1
	}))
	mod.RawSetString("luhn", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		if len(s) < 2 {
			L.Push(lua.LFalse)
			return 1
		}
		sum := 0
		alt := false
		for i := len(s) - 1; i >= 0; i-- {
			c := s[i]
			if c < '0' || c > '9' {
				L.Push(lua.LFalse)
				return 1
			}
			d := int(c - '0')
			if alt {
				d *= 2
				if d > 9 {
					d -= 9
				}
			}
			sum += d
			alt = !alt
		}
		L.Push(lua.LBool(sum%10 == 0))
		return 1
	}))
	base.RawSetString("validate", mod)
}

func installUtilModule(L *lua.LState, base *lua.LTable) {
	mod := L.NewTable()
	var deepCopy func(L *lua.LState, v lua.LValue, seen map[*lua.LTable]bool, depth int) lua.LValue
	deepCopy = func(L *lua.LState, v lua.LValue, seen map[*lua.LTable]bool, depth int) lua.LValue {
		tbl, ok := v.(*lua.LTable)
		if !ok {
			return v
		}
		if depth >= maxDeepCopyDepth {
			L.RaiseError("limit exceeded: table nesting depth > %d", maxDeepCopyDepth)
			return lua.LNil
		}
		if seen[tbl] {
			L.RaiseError("cycle detected in table copy")
			return lua.LNil
		}
		seen[tbl] = true
		defer delete(seen, tbl)

		cp := L.NewTable()
		tbl.ForEach(func(k, val lua.LValue) {
			cp.RawSet(deepCopy(L, k, seen, depth+1), deepCopy(L, val, seen, depth+1))
		})
		return cp
	}
	mod.RawSetString("deep_copy", L.NewFunction(func(L *lua.LState) int {
		L.Push(deepCopy(L, L.Get(1), make(map[*lua.LTable]bool), 0))
		return 1
	}))
	mod.RawSetString("merge", L.NewFunction(func(L *lua.LState) int {
		dst := deepCopy(L, L.CheckTable(1), make(map[*lua.LTable]bool), 0).(*lua.LTable)
		src := L.CheckTable(2)
		src.ForEach(func(k, v lua.LValue) {
			dst.RawSet(deepCopy(L, k, make(map[*lua.LTable]bool), 0), deepCopy(L, v, make(map[*lua.LTable]bool), 0))
		})
		L.Push(dst)
		return 1
	}))
	mod.RawSetString("keys", L.NewFunction(func(L *lua.LState) int {
		t := L.CheckTable(1)
		out := L.NewTable()
		idx := 1
		t.ForEach(func(k, _ lua.LValue) {
			out.RawSetInt(idx, k)
			idx++
		})
		L.Push(out)
		return 1
	}))
	base.RawSetString("util", mod)
}

func installCompressModule(L *lua.LState, base *lua.LTable) {
	mod := L.NewTable()
	mod.RawSetString("gzip", L.NewFunction(func(L *lua.LState) int {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(L.CheckString(1)))
		if err := w.Close(); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(buf.String()))
		return 1
	}))
	mod.RawSetString("gunzip", L.NewFunction(func(L *lua.LState) int {
		r, err := gzip.NewReader(strings.NewReader(L.CheckString(1)))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = r.Close() }()
		out, err := io.ReadAll(io.LimitReader(r, maxDecompressBytes+1))
		if err != nil || int64(len(out)) > maxDecompressBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("gzip decompress failed or exceeded size limit"))
			return 2
		}
		L.Push(lua.LString(out))
		return 1
	}))
	mod.RawSetString("zlib_compress", L.NewFunction(func(L *lua.LState) int {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write([]byte(L.CheckString(1)))
		if err := w.Close(); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(buf.String()))
		return 1
	}))
	mod.RawSetString("zlib_decompress", L.NewFunction(func(L *lua.LState) int {
		r, err := zlib.NewReader(strings.NewReader(L.CheckString(1)))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = r.Close() }()
		out, err := io.ReadAll(io.LimitReader(r, maxDecompressBytes+1))
		if err != nil || int64(len(out)) > maxDecompressBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("zlib decompress failed or exceeded size limit"))
			return 2
		}
		L.Push(lua.LString(out))
		return 1
	}))
	base.RawSetString("compress", mod)
}

func installJWTModule(L *lua.LState, base *lua.LTable) {
	mod := L.NewTable()
	mod.RawSetString("sign_hs256", L.NewFunction(func(L *lua.LState) int {
		claims := luaToGo(L, L.CheckTable(1), 0)
		secret := L.CheckString(2)
		rawClaims, err := json.Marshal(claims)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(secret)}, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		obj, err := signer.Sign(rawClaims)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		compact, err := obj.CompactSerialize()
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(compact))
		return 1
	}))

	mod.RawSetString("verify_hs256", L.NewFunction(func(L *lua.LState) int {
		tokenStr := L.CheckString(1)
		secret := L.CheckString(2)
		tok, err := jose.ParseSigned(tokenStr, []jose.SignatureAlgorithm{jose.HS256})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		payload, err := tok.Verify([]byte(secret))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, m))
		return 1
	}))

	mod.RawSetString("hmac_sha256", L.NewFunction(func(L *lua.LState) int {
		mac := hmac.New(sha256.New, []byte(L.CheckString(2)))
		_, _ = mac.Write([]byte(L.CheckString(1)))
		L.Push(lua.LString(mac.Sum(nil)))
		return 1
	}))
	base.RawSetString("jwt", mod)
}

func installResultModules(L *lua.LState, base *lua.LTable) {
	resMod := L.NewTable()
	resMod.RawSetString("ok", L.NewFunction(func(L *lua.LState) int {
		t := L.NewTable()
		t.RawSetString("ok", lua.LTrue)
		t.RawSetString("value", L.Get(1))
		L.Push(t)
		return 1
	}))
	resMod.RawSetString("err", L.NewFunction(func(L *lua.LState) int {
		t := L.NewTable()
		t.RawSetString("ok", lua.LFalse)
		t.RawSetString("error", L.Get(1))
		L.Push(t)
		return 1
	}))
	base.RawSetString("result", resMod)

	errMod := L.NewTable()
	errMod.RawSetString("new", L.NewFunction(func(L *lua.LState) int {
		t := L.NewTable()
		t.RawSetString("code", lua.LString(L.CheckString(1)))
		t.RawSetString("message", lua.LString(L.OptString(2, "")))
		L.Push(t)
		return 1
	}))
	base.RawSetString("errors", errMod)
}

func (r *Registry) installBlobModule(L *lua.LState, env *lua.LTable, cc CallContext) {
	mod := L.NewTable()
	mod.RawSetString("parse_ref", L.NewFunction(func(L *lua.LState) int {
		ref, err := blob.ParseRef(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		t := L.NewTable()
		t.RawSetString("sha256", lua.LString(ref.Hex()))
		t.RawSetString("size", lua.LNumber(ref.Size))
		t.RawSetString("type", lua.LString(ref.Type))
		t.RawSetString("uri", lua.LString(ref.String()))
		L.Push(t)
		return 1
	}))
	mod.RawSetString("put", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Blobs == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob store not configured"))
			return 2
		}
		data := L.CheckString(1)
		mediaType := L.OptString(2, "application/octet-stream")
		ref, _, err := r.deps.Blobs.Put(cc.Context, strings.NewReader(data), blob.PutOptions{
			Type:  mediaType,
			TTL:   time.Hour,
			Owner: "lua:" + cc.FlowID,
		})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if cc.OnAttach != nil {
			cc.OnAttach(ref)
		}
		L.Push(lua.LString(ref.String()))
		return 1
	}))
	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		if r.deps.Blobs == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob store not configured"))
			return 2
		}
		ref, err := blob.ParseRef(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if r.deps.DB == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob access denied: db not configured to verify ownership"))
			return 2
		}
		if strings.TrimSpace(cc.FlowID) == "" {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob access denied: missing flow identity"))
			return 2
		}
		pendingPrefix := escapeModuleLike("lua:"+cc.FlowID+":") + "%"
		msgPrefix := escapeModuleLike(cc.FlowID+"/") + "%"
		var owned int
		qErr := r.deps.DB.Reader().QueryRowContext(cc.Context,
			`SELECT 1 FROM blob_refs
			  WHERE sha256 = ?
			    AND ((owner_kind = 'pending' AND owner_id LIKE ? ESCAPE '\')
			      OR (owner_kind = 'message' AND owner_id LIKE ? ESCAPE '\'))
			  LIMIT 1`,
			ref.Hex(), pendingPrefix, msgPrefix,
		).Scan(&owned)
		if qErr != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob access denied: not owned by flow"))
			return 2
		}
		rc, err := r.deps.Blobs.Open(cc.Context, ref)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer func() { _ = rc.Close() }()
		raw, err := io.ReadAll(io.LimitReader(rc, maxDecompressBytes+1))
		if err != nil || int64(len(raw)) > maxDecompressBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob read failed or exceeded script limit"))
			return 2
		}
		L.Push(lua.LString(raw))
		return 1
	}))
	env.RawSetString("blob", mod)
}

func (r *Registry) installEphemeralBlobModule(L *lua.LState, env *lua.LTable, _ CallContext) {
	store := make(map[string][]byte)
	mod := L.NewTable()
	mod.RawSetString("parse_ref", L.NewFunction(func(L *lua.LState) int {
		ref, err := blob.ParseRef(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		t := L.NewTable()
		t.RawSetString("sha256", lua.LString(ref.Hex()))
		t.RawSetString("size", lua.LNumber(ref.Size))
		t.RawSetString("type", lua.LString(ref.Type))
		t.RawSetString("uri", lua.LString(ref.String()))
		L.Push(t)
		return 1
	}))
	mod.RawSetString("put", L.NewFunction(func(L *lua.LState) int {
		data := []byte(L.CheckString(1))
		if int64(len(data)) > maxDecompressBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob exceeds dry-run memory limit"))
			return 2
		}
		mediaType := L.OptString(2, "application/octet-stream")
		sum := sha256.Sum256(data)
		ref := blob.Ref{SHA256: sum, Size: int64(len(data)), Type: mediaType}
		cp := make([]byte, len(data))
		copy(cp, data)
		store[ref.Hex()] = cp
		L.Push(lua.LString(ref.String()))
		return 1
	}))
	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		ref, err := blob.ParseRef(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		data, ok := store[ref.Hex()]
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("blob not found in dry-run store"))
			return 2
		}
		L.Push(lua.LString(data))
		return 1
	}))
	env.RawSetString("blob", mod)
}

func escapeModuleLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
