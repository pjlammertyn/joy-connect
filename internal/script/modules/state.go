// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	maxKVKeyBytes   = 256
	maxKVValueBytes = 64 << 10 // 64 KiB
)

func (r *Registry) installKVModule(L *lua.LState, env *lua.LTable, cc CallContext) {
	mod := L.NewTable()
	scopeKind := "flow"
	scopeID := cc.FlowID
	if scopeID == "" {
		scopeKind = "global"
		scopeID = "_default"
	}

	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		if r.deps.DB == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv database not configured"))
			return 2
		}
		key := L.CheckString(1)
		nowNs := r.deps.Clock.Now().UTC().UnixNano()
		var (
			valJSON   string
			expiresNs int64
		)
		err := r.deps.DB.Reader().QueryRowContext(cc.Context,
			`SELECT v_json, expires_at_ns FROM flow_kv WHERE scope_kind = ? AND scope_id = ? AND k = ?`,
			scopeKind, scopeID, key,
		).Scan(&valJSON, &expiresNs)
		if errors.Is(err, sql.ErrNoRows) || (expiresNs > 0 && expiresNs <= nowNs) {
			L.Push(lua.LNil)
			return 1
		}
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		var v any
		if err := json.Unmarshal([]byte(valJSON), &v); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, v))
		return 1
	}))

	mod.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		if r.deps.DB == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv database not configured"))
			return 2
		}
		key := L.CheckString(1)
		if len(key) > maxKVKeyBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv key exceeds 256 bytes"))
			return 2
		}
		val := luaToGo(L, L.Get(2), 0)
		ttlSec := L.OptInt64(3, 0)
		raw, err := json.Marshal(val)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if len(raw) > maxKVValueBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv value exceeds 64 KiB"))
			return 2
		}
		now := r.deps.Clock.Now().UTC()
		nowNs := now.UnixNano()
		var expNs int64
		if ttlSec > 0 {
			expNs = now.Add(time.Duration(ttlSec) * time.Second).UnixNano()
		}
		err = r.deps.DB.Submit(cc.Context, sqlite.Unit{
			Flow: "_kv",
			Prio: sqlite.PrioNormal,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx,
					`INSERT INTO flow_kv(scope_kind, scope_id, k, v_json, expires_at_ns, updated_at_ns)
					 VALUES (?, ?, ?, ?, ?, ?)
					 ON CONFLICT(scope_kind, scope_id, k) DO UPDATE
					 SET v_json = excluded.v_json, expires_at_ns = excluded.expires_at_ns, updated_at_ns = excluded.updated_at_ns`,
					scopeKind, scopeID, key, string(raw), expNs, nowNs,
				)
				return err
			},
		})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LTrue)
		return 1
	}))

	mod.RawSetString("delete", L.NewFunction(func(L *lua.LState) int {
		if r.deps.DB == nil {
			L.Push(lua.LFalse)
			return 1
		}
		key := L.CheckString(1)
		err := r.deps.DB.Submit(cc.Context, sqlite.Unit{
			Flow: "_kv",
			Prio: sqlite.PrioNormal,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx,
					`DELETE FROM flow_kv WHERE scope_kind = ? AND scope_id = ? AND k = ?`,
					scopeKind, scopeID, key,
				)
				return err
			},
		})
		L.Push(lua.LBool(err == nil))
		return 1
	}))

	mod.RawSetString("incr", L.NewFunction(func(L *lua.LState) int {
		if r.deps.DB == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv database not configured"))
			return 2
		}
		key := L.CheckString(1)
		if len(key) > maxKVKeyBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv key exceeds 256 bytes"))
			return 2
		}
		delta := L.OptNumber(2, 1)
		now := r.deps.Clock.Now().UTC()
		nowNs := now.UnixNano()
		var nextVal float64
		err := r.deps.DB.Submit(cc.Context, sqlite.Unit{
			Flow: "_kv",
			Prio: sqlite.PrioNormal,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				var curJSON string
				var expNs int64
				qErr := tx.QueryRowContext(ctx,
					`SELECT v_json, expires_at_ns FROM flow_kv WHERE scope_kind = ? AND scope_id = ? AND k = ?`,
					scopeKind, scopeID, key,
				).Scan(&curJSON, &expNs)
				var cur float64
				if qErr == nil && (expNs == 0 || expNs > nowNs) {
					_ = json.Unmarshal([]byte(curJSON), &cur)
				} else if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
					return qErr
				}
				nextVal = cur + float64(delta)
				enc, _ := json.Marshal(nextVal)
				_, err := tx.ExecContext(ctx,
					`INSERT INTO flow_kv(scope_kind, scope_id, k, v_json, expires_at_ns, updated_at_ns)
					 VALUES (?, ?, ?, ?, 0, ?)
					 ON CONFLICT(scope_kind, scope_id, k) DO UPDATE
					 SET v_json = excluded.v_json, expires_at_ns = 0, updated_at_ns = excluded.updated_at_ns`,
					scopeKind, scopeID, key, string(enc), nowNs,
				)
				return err
			},
		})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LNumber(nextVal))
		return 1
	}))
	env.RawSetString("kv", mod)
}

func (r *Registry) installEphemeralKVModule(L *lua.LState, env *lua.LTable) {
	type entry struct {
		raw   []byte
		expNs int64
	}
	store := make(map[string]entry)
	mod := L.NewTable()

	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		ent, ok := store[key]
		nowNs := r.deps.Clock.Now().UTC().UnixNano()
		if !ok || (ent.expNs > 0 && ent.expNs <= nowNs) {
			L.Push(lua.LNil)
			return 1
		}
		var v any
		if err := json.Unmarshal(ent.raw, &v); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, v))
		return 1
	}))

	mod.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		if len(key) > maxKVKeyBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv key exceeds 256 bytes"))
			return 2
		}
		val := luaToGo(L, L.Get(2), 0)
		ttlSec := L.OptInt64(3, 0)
		raw, err := json.Marshal(val)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if len(raw) > maxKVValueBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv value exceeds 64 KiB"))
			return 2
		}
		var expNs int64
		if ttlSec > 0 {
			expNs = r.deps.Clock.Now().UTC().Add(time.Duration(ttlSec) * time.Second).UnixNano()
		}
		store[key] = entry{raw: raw, expNs: expNs}
		L.Push(lua.LTrue)
		return 1
	}))

	mod.RawSetString("delete", L.NewFunction(func(L *lua.LState) int {
		delete(store, L.CheckString(1))
		L.Push(lua.LTrue)
		return 1
	}))

	mod.RawSetString("incr", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(1)
		if len(key) > maxKVKeyBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("kv key exceeds 256 bytes"))
			return 2
		}
		delta := L.OptNumber(2, 1)
		nowNs := r.deps.Clock.Now().UTC().UnixNano()
		var cur float64
		if ent, ok := store[key]; ok && (ent.expNs == 0 || ent.expNs > nowNs) {
			_ = json.Unmarshal(ent.raw, &cur)
		}
		nextVal := cur + float64(delta)
		enc, _ := json.Marshal(nextVal)
		store[key] = entry{raw: enc}
		L.Push(lua.LNumber(nextVal))
		return 1
	}))
	env.RawSetString("kv", mod)
}

func (r *Registry) installMetricsAndAlert(L *lua.LState, env *lua.LTable) {
	mMod := L.NewTable()
	emitMetric := func(kind string) lua.LGFunction {
		return func(L *lua.LState) int {
			name := strings.TrimSpace(L.CheckString(1))
			val := float64(L.OptNumber(2, 1))
			labels := tableStringMap(L.Get(3))
			if r.deps.MetricSink != nil {
				r.deps.MetricSink(name, kind, val, labels)
			}
			return 0
		}
	}
	mMod.RawSetString("inc", L.NewFunction(emitMetric("counter")))
	mMod.RawSetString("observe", L.NewFunction(emitMetric("histogram")))
	mMod.RawSetString("gauge", L.NewFunction(emitMetric("gauge")))
	env.RawSetString("metrics", mMod)

	aMod := L.NewTable()
	aMod.RawSetString("emit", L.NewFunction(func(L *lua.LState) int {
		sev := L.CheckString(1)
		code := L.CheckString(2)
		msg := L.CheckString(3)
		if r.deps.AlertSink != nil {
			r.deps.AlertSink(sev, code, msg)
		}
		return 0
	}))
	env.RawSetString("alert", aMod)
}
