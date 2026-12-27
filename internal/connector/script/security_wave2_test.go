// SPDX-License-Identifier: MPL-2.0

package script

import (
	"testing"

	lua "github.com/yuin/gopher-lua"
)

func TestH15LuaTableToMapCycleAndDepth(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cyc := L.NewTable()
	cyc.RawSetString("self", cyc)
	if _, err := luaTableToMap(cyc, make(map[*lua.LTable]bool), 0); err == nil {
		t.Fatal("expected cycle error from luaTableToMap")
	}

	root := L.NewTable()
	cur := root
	for i := 0; i < maxLuaTableDepth+5; i++ {
		next := L.NewTable()
		cur.RawSetString("n", next)
		cur = next
	}
	if _, err := luaTableToMap(root, make(map[*lua.LTable]bool), 0); err == nil {
		t.Fatal("expected depth limit error from luaTableToMap")
	}
}
