// SPDX-License-Identifier: MPL-2.0

package authz

import (
	"sync"
	"testing"
)

func TestEffectivePermissionsNoRecursiveRLockDeadlock(t *testing.T) {
	eval, err := NewEvaluator(nil, PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	p := Principal{
		ID:   "u1",
		Type: "user",
		Bindings: []Binding{
			{RoleName: "admin", ScopeKind: ScopeGlobal},
			{RoleName: "custom_r", ScopeKind: ScopeGlobal},
		},
	}
	res := Resource{Kind: ResourceFlow, FlowID: "f1"}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				eff := eval.EffectivePermissions(p, res)
				if _, ok := eff[PermFlowRead]; !ok {
					t.Errorf("missing expected flow:read")
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			_ = eval.SetCustomRoles([]Role{{Name: "custom_r", Permissions: []Perm{PermFlowRead}}})
		}
	}()
	wg.Wait()

	if !AllFlowsScope().Allows("any-flow", []string{"t"}, "g") {
		t.Fatal("AllFlowsScope must allow arbitrary flows")
	}
}
