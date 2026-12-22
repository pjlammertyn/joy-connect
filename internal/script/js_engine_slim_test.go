//go:build slim && !js

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"errors"
	"testing"
)

func TestJSEngineExcludedInSlimBuild(t *testing.T) {
	eng := NewEngine(EngineOptions{})
	defer func() { _ = eng.Close() }()

	_, err := eng.Compile(context.Background(), Source{
		Name:     "filter.js",
		Kind:     KindFilter,
		Language: LangJS,
		Code:     "function filter(msg, ctx) { return true; }",
	})
	var se *Error
	if !errors.As(err, &se) || se.Kind != ErrDeploy {
		t.Fatalf("expected ErrDeploy in slim build, got %v", err)
	}
}
