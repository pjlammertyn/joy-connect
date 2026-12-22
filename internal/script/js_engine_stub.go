//go:build slim && !js

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"fmt"
)

type jsCompiled struct{}

func (j *jsCompiled) close() {}

func (e *Engine) compileJS(src Source, _ string, _ string) (*Compiled, error) {
	return nil, &Error{
		Kind:    ErrDeploy,
		Script:  src.Name,
		Message: "JavaScript scripting engine is excluded from slim builds (rebuild with -tags js or use the default binary)",
	}
}

func (e *Engine) runJS(_ context.Context, comp *Compiled, _ Input) (Output, error) {
	return Output{}, &Error{
		Kind:    ErrDeploy,
		Script:  comp.source.Name,
		Message: "JavaScript scripting engine is excluded from slim builds (rebuild with -tags js or use the default binary)",
	}
}

func (e *Engine) runDebugJS(_ context.Context, req DebugRunRequest) (Output, error) {
	return Output{}, &Error{
		Kind:    ErrDeploy,
		Script:  req.Source.Name,
		Message: "JavaScript scripting engine is excluded from slim builds (rebuild with -tags js or use the default binary)",
	}
}

func lintJS(_ Kind, _ string, _ MetadataSchema) []LintFinding {
	return []LintFinding{{
		Code:     "L001",
		Severity: SeverityError,
		Line:     1,
		Col:      1,
		Message:  fmt.Sprintf("JavaScript linter unavailable in slim build (rebuild with -tags js)"),
	}}
}
