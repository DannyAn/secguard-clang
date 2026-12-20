package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// checkInvalidFree verifies the decisive invalid-free argument shape: the
// claimed line must contain a deallocator call, its first argument must name the
// event's base variable, and that variable must resolve to the claimed storage
// kind (stack local or global array). A field/interior case still must resolve
// its base declaration.
func (v *Verifier) checkInvalidFree(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "invalid-free" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "INVALID_FREE", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: fmt.Sprintf("list invalid-free events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: status,
			Reason: fmt.Sprintf("no INVALID_FREE event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		Variable    string `json:"variable"`
		Category    string `json:"category"`
		Expression  string `json:"expression"`
		PointeeKind string `json:"pointee_kind"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse INVALID_FREE event: %v", err)})
		return
	}
	if props.Variable == "" || strings.TrimSpace(props.Expression) == "" {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: "INVALID_FREE event has no variable/expression"})
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	var targetCall bool
	for _, call := range body.FindAll("call_expression") {
		if call.StartLine() != c.Target.Line {
			continue
		}
		if strings.TrimSpace(call.OriginalText()) != strings.TrimSpace(props.Expression) {
			continue
		}
		args := call.FindFirst("argument_list")
		if args == nil {
			continue
		}
		kids := args.NamedChildren()
		if len(kids) == 0 || !containsIdentifier(kids[0], props.Variable) {
			continue
		}
		targetCall = true
		break
	}
	if !targetCall {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckPass,
				Reason: fmt.Sprintf("no deallocator call with base %q at line %d, so the dismissal is supported", props.Variable, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckFail,
			Reason: fmt.Sprintf("no deallocator call with base %q at target line %d", props.Variable, c.Target.Line)})
		return
	}
	fileScope, err := v.store.ListFileScopeVariables(ctx)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckUnknown,
			Reason: fmt.Sprintf("list file-scope variables: %v", err)})
		return
	}
	isGlobal := false
	for _, fv := range fileScope {
		if fv.FileID == file.ID && fv.Name == props.Variable {
			isGlobal = true
			break
		}
	}
	isLocal, _, _ := v.functionVariableType(file, fn, props.Variable)
	switch props.PointeeKind {
	case "global-array":
		if !isGlobal {
			res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckFail,
				Reason: fmt.Sprintf("event claims a global-array base, but %q is not a file-scope variable in this file", props.Variable)})
			return
		}
	case "stack":
		if !isLocal {
			res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckFail,
				Reason: fmt.Sprintf("event claims a stack base, but %q is not a function-local object", props.Variable)})
			return
		}
	case "heap-offset":
		if !isLocal && !isGlobal {
			res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckFail,
				Reason: fmt.Sprintf("interior-free base %q does not resolve in the function or file-scope index", props.Variable)})
			return
		}
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckFail,
			Reason: fmt.Sprintf("deallocator call with non-heap base %q exists at line %d, so the dismissal is overturned", props.Variable, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "invalid_free_call", Status: CheckPass,
		Reason: fmt.Sprintf("deallocator call with non-heap base %q exists at line %d", props.Variable, c.Target.Line)})
}
