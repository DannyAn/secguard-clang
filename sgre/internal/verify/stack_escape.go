package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// checkStackAddressEscape verifies the AST fact behind a stack-address-escape
// claim: the escaping expression at the target line must actually exist in the
// function AST and the escaped name must be a function-local object. The event
// category distinguishes return/store/async escape; the verifier re-checks the
// shape rather than trusting only the event row.
func (v *Verifier) checkStackAddressEscape(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "stack-address-escape" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "STACK_ESCAPE", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckUnknown,
			Reason: fmt.Sprintf("list stack-escape events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: status,
			Reason: fmt.Sprintf("no STACK_ESCAPE event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		Variable   string `json:"variable"`
		Category   string `json:"category"`
		Expression string `json:"expression"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse STACK_ESCAPE event: %v", err)})
		return
	}
	if props.Variable == "" || strings.TrimSpace(props.Expression) == "" {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckUnknown,
			Reason: "STACK_ESCAPE event has no variable/expression"})
		return
	}
	if found, _, _ := v.functionVariableType(file, fn, props.Variable); !found {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckFail,
			Reason: fmt.Sprintf("the escaping name %q is not a function-local object", props.Variable)})
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	expr := strings.TrimSpace(props.Expression)
	if !nodeTextAtLine(*body, c.Target.Line, expr) {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckPass,
				Reason: fmt.Sprintf("no matching escaping expression %q at line %d, so the dismissal is supported", expr, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckFail,
			Reason: fmt.Sprintf("no matching escaping expression %q at line %d", expr, c.Target.Line)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckFail,
			Reason: fmt.Sprintf("escaping expression %q of local %q exists at line %d, so the dismissal is overturned", expr, props.Variable, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "stack_escape_source", Status: CheckPass,
		Reason: fmt.Sprintf("escaping expression %q of local %q exists at line %d", expr, props.Variable, c.Target.Line)})
}

func nodeTextAtLine(n parser.Node, line int, text string) bool {
	if n.StartLine() == line && strings.TrimSpace(n.OriginalText()) == text {
		return true
	}
	for _, child := range n.NamedChildren() {
		if nodeTextAtLine(child, line, text) {
			return true
		}
	}
	return false
}
