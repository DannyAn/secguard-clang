package verify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

// expressionWitnessTypes have a detector event carrying the exact expression
// the detector judged. The verifier independently resolves that expression in
// the target function AST; this is a parser constraint, stronger than only
// binding the target line. A defect_absent claim falls back to seed-event
// binding because an existing witness is not itself a dismissal basis.
var expressionWitnessTypes = map[string]string{
	"dangerous-function":    "DANGEROUS_FUNCTION",
	"crypto-misuse":         "CRYPTO_MISUSE",
	"injection":             "INJECTION",
	"argument-type":         "ARGUMENT_TYPE_MISMATCH",
	"data-representation":   "DATA_REPRESENTATION_MISMATCH",
	"signal-handler":        "SIGNAL_HANDLER",
	"unchecked-return":      "UNCHECKED_RETURN",
	"unbounded-length-copy": "UNBOUNDED_LENGTH",
	"integer-overflow":      "INTEGER_OVERFLOW",
	"signed-compare":        "SIGNED_COMPARE",
	"sizeof-misuse":         "SIZEOF_MISUSE",
	"switch-fallthrough":    "SWITCH_FLOW",
	"loop-bound":            "LOOP_BOUND",
	"loop-termination":      "LOOP_TERMINATION",
	"blocking-while-locked": "BLOCKING_WHILE_LOCKED",
}

func (v *Verifier) checkEventExpression(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	eventType, ok := expressionWitnessTypes[c.VulnType]
	if !ok {
		return
	}
	if c.Stance == StanceDefectAbsent {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	events, err := v.eventsAtLine(ctx, file, eventType, c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "event_expression", Status: CheckUnknown,
			Reason: fmt.Sprintf("list %s events: %v", eventType, err)})
		return
	}
	if len(events) == 0 {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	spec, err := planner.GetVulnTypeSpec(c.VulnType)
	if err != nil {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "event_expression", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "event_expression", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	hadExpression := false
	for _, located := range events {
		if len(spec.Categories) > 0 && !containsString(spec.Categories, eventCategory(located.event.Properties)) {
			continue
		}
		var props struct {
			Expression string `json:"expression"`
		}
		if err := json.Unmarshal([]byte(located.event.Properties), &props); err != nil {
			continue
		}
		if props.Expression == "" {
			continue
		}
		hadExpression = true
		if nodeTextAtLine(*body, c.Target.Line, props.Expression) {
			res.Checks = append(res.Checks, Check{Kind: "event_expression", Status: CheckPass,
				Reason: fmt.Sprintf("%s expression %q resolves in the AST at line %d", eventType, props.Expression, c.Target.Line)})
			return
		}
	}
	if !hadExpression {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "event_expression", Status: CheckUnknown,
		Reason: fmt.Sprintf("%s event has an expression but it does not resolve in the AST at line %d", eventType, c.Target.Line)})
}
