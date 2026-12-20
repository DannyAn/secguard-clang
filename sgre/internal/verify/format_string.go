package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// checkFormatString independently verifies the decisive format-string fact:
// the printf-family call at the claimed line must use the event's format
// argument, and that argument must not be a C string literal.
func (v *Verifier) checkFormatString(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "format-string" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "FORMAT_STRING", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("list format-string events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: status,
			Reason: fmt.Sprintf("no FORMAT_STRING event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		Function  string `json:"function"`
		FormatArg string `json:"format_arg"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse FORMAT_STRING event: %v", err)})
		return
	}
	if strings.TrimSpace(props.FormatArg) == "" {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: "FORMAT_STRING event has no format_arg"})
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	foundCall := false
	for _, call := range body.FindAll("call_expression") {
		if call.StartLine() != c.Target.Line {
			continue
		}
		callee := ""
		if fn := call.ChildByFieldName("function"); fn != nil {
			callee = strings.TrimSpace(fn.Text())
		}
		if props.Function != "" && callee != props.Function {
			continue
		}
		args := call.FindFirst("argument_list")
		if args == nil {
			continue
		}
		for _, arg := range args.NamedChildren() {
			if strings.TrimSpace(arg.Text()) != strings.TrimSpace(props.FormatArg) {
				continue
			}
			foundCall = true
			if parser.IsCStringLiteralText(arg.Text()) {
				if c.Stance == StanceDefectAbsent {
					res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckPass,
						Reason: fmt.Sprintf("%s at line %d uses a string-literal format argument, so the dismissal is supported", props.Function, c.Target.Line)})
					return
				}
				res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckFail,
					Reason: fmt.Sprintf("%s at line %d uses a string-literal format argument: format-string defect refuted", props.Function, c.Target.Line)})
				return
			}
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckFail,
					Reason: fmt.Sprintf("%s at line %d uses a non-literal format argument %q, so the dismissal is overturned", props.Function, c.Target.Line, props.FormatArg)})
				return
			}
			res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckPass,
				Reason: fmt.Sprintf("%s at line %d uses a non-literal format argument %q", props.Function, c.Target.Line, props.FormatArg)})
			return
		}
	}
	if !foundCall {
		res.Checks = append(res.Checks, Check{Kind: "format_string_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("could not resolve %s format argument %q at target line %d", props.Function, props.FormatArg, c.Target.Line)})
		return
	}
}
