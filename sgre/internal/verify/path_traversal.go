package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// checkPathTraversal verifies the decisive argument at the target call: the
// path argument must be the event's path, path-traversal paths must be
// non-literal, and world-writable chmod calls must carry a world-writable mode.
func (v *Verifier) checkPathTraversal(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "path-traversal" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "PATH_TRAVERSAL", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("list path-traversal events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: status,
			Reason: fmt.Sprintf("no PATH_TRAVERSAL event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		Function string `json:"function"`
		Path     string `json:"path"`
		Mode     string `json:"mode"`
		Category string `json:"category"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse PATH_TRAVERSAL event: %v", err)})
		return
	}
	if strings.TrimSpace(props.Path) == "" {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
			Reason: "PATH_TRAVERSAL event has no path argument"})
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	var pathArg *parser.Node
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
			if strings.TrimSpace(arg.Text()) == strings.TrimSpace(props.Path) {
				a := arg
				pathArg = &a
				break
			}
		}
		if pathArg != nil {
			break
		}
	}
	if pathArg == nil {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckPass,
				Reason: fmt.Sprintf("no call with path argument %q at line %d, so the dismissal is supported", props.Path, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
			Reason: fmt.Sprintf("no call with path argument %q at line %d", props.Path, c.Target.Line)})
		return
	}
	if props.Category == "world_writable_file" || props.Category == "world_writable_var" {
		mode, err := strconv.ParseInt(strings.TrimSpace(props.Mode), 0, 64)
		if err != nil {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckUnknown,
					Reason: fmt.Sprintf("chmod mode %q cannot be parsed; world-writable dismissal cannot be settled", props.Mode)})
				return
			}
			res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
				Reason: fmt.Sprintf("chmod mode %q cannot be parsed: world-writable defect is not proven", props.Mode)})
			return
		}
		worldWritable := mode&0002 != 0
		if props.Category == "world_writable_file" && !parser.IsCStringLiteralText(pathArg.Text()) {
			worldWritable = false
		}
		if props.Category == "world_writable_var" && parser.IsCStringLiteralText(pathArg.Text()) {
			worldWritable = false
		}
		if !worldWritable {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckPass,
					Reason: fmt.Sprintf("chmod mode %q is not world-writable for this path shape, so the dismissal is supported", props.Mode)})
				return
			}
			res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
				Reason: fmt.Sprintf("chmod mode %q is not world-writable: the path-traversal defect is refuted", props.Mode)})
			return
		}
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
				Reason: fmt.Sprintf("world-writable chmod call at line %d overturns the dismissal", c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckPass,
			Reason: fmt.Sprintf("world-writable chmod call with mode %q at line %d", props.Mode, c.Target.Line)})
		return
	}
	if parser.IsCStringLiteralText(pathArg.Text()) {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckPass,
				Reason: fmt.Sprintf("path argument %q is a string literal, so the dismissal is supported", props.Path)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
			Reason: fmt.Sprintf("path argument %q is a string literal: path-traversal defect refuted", props.Path)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckFail,
			Reason: fmt.Sprintf("path argument %q is non-literal at line %d, so the dismissal is overturned", props.Path, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "path_traversal_arg", Status: CheckPass,
		Reason: fmt.Sprintf("path argument %q is non-literal at line %d", props.Path, c.Target.Line)})
}
