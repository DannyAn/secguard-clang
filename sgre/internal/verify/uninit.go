package verify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// checkUninitUse verifies an uninit claim. For a stack local it re-checks the
// CFG: the target use must be reachable from entry on a path that avoids any
// initialization of the variable. For heap/field origins (which need the
// detector's field-sensitive write-path model) it verifies the parser-level use
// witness and does not invent a stronger claim.
func (v *Verifier) checkUninitUse(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "uninit" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "VALUE_USE", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: fmt.Sprintf("list VALUE_USE events: %v", err)})
		return
	}
	if len(events) == 0 {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	var props struct {
		Variable string `json:"variable"`
		Origin   string `json:"origin"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse VALUE_USE event: %v", err)})
		return
	}
	if props.Variable == "" {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: "VALUE_USE event has no variable"})
		return
	}
	if c.Stance == StanceDefectAbsent {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	if !nodeAtLineContainsIdentifier(*body, c.Target.Line, props.Variable) {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckFail,
			Reason: fmt.Sprintf("no parser use of %q at target line %d", props.Variable, c.Target.Line)})
		return
	}
	if props.Origin != "stack_uninit" {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckPass,
			Reason: fmt.Sprintf("parser use witness for %q at line %d (origin %s; field-sensitive CFG is not re-derived)", props.Variable, c.Target.Line, props.Origin)})
		return
	}
	cfg, err := v.buildCFG(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot build CFG: %v", err)})
		return
	}
	target := derefStmtNode(cfg, eventLoc{line: c.Target.Line, column: events[0].loc.Column})
	if target == nil {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot resolve CFG node at target line %d", c.Target.Line)})
		return
	}
	killIDs := make(map[int]bool)
	for _, n := range cfg.Nodes {
		if n.Kind != "stmt" || n.IsControl {
			continue
		}
		if statementInitializesVariable(n.Stmt, props.Variable) {
			killIDs[n.ID] = true
		}
	}
	delete(killIDs, target.ID)
	if cfg.ReachesAvoiding(cfg.Entry, killIDs, target.ID) {
		res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckPass,
			Reason: fmt.Sprintf("a path from entry to the use of %q at line %d avoids initialization", props.Variable, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "uninit_use", Status: CheckFail,
		Reason: fmt.Sprintf("every path to the use of %q at line %d initializes it", props.Variable, c.Target.Line)})
}

func statementInitializesVariable(stmt parser.Node, variable string) bool {
	for _, init := range stmt.FindAll("init_declarator") {
		lhs, _, ok := init.AssignParts()
		if ok && lhs.Kind() == "identifier" && lhs.Text() == variable {
			return true
		}
	}
	return statementWritesVariable(stmt, variable)
}

func nodeAtLineContainsIdentifier(n parser.Node, line int, variable string) bool {
	if n.StartLine() == line && containsIdentifier(n, variable) {
		return true
	}
	for _, child := range n.NamedChildren() {
		if nodeAtLineContainsIdentifier(child, line, variable) {
			return true
		}
	}
	return false
}
