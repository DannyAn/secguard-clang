package verify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// checkLifetimeReachability independently re-checks a UAF/double-free claim:
// the detector's seed event names the release line, and the statement CFG must
// still have a path from that release to the claimed use/second release without
// any whole-variable reassignment. The detector event proves the target is a
// real seed; the CFG check proves the claimed lifetime defect is live.
func (v *Verifier) checkLifetimeReachability(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	eventType := ""
	switch c.VulnType {
	case "use-after-free":
		eventType = "USE_AFTER_FREE"
	case "double-free":
		eventType = "DOUBLE_FREE"
	default:
		return
	}
	if !simpleIdentifier(c.Target.Variable) {
		return
	}
	locs, err := v.store.ListLocationsByFile(ctx, file.ID)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("list locations: %v", err)})
		return
	}
	byID := make(map[int64]*db.Location, len(locs))
	for _, loc := range locs {
		byID[loc.ID] = loc
	}
	events, err := v.store.ListEventsByType(ctx, eventType)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("list %s events: %v", eventType, err)})
		return
	}
	var event *db.SecurityEvent
	var targetEventLoc *db.Location
	for _, e := range events {
		loc := byID[e.LocationID]
		if loc == nil || loc.Line != c.Target.Line {
			continue
		}
		if eventVariable(e.Properties) != c.Target.Variable {
			continue
		}
		event, targetEventLoc = e, loc
		break
	}
	missing := func(reason string) {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: status, Reason: reason})
	}
	if event == nil || targetEventLoc == nil {
		missing(fmt.Sprintf("no %s seed event for %q at target line %d", eventType, c.Target.Variable, c.Target.Line))
		return
	}
	var props struct {
		FreeLine  int `json:"free_line"`
		FirstFree int `json:"first_free"`
	}
	if err := json.Unmarshal([]byte(event.Properties), &props); err != nil {
		missing(fmt.Sprintf("cannot parse %s event properties: %v", eventType, err))
		return
	}
	releaseLine := props.FreeLine
	if c.VulnType == "double-free" {
		releaseLine = props.FirstFree
	}
	if releaseLine <= 0 || releaseLine >= c.Target.Line {
		missing(fmt.Sprintf("%s release line %d is not before target line %d", eventType, releaseLine, c.Target.Line))
		return
	}
	cfg, err := v.buildCFG(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot build CFG: %v", err)})
		return
	}
	releaseNode := cfg.NodeAt(releaseLine)
	targetNode := derefStmtNode(cfg, eventLoc{line: targetEventLoc.Line, column: targetEventLoc.Column})
	if releaseNode == nil || targetNode == nil {
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot resolve CFG nodes for release line %d or target line %d", releaseLine, c.Target.Line)})
		return
	}
	killIDs := make(map[int]bool)
	for _, n := range cfg.Nodes {
		if n.Kind == "stmt" && !n.IsControl && statementWritesVariable(n.Stmt, c.Target.Variable) {
			killIDs[n.ID] = true
		}
	}
	delete(killIDs, releaseNode.ID)
	delete(killIDs, targetNode.ID)
	reached := cfg.ReachesAvoiding(releaseNode.ID, killIDs, targetNode.ID)
	if reached {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckFail,
				Reason: fmt.Sprintf("a kill-free path from release line %d reaches the claimed target line %d, so the dismissal is overturned", releaseLine, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckPass,
			Reason: fmt.Sprintf("a kill-free path from release line %d reaches the claimed target line %d: lifetime defect proven", releaseLine, c.Target.Line)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckPass,
			Reason: fmt.Sprintf("no kill-free path from release line %d reaches target line %d: the lifetime dismissal holds", releaseLine, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "lifetime_reachability", Status: CheckFail,
		Reason: fmt.Sprintf("no kill-free path from release line %d reaches target line %d: the claimed lifetime defect is refuted", releaseLine, c.Target.Line)})
}

// statementWritesVariable is the lifetime kill set: ANY assignment to the
// variable (including p = NULL after free) means a later use/second free is of a
// different value, so the released state no longer reaches it.
func statementWritesVariable(stmt parser.Node, variable string) bool {
	for _, assign := range stmt.FindAll("assignment_expression") {
		lhs, _, ok := assign.AssignParts()
		if ok && lhs.Kind() == "identifier" && lhs.Text() == variable {
			return true
		}
	}
	for _, update := range stmt.FindAll("update_expression") {
		for _, child := range update.NamedChildren() {
			if child.Kind() == "identifier" && child.Text() == variable {
				return true
			}
		}
	}
	return false
}
