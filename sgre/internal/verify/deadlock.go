package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// checkDeadlockCycle re-checks the persisted lock-order graph: the DEADLOCK
// event's cycle must be backed by LOCK_ORDER edges, not just by the detector's
// in-memory analysis. A timed acquisition is recoverable and stays UNKNOWN.
func (v *Verifier) checkDeadlockCycle(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "deadlock" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "DEADLOCK", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: fmt.Sprintf("list deadlock events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: status,
			Reason: fmt.Sprintf("no DEADLOCK event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		MutexA string `json:"mutex_a"`
		MutexB string `json:"mutex_b"`
		Cycle  string `json:"cycle"`
		Timed  string `json:"timed"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse DEADLOCK event: %v", err)})
		return
	}
	if strings.EqualFold(strings.TrimSpace(props.Timed), "true") {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: "the persisted deadlock cycle uses a timed acquisition (recoverable); the cycle is not an unconditional deadlock"})
		return
	}
	cycle := strings.TrimSpace(props.Cycle)
	if cycle == "" && props.MutexA != "" && props.MutexB != "" {
		cycle = props.MutexA + "->" + props.MutexB + "->" + props.MutexA
	}
	pairs := cyclePairs(cycle)
	if len(pairs) == 0 {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: fmt.Sprintf("DEADLOCK event has no parseable cycle %q", props.Cycle)})
		return
	}
	nodes, err := v.store.ListGraphNodesByEntityType(ctx, "mutex")
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: fmt.Sprintf("list mutex nodes: %v", err)})
		return
	}
	names := make(map[int64]string, len(nodes))
	for _, node := range nodes {
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(node.Properties), &p); err == nil && p.Name != "" {
			names[node.ID] = p.Name
		}
	}
	edges, err := v.store.ListGraphEdgesByType(ctx, "LOCK_ORDER")
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckUnknown,
			Reason: fmt.Sprintf("list LOCK_ORDER edges: %v", err)})
		return
	}
	have := make(map[string]bool, len(edges))
	for _, edge := range edges {
		from, to := names[edge.SrcID], names[edge.DstID]
		if from != "" && to != "" {
			have[from+"->"+to] = true
		}
	}
	for _, pair := range pairs {
		if !have[pair[0]+"->"+pair[1]] {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckPass,
					Reason: fmt.Sprintf("LOCK_ORDER edge %s->%s is missing, so the dismissal is supported", pair[0], pair[1])})
				return
			}
			res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckFail,
				Reason: fmt.Sprintf("LOCK_ORDER edge %s->%s is missing: the claimed deadlock cycle is not persisted", pair[0], pair[1])})
			return
		}
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckFail,
			Reason: fmt.Sprintf("all LOCK_ORDER edges of cycle %s exist, so the dismissal is overturned", cycle)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "deadlock_cycle", Status: CheckPass,
		Reason: fmt.Sprintf("all LOCK_ORDER edges of cycle %s exist in the persisted graph", cycle)})
}

func cyclePairs(cycle string) [][2]string {
	parts := strings.Split(cycle, "->")
	if len(parts) < 2 {
		return nil
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		if parts[i] == "" {
			return nil
		}
	}
	pairs := make([][2]string, 0, len(parts)-1)
	for i := 0; i+1 < len(parts); i++ {
		pairs = append(pairs, [2]string{parts[i], parts[i+1]})
	}
	return pairs
}
