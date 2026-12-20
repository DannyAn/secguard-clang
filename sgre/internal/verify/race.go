package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// checkRaceSharedAccess verifies the shared-data-race category against the
// persisted GLOBAL_ACCESS graph: at least two thread functions must access the
// claimed global and at least one of them must write. Other race categories are
// delegated to the authoritative seed-event binding.
func (v *Verifier) checkRaceSharedAccess(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "race-condition" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "RACE_CONDITION", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("list race events: %v", err)})
		return
	}
	if len(events) == 0 {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	var props struct {
		Category        string `json:"category"`
		Variable        string `json:"variable"`
		ThreadFunctions string `json:"thread_functions"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse RACE_CONDITION event: %v", err)})
		return
	}
	if props.Category != "shared_data_race" {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	if props.Variable == "" || props.ThreadFunctions == "" {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: "shared_data_race event has no variable/thread_functions"})
		return
	}
	fnNodes, err := v.store.ListGraphNodesByEntityType(ctx, "function")
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("list function graph nodes: %v", err)})
		return
	}
	globalNodes, err := v.store.ListGraphNodesByEntityType(ctx, "global_var")
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("list global graph nodes: %v", err)})
		return
	}
	fnNames := make(map[int64]string, len(fnNodes))
	for _, node := range fnNodes {
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(node.Properties), &p) == nil && p.Name != "" {
			fnNames[node.ID] = p.Name
		}
	}
	globalNames := make(map[int64]string, len(globalNodes))
	for _, node := range globalNodes {
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(node.Properties), &p) == nil && p.Name != "" {
			globalNames[node.ID] = p.Name
		}
	}
	edges, err := v.store.ListGraphEdgesByType(ctx, "GLOBAL_ACCESS")
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("list GLOBAL_ACCESS edges: %v", err)})
		return
	}
	access := make(map[string]string, len(edges))
	for _, edge := range edges {
		fn, global := fnNames[edge.SrcID], globalNames[edge.DstID]
		if fn == "" || global != props.Variable {
			continue
		}
		var p struct {
			Access string `json:"access"`
		}
		if json.Unmarshal([]byte(edge.Properties), &p) == nil {
			access[fn] = p.Access
		}
	}
	participants, writers := 0, 0
	for _, thread := range strings.Split(props.ThreadFunctions, ",") {
		thread = strings.TrimSpace(thread)
		kind := access[thread]
		if kind == "" {
			continue
		}
		participants++
		if strings.Contains(kind, "write") {
			writers++
		}
	}
	if participants < 2 {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckUnknown,
			Reason: fmt.Sprintf("GLOBAL_ACCESS does not yet contain two thread accesses to %q (found %d)", props.Variable, participants)})
		return
	}
	if writers == 0 {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckPass,
				Reason: fmt.Sprintf("both threads only read %q, so the dismissal is supported", props.Variable)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckFail,
			Reason: fmt.Sprintf("neither thread writes %q: shared-data-race claim refuted", props.Variable)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckFail,
			Reason: fmt.Sprintf("GLOBAL_ACCESS shows %d thread accesses and %d writers on %q, so the dismissal is overturned", participants, writers, props.Variable)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "race_shared_access", Status: CheckPass,
		Reason: fmt.Sprintf("GLOBAL_ACCESS shows %d thread accesses and %d writers on %q", participants, writers, props.Variable)})
}
