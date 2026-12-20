package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// checkLeakPath verifies a definite memory/resource leak: the allocation or
// acquisition at the target line must reach the function exit on a path that
// avoids every free/release line recorded by the detector. Non-definite leak
// events stay on the seed-event binding.
func (v *Verifier) checkLeakPath(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	eventType := ""
	switch c.VulnType {
	case "memory-leak":
		eventType = "MEMORY_ALLOC"
	case "resource-leak":
		eventType = "RESOURCE_ACQUIRE"
	default:
		return
	}
	events, err := v.eventsAtLine(ctx, file, eventType, c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckUnknown,
			Reason: fmt.Sprintf("list %s events: %v", eventType, err)})
		return
	}
	if len(events) == 0 {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	var props struct {
		Variable  string `json:"variable"`
		Definite  string `json:"definite"`
		FreeLines string `json:"free_lines"`
		Escape    string `json:"escape_kind"`
		Transfer  string `json:"transfer_conditional"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse %s event: %v", eventType, err)})
		return
	}
	if props.Definite != "true" || props.Escape != "" || props.Transfer != "" {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	cfg, err := v.buildCFG(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot build CFG: %v", err)})
		return
	}
	allocNode := cfg.NodeAt(c.Target.Line)
	if allocNode == nil {
		v.bindSeedEvent(ctx, c, file, res)
		return
	}
	releaseIDs := make(map[int]bool)
	if strings.TrimSpace(props.FreeLines) != "" {
		for _, part := range strings.Split(props.FreeLines, ",") {
			line, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || line <= 0 {
				continue
			}
			if node := cfg.NodeAt(line); node != nil {
				releaseIDs[node.ID] = true
			}
		}
	}
	if cfg.ReachesAvoiding(allocNode.ID, releaseIDs, cfg.Exit) {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckFail,
				Reason: fmt.Sprintf("%s at line %d reaches function exit without a release, so the dismissal is overturned", eventType, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckPass,
			Reason: fmt.Sprintf("%s at line %d reaches function exit without a release", eventType, c.Target.Line)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckPass,
			Reason: fmt.Sprintf("no release-free path from %s line %d to function exit, so the dismissal is supported", eventType, c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "leak_path", Status: CheckFail,
		Reason: fmt.Sprintf("no release-free path from %s line %d to function exit: leak refuted", eventType, c.Target.Line)})
}
