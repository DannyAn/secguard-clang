package verify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

// constraintCoveredTypes have a dedicated independent dataflow/range/parser
// check. Every other registered type is at least bound to its authoritative
// detector seed event at the claimed target line.
var constraintCoveredTypes = map[string]bool{
	"null-deref":            true,
	"buffer-overflow":       true,
	"out-of-bounds":         true,
	"divide-by-zero":        true,
	"use-after-free":        true,
	"double-free":           true,
	"deadlock":              true,
	"format-string":         true,
	"hardcoded-secret":      true,
	"stack-address-escape":  true,
	"invalid-free":          true,
	"path-traversal":        true,
	"race-condition":        true,
	"dangerous-function":    true,
	"crypto-misuse":         true,
	"injection":             true,
	"argument-type":         true,
	"data-representation":   true,
	"signal-handler":        true,
	"unchecked-return":      true,
	"unbounded-length-copy": true,
	"integer-overflow":      true,
	"signed-compare":        true,
	"sizeof-misuse":         true,
	"switch-fallthrough":    true,
	"loop-bound":            true,
	"loop-termination":      true,
	"blocking-while-locked": true,
	"implicit-contract":     true,
	"memory-leak":           true,
	"resource-leak":         true,
	"uninit":                true,
}

// variableCentricTypes are the types whose claimed target variable is a C
// object that must resolve to a parameter/local/file-scope declaration. Types
// such as dangerous-function/hardcoded-secret may put a function name, literal,
// or expression in Target.Variable; requiring a C declaration for those would
// reject valid claims.
func variableCentricType(vulnType string) bool {
	switch vulnType {
	case "null-deref", "buffer-overflow", "out-of-bounds", "divide-by-zero",
		"use-after-free", "double-free", "uninit", "memory-leak", "resource-leak",
		"race-condition", "invalid-free", "stack-address-escape":
		return true
	}
	return false
}

func typeHasDeepConstraint(vulnType string) bool {
	return constraintCoveredTypes[vulnType]
}

// verifierCoverageKind is the per-type status used by the coverage test: all
// registered types must have either a dedicated constraint check or the seed
// event binding. Unknown/new registry types must not silently fall back to
// fact-only.
func verifierCoverageKind(vulnType string) string {
	if typeHasDeepConstraint(vulnType) {
		return "constraint"
	}
	return "seed_event"
}

// checkSeedEvent binds a non-specialised claim to the detector seed event at
// the exact target line. It does not claim the event proves the semantic defect
// — it proves the AI's target is a real SGRE seed fact, so a fabricated target
// cannot pass on file/function/statement checks alone. A missing event is
// UNKNOWN for a defect_present claim and UNSUPPORTED for a dismissal (there is
// no machine-checkable dismissal basis).
func (v *Verifier) checkSeedEvent(ctx context.Context, c *Claim, file *db.File, res *Result) {
	if typeHasDeepConstraint(c.VulnType) {
		return
	}
	v.bindSeedEvent(ctx, c, file, res)
}

// bindSeedEvent is the reusable seed-event binding; a dedicated check can call
// it for event categories it does not specialise.
func (v *Verifier) bindSeedEvent(ctx context.Context, c *Claim, file *db.File, res *Result) {
	spec, err := planner.GetVulnTypeSpec(c.VulnType)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckUnsupported,
			Reason: fmt.Sprintf("no planner spec for vuln type %q: %v", c.VulnType, err)})
		return
	}
	if spec.SeedEventType == "" {
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckUnsupported,
			Reason: fmt.Sprintf("vuln type %q has no seed event type", c.VulnType)})
		return
	}
	missing := func() {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: status,
			Reason: fmt.Sprintf("no %s seed event (category %v) at target line %d for %s", spec.SeedEventType, spec.Categories, c.Target.Line, c.VulnType)})
	}
	if len(spec.Categories) == 0 {
		keys, err := v.store.ListEventLocationKeysByType(ctx, spec.SeedEventType)
		if err != nil {
			res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckUnknown,
				Reason: fmt.Sprintf("list %s event locations: %v", spec.SeedEventType, err)})
			return
		}
		key := fmt.Sprintf("%d:%d", file.ID, c.Target.Line)
		if !keys[key] {
			missing()
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckPass,
			Reason: fmt.Sprintf("target line %d has a %s seed event", c.Target.Line, spec.SeedEventType)})
		return
	}
	locs, err := v.store.ListLocationsByFile(ctx, file.ID)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckUnknown,
			Reason: fmt.Sprintf("list file locations: %v", err)})
		return
	}
	byID := make(map[int64]*db.Location, len(locs))
	for _, loc := range locs {
		byID[loc.ID] = loc
	}
	events, err := v.store.ListEventsByType(ctx, spec.SeedEventType)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckUnknown,
			Reason: fmt.Sprintf("list %s events: %v", spec.SeedEventType, err)})
		return
	}
	for _, event := range events {
		loc := byID[event.LocationID]
		if loc == nil || loc.Line != c.Target.Line {
			continue
		}
		if containsString(spec.Categories, eventCategory(event.Properties)) {
			res.Checks = append(res.Checks, Check{Kind: "seed_event", Status: CheckPass,
				Reason: fmt.Sprintf("target line %d has a %s seed event with category %q", c.Target.Line, spec.SeedEventType, eventCategory(event.Properties))})
			return
		}
	}
	missing()
}

func eventCategory(properties string) string {
	var p struct {
		Category string `json:"category"`
	}
	if err := json.Unmarshal([]byte(properties), &p); err != nil {
		return ""
	}
	return p.Category
}
