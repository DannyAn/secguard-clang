package planner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// DeduplicateCrossType merges the write and read halves of the SAME
// out-of-bounds array access into ONE finding. buffer-overflow (CWE-787) and
// out-of-bounds (CWE-125) share the BUFFER_ACCESS seed event and split on
// access flavor, so `arr[i] = x` (a write) and the immediately following
// `if (arr[i])` (a read-back of the just-written slot) are planned into two
// different types and surface as two findings even though they share one root
// cause: a single missing upper-bound check on the index.
//
// The write (CWE-787) takes precedence; the read (CWE-125) is folded into it:
// its sink line joins the surviving candidate's DerefLines/SourceLines and a
// companion-access note is appended to its evidence, so the read line is never
// lost — it is one defect reported once, with the read named as a consequence.
//
// The dedup key is (file, function, normalized buffer, normalized index, index
// source, capacity symbol, capacity). Normalization strips whitespace and
// unifies `a->b` / `a.b`, so `g->items[g->idx]` and `g.items[g.idx]` compare
// equal. The index-source/capacity fields are the guard-absence signature: two
// accesses that share a buffer name but use different index expressions or sit
// on different guard paths never merge.
func DeduplicateCrossType(plans []*PlanResult) []*PlanResult {
	writeIdx, readIdx := -1, -1
	for i, p := range plans {
		if p == nil {
			continue
		}
		switch p.VulnerabilityType {
		case "buffer-overflow":
			writeIdx = i
		case "out-of-bounds":
			readIdx = i
		}
	}
	if writeIdx < 0 || readIdx < 0 {
		return plans
	}
	writes := plans[writeIdx].Candidates
	reads := plans[readIdx].Candidates
	if len(writes) == 0 || len(reads) == 0 {
		return plans
	}

	// Index the write side by the cross-type key. Per-type dedup already kept
	// at most one write per (file,line,function,variable); the earliest line
	// wins so a read-back anchors onto the source write, matching the
	// write-then-read-back shape.
	byKey := make(map[string]int, len(writes))
	for i := range writes {
		k := crossTypeOOBKey(writes[i])
		if k == "" {
			continue
		}
		if j, ok := byKey[k]; !ok || writes[i].Target.Line < writes[j].Target.Line {
			byKey[k] = i
		}
	}

	kept := reads[:0]
	folded := 0
	for _, r := range reads {
		k := crossTypeOOBKey(r)
		wi, ok := byKey[k]
		if !ok {
			kept = append(kept, r)
			continue
		}
		folded++
		w := &writes[wi]
		w.DerefLines = appendUniqueLine(w.DerefLines, w.Target.Line)
		w.DerefLines = appendUniqueLine(w.DerefLines, r.Target.Line)
		for _, l := range r.DerefLines {
			w.DerefLines = appendUniqueLine(w.DerefLines, l)
		}
		sort.Ints(w.DerefLines)
		if r.Target.Line > 0 {
			w.SourceLines = appendUniqueLine(w.SourceLines, r.Target.Line)
		}
		w.Evidence = append(w.Evidence, EvidenceFragment{
			Type:   "companion_access",
			Role:   "scope",
			Detail: fmt.Sprintf("companion out-of-bounds read of the same element at line %d folded into this finding — one missing bounds check is one defect; report ONE finding", r.Target.Line),
		})
		if w.CWEChain == "" {
			w.CWEChain = "CWE-787 → CWE-125"
		}
	}
	plans[readIdx].Candidates = kept
	// Keep the per-type summary honest: the folded reads are no longer
	// candidates of out-of-bounds, so its post-dedup count must drop by the
	// same amount (the surviving write candidate already carries the read's
	// line). FinalCount is the pre-dedup converged count and is left untouched.
	if folded > 0 {
		plans[readIdx].Summary.DedupedCount -= folded
	}
	return plans
}

// crossTypeOOBKey returns the cross-type dedup key for a buffer-overflow /
// out-of-bounds candidate, or "" when the candidate does not carry a resolved
// array + index (a bounded/secure/format copy, or a layout-OOB field access —
// those have no read-side counterpart and must never be folded).
func crossTypeOOBKey(item EvidenceItem) string {
	if item.Array == "" || item.Index == "" {
		return ""
	}
	return strings.Join([]string{
		normalizeOOBExpr(item.Target.File),
		normalizeOOBExpr(item.Target.Function),
		normalizeOOBExpr(item.Array),
		normalizeOOBExpr(item.Index),
		normalizeOOBExpr(item.IndexSource),
		normalizeOOBExpr(item.CapacitySymbol),
		strconv.Itoa(item.Size),
	}, "\x00")
}

// normalizeOOBExpr strips whitespace and unifies `a->b` / `a.b` so two textual
// spellings of the same buffer or index expression compare equal.
func normalizeOOBExpr(s string) string {
	s = strings.Join(strings.Fields(s), "")
	return strings.ReplaceAll(s, "->", ".")
}
