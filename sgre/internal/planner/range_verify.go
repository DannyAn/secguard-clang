package planner

import (
	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// RangeSnapshot is the deterministic interval-analysis result for one variable
// at one source line. It is exported for the Independent Verification Kernel,
// which must reuse the pipeline's range engine instead of re-deriving a second
// version of it.
type RangeSnapshot struct {
	Known          bool
	Interval       string
	DefinitelyZero bool
	NonZero        bool
}

// RangeAt runs the existing cross-assignment integer interval analysis for fn
// and returns the interval for variable at line. Unknown/top intervals are
// reported as Known=false; callers must not treat them as proof.
func RangeAt(fn *db.Function, body parser.Node, variable string, line int) RangeSnapshot {
	flow := analyzeRanges(fn, body)
	if flow == nil {
		return RangeSnapshot{}
	}
	defer flow.release()
	iv := flow.at(variable, line)
	if iv.isTop() {
		return RangeSnapshot{}
	}
	return RangeSnapshot{
		Known:          true,
		Interval:       iv.String(),
		DefinitelyZero: iv.isDefinitelyZero(),
		NonZero:        iv.isNonZero(),
	}
}
