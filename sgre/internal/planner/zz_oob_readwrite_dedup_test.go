//go:build !nosqlite

package planner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/evidence"
	"github.com/DannyAn/secguard-clang/internal/graph"
	"github.com/DannyAn/secguard-clang/internal/indexer"
	"github.com/DannyAn/secguard-clang/internal/log"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// The reproduction from issue #352: a fixed-size array indexed by a struct
// field with no upper-bound check. The write on line A and the read-back of the
// just-written slot on line B share one missing bounds check, so they must
// surface as ONE finding (CWE-787), not two.
const oobReadWriteBack = `#define MAX_RULES 4

typedef struct group_cfg {
    unsigned int idx;
    char *items[MAX_RULES];
} group_cfg;

int parse_group_cfg(group_cfg *g)
{
    g->items[g->idx] = 0;
    if (g->items[g->idx] == 0) {
        return -1;
    }
    g->idx++;
    return 0;
}
`

// Two DIFFERENT index expressions on the same buffer are two defects (or at
// least two independent questions); they must NOT be merged by the cross-type
// dedup key (which includes the normalized index expression).
const oobReadWriteDifferentIndex = `#define MAX_RULES 4

typedef struct group_cfg {
    unsigned int a;
    unsigned int b;
    char *items[MAX_RULES];
} group_cfg;

int parse_group_cfg(group_cfg *g)
{
    g->items[g->a] = 0;
    if (g->items[g->b] == 0) {
        return -1;
    }
    return 0;
}
`

// A provable constant-index write and the read-back of the same constant slot
// (array_oob_write / array_oob_read, the confirmed tier) must also collapse.
const oobReadWriteConstant = `int buf[4];

int use_buf(void)
{
    buf[4] = 1;
    if (buf[4]) {
        return -1;
    }
    return 0;
}
`

// runOOBReadWritePlan indexes + detects + plans BOTH the buffer-overflow and
// out-of-bounds types for a single-file fixture, then runs the cross-type dedup
// and returns the two PlanResults.
func runOOBReadWritePlan(t *testing.T, src string) (bufferOverflow, outOfBounds *PlanResult) {
	t.Helper()
	ctx := context.Background()
	store := db.NewTestStore(t)
	logger := log.New(io.Discard, log.LevelWarn)
	p := parser.NewParser()

	dir := t.TempDir()
	path := filepath.Join(dir, "g.c")
	if err := os.WriteFile(path, []byte(src), 0644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	idx := indexer.NewIndexer(store, logger)
	if _, err := idx.Index(ctx, path); err != nil {
		t.Fatalf("index: %v", err)
	}
	if _, err := graph.NewCallGraphBuilder(store, p, logger).Build(ctx); err != nil {
		t.Fatalf("call graph: %v", err)
	}
	if _, err := graph.NewDataFlowBuilder(store, p, logger).Build(ctx); err != nil {
		t.Fatalf("data flow: %v", err)
	}
	if _, err := evidence.NewBufferOverflowDetector(store, p, logger).Detect(ctx); err != nil {
		t.Fatalf("detect: %v", err)
	}

	pl := NewPlanner(store, p, logger)
	bo, err := pl.Plan(ctx, "buffer-overflow")
	if err != nil {
		t.Fatalf("plan buffer-overflow: %v", err)
	}
	oob, err := pl.Plan(ctx, "out-of-bounds")
	if err != nil {
		t.Fatalf("plan out-of-bounds: %v", err)
	}
	DeduplicateCrossType([]*PlanResult{bo, oob})
	return bo, oob
}

func TestOOBReadWriteBackDedupedToOneFinding(t *testing.T) {
	bo, oob := runOOBReadWritePlan(t, oobReadWriteBack)
	if len(bo.Candidates) != 1 {
		t.Fatalf("buffer-overflow must keep exactly 1 (write) candidate, got %d: %+v", len(bo.Candidates), bo.Candidates)
	}
	if len(oob.Candidates) != 0 {
		t.Fatalf("out-of-bounds must fold its read-back into the write (0 candidates), got %d: %+v", len(oob.Candidates), oob.Candidates)
	}
	w := bo.Candidates[0]
	if w.Category != "array_oob_write_unchecked" {
		t.Errorf("surviving category = %s, want array_oob_write_unchecked (the CWE-787 write)", w.Category)
	}
	if w.CWEChain != "CWE-787 → CWE-125" {
		t.Errorf("cwe_chain = %q, want the write→read companion chain", w.CWEChain)
	}
	if len(w.DerefLines) < 2 {
		t.Errorf("DerefLines = %v, want both the write and the folded read line", w.DerefLines)
	}
	var haveCompanion bool
	for _, e := range w.Evidence {
		if e.Type == "companion_access" {
			haveCompanion = true
		}
	}
	if !haveCompanion {
		t.Errorf("surviving candidate must note the companion read in its evidence, got %+v", w.Evidence)
	}
}

func TestOOBReadWriteDifferentIndexNotMerged(t *testing.T) {
	bo, oob := runOOBReadWritePlan(t, oobReadWriteDifferentIndex)
	if len(bo.Candidates) != 1 {
		t.Fatalf("buffer-overflow must keep its write candidate, got %d: %+v", len(bo.Candidates), bo.Candidates)
	}
	if len(oob.Candidates) != 1 {
		t.Fatalf("out-of-bounds must keep its read candidate (different index expression), got %d: %+v", len(oob.Candidates), oob.Candidates)
	}
}

func TestOOBReadWriteConstantIndexDeduped(t *testing.T) {
	bo, oob := runOOBReadWritePlan(t, oobReadWriteConstant)
	if len(bo.Candidates) != 1 {
		t.Fatalf("buffer-overflow must keep exactly 1 (confirmed write) candidate, got %d: %+v", len(bo.Candidates), bo.Candidates)
	}
	if len(oob.Candidates) != 0 {
		t.Fatalf("out-of-bounds must fold its constant read-back into the write (0 candidates), got %d: %+v", len(oob.Candidates), oob.Candidates)
	}
	w := bo.Candidates[0]
	if w.Category != "array_oob_write" {
		t.Errorf("surviving category = %s, want array_oob_write (the CWE-787 write)", w.Category)
	}
	if w.CWEChain != "CWE-787 → CWE-125" {
		t.Errorf("cwe_chain = %q, want the write→read companion chain", w.CWEChain)
	}
}
