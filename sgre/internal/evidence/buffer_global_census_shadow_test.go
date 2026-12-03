//go:build !nosqlite

package evidence

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/log"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// TestBufferOverflow_GlobalCensusShadow locks in the cross-file GlobalArray
// shadow fix: a local heap pointer named `stat` must NOT adopt the file-scope
// `stat[1]` capacity from another file's census, while the unshadowed control
// still resolves that same census (so the fix does not break cross-file sizes).
func TestBufferOverflow_GlobalCensusShadow(t *testing.T) {
	store := runOneDetector(t, "buffer_global_census_shadow",
		func(s db.Store, p *parser.Parser, l *log.Logger) Detector { return NewBufferOverflowDetector(s, p, l) })

	ctx := context.Background()
	events, err := store.ListEventsByType(ctx, "BUFFER_ACCESS")
	if err != nil {
		t.Fatalf("list BUFFER_ACCESS: %v", err)
	}
	oobFuncs := map[string]bool{}
	for _, e := range events {
		var props struct {
			Category string `json:"category"`
		}
		if json.Unmarshal([]byte(e.Properties), &props) != nil {
			continue
		}
		if props.Category != "array_oob_read" && props.Category != "array_oob_write" {
			continue
		}
		fn, err := store.GetFunctionByID(ctx, e.EntityID)
		if err == nil && fn != nil {
			oobFuncs[fn.Name] = true
		}
	}
	if oobFuncs["shadowed_local"] {
		t.Error("local heap pointer `stat` must not adopt the cross-file `stat[1]` census capacity")
	}
	if !oobFuncs["census_control"] {
		t.Error("cross-file census must still resolve `stat[1]` for the unshadowed control")
	}
}

// TestBufferOverflow_HeuristicAllocFirstArgNotCapacity locks in the heuristic
// wrapper-allocator fix: a non-byte-size allocator whose call has more than one
// argument must not have its first argument read as a capacity
// (`svn_malloc(7, 64)` is not a 7-byte allocation), while a single-argument
// heuristic wrapper still resolves.
func TestBufferOverflow_HeuristicAllocFirstArgNotCapacity(t *testing.T) {
	store := runOneDetector(t, "tc_buffer_heur_alloc_firstarg.c",
		func(s db.Store, p *parser.Parser, l *log.Logger) Detector { return NewBufferOverflowDetector(s, p, l) })

	ctx := context.Background()
	events, err := store.ListEventsByType(ctx, "BUFFER_ACCESS")
	if err != nil {
		t.Fatalf("list BUFFER_ACCESS: %v", err)
	}
	secureByFunc := map[string]string{}
	for _, e := range events {
		var props struct {
			Category    string `json:"category"`
			DstCapacity string `json:"dst_capacity"`
		}
		if json.Unmarshal([]byte(e.Properties), &props) != nil {
			continue
		}
		if props.Category != "secure_copy_overflow" {
			continue
		}
		fn, err := store.GetFunctionByID(ctx, e.EntityID)
		if err == nil && fn != nil {
			secureByFunc[fn.Name] = props.DstCapacity
		}
	}
	if got, ok := secureByFunc["wrapper_alloc_secure"]; ok {
		t.Errorf("svn_malloc(7, 64) first arg must not be read as capacity; got secure_copy_overflow with dst_capacity %q", got)
	}
	if got := secureByFunc["single_arg_control"]; got != "8" {
		t.Errorf("single-arg heuristic wrapper my_alloc(8) must resolve capacity 8; got %q", got)
	}
}
