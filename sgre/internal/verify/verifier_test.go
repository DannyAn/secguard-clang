//go:build !nosqlite

package verify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

const nullDerefSrc = "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"

// setup builds an in-memory SQLite store indexing one source file with one
// function, mirroring what a scan would persist. Function-local variables are
// deliberately NOT inserted: the indexer no longer persists them, and
// checkVariable resolves locals against the function's real source — exactly
// what the verifier must handle on a production index.
func setup(t *testing.T, src string) (db.Store, string) {
	t.Helper()
	root := t.TempDir()
	srcPath := filepath.Join(root, "a.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })

	loc := strings.Count(src, "\n")
	if loc == 0 {
		loc = 1
	}
	fileID, err := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: loc})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: loc}); err != nil {
		t.Fatal(err)
	}
	return s, srcPath
}

func nullClaim(srcPath string) Claim {
	return Claim{
		ClaimID:  "c1",
		VulnType: "null-deref",
		Target: Target{
			File:      srcPath,
			Function:  "f",
			Line:      3,
			Variable:  "p",
			Statement: "return *p;",
		},
	}
}

func TestVerifyCorrectClaim(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	res := New(s, srcPath).Verify(context.Background(), claimPtr(nullClaim(srcPath)))
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED; checks = %+v", res.State, res.Checks)
	}
	if res.Strength != StrengthFactChecked {
		t.Fatalf("strength = %s, want FACT_CHECKED", res.Strength)
	}
}

func TestVerifyFabricatedFunction(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Target.Function = "nonexistent"
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
}

func TestVerifyFabricatedStatement(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Target.Statement = "return q;"
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
}

func TestVerifyFabricatedVariable(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Target.Variable = "nonexistent"
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED (variable does not appear in the function); checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "variable_exists" && chk.Status != CheckFail {
			t.Fatalf("variable_exists = %s, want fail; reason = %s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifySourceDrift(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	// Mutate the file after indexing so the on-disk hash no longer matches.
	if err := os.WriteFile(srcPath, []byte("int f(int *p) { return *p; }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	res := New(s, srcPath).Verify(context.Background(), claimPtr(nullClaim(srcPath)))
	if !res.Stale {
		t.Fatalf("expected stale=true, got false; checks = %+v", res.Checks)
	}
	if res.State != StateUnknown {
		t.Fatalf("state = %s, want UNKNOWN; checks = %+v", res.State, res.Checks)
	}
}

func TestVerifySchemaError(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.VulnType = ""
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateError {
		t.Fatalf("state = %s, want ERROR; checks = %+v", res.State, res.Checks)
	}
}

// Stance-sensitive semantics (issue #367): the guard counterevidence checks are
// oriented by the claim's stance. For a defect_present claim, a REAL guard that
// dominates the sink overturns the defect assertion (REFUTED, against_finding);
// a fabricated guard only invalidates the cited counter-evidence (UNKNOWN —
// the defect assertion itself was not refuted).
func TestVerifyGuardCounterevidenceReal(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 2, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED (a real dominating guard protects the dereference); checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("finding_direction = %s, want against_finding", res.FindingDirection)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "counterevidence" && chk.Status != CheckPass {
			t.Fatalf("counterevidence check = %s, want pass (the cited guard is a real fact); reason = %s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifyGuardCounterevidenceFabricated(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	// Cite line 3 (the dereference itself) as a "guard" — it is not a guard.
	// For a defect_present claim an invalid counter-evidence does not refute
	// the defect assertion: the claim degrades to UNKNOWN and must be fixed.
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 3, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateUnknown {
		t.Fatalf("state = %s, want UNKNOWN (cited counter-evidence is invalid; the defect assertion stands); checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionInconclusive {
		t.Fatalf("finding_direction = %s, want inconclusive", res.FindingDirection)
	}
}

// Stance=defect_absent flips the orientation: the counterevidence is now the
// claim's DISMISSAL BASIS. A fabricated guard refutes the dismissal (REFUTED,
// supports_finding — the finding leans true-positive); a real dominating guard
// verifies the dismissal (VERIFIED, against_finding).
func TestVerifyGuardCounterevidenceAbsentStance(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Stance = StanceDefectAbsent
	// A real dominating guard validates the dismissal.
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 2, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED (the dismissal basis holds); checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("finding_direction = %s, want against_finding", res.FindingDirection)
	}

	// A fabricated guard (the dereference line cited as a guard) overturns the
	// dismissal: the defect_absent claim is refuted and the finding leans
	// true-positive.
	c2 := nullClaim(srcPath)
	c2.Stance = StanceDefectAbsent
	c2.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 3, Variable: "p"}}
	res2 := New(s, srcPath).Verify(context.Background(), &c2)
	if res2.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED (the dismissal basis is fabricated); checks = %+v", res2.State, res2.Checks)
	}
	if res2.FindingDirection != DirectionSupportsFinding {
		t.Fatalf("finding_direction = %s, want supports_finding", res2.FindingDirection)
	}
}

func TestVerifyGuardDominance(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 2, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	for _, chk := range res.Checks {
		if chk.Kind == "guard_dominance" && chk.Status != CheckFail {
			t.Fatalf("guard_dominance = %s, want fail (a defect_present claim is overturned by a dominating guard); reason = %s", chk.Status, chk.Reason)
		}
	}
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("finding_direction = %s, want against_finding", res.FindingDirection)
	}
}

const nonDominatingGuardSrc = "int f(int *p, int flag) {\n    if (flag) {\n        if (p == NULL) return -1;\n    }\n    return *p;\n}\n"

func TestVerifyGuardDoesNotDominate(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "g.c")
	if err := os.WriteFile(srcPath, []byte(nonDominatingGuardSrc), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(nonDominatingGuardSrc)), LOC: 6})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 6})

	c := Claim{
		ClaimID:  "g1",
		VulnType: "null-deref",
		Target: Target{
			File:      srcPath,
			Function:  "f",
			Line:      5,
			Variable:  "p",
			Statement: "return *p;",
		},
		Counter: []Counterevidence{{Kind: "guard", File: srcPath, Line: 3, Variable: "p"}},
	}
	res := New(s, srcPath).Verify(context.Background(), &c)
	// Stance=defect_present (default): a non-dominating guard only invalidates
	// the cited counter-evidence; the defect assertion itself is not refuted.
	if res.State != StateUnknown {
		t.Fatalf("state = %s, want UNKNOWN (conditional guard does not dominate; the defect assertion stands); checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "guard_dominance" && chk.Status != CheckUnknown {
			t.Fatalf("guard_dominance = %s, want unknown; reason = %s", chk.Status, chk.Reason)
		}
	}
}

const bufferSrc = "int g_buf[10];\nvoid w(void) {\n    g_buf[12] = 0;\n}\n"

func TestVerifyBufferOverflowConstantIndex(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "b.c")
	if err := os.WriteFile(srcPath, []byte(bufferSrc), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(bufferSrc)), LOC: 4})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "w", StartLine: 2, EndLine: 4})
	_, _ = s.InsertFileScopeVariable(context.Background(), &db.FileScopeVariable{FileID: fileID, Name: "g_buf"})

	c := Claim{
		ClaimID:  "b1",
		VulnType: "buffer-overflow",
		Target: Target{
			File:      srcPath,
			Function:  "w",
			Line:      3,
			Variable:  "g_buf",
			Statement: "g_buf[12] = 0;",
		},
		CapacityRef: &Target{File: srcPath, Line: 1},
		IndexExpr:   "12",
	}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED; checks = %+v", res.State, res.Checks)
	}
	if res.Strength != StrengthConstraintChecked {
		t.Fatalf("strength = %s, want CONSTRAINT_CHECKED", res.Strength)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "constraint" && chk.Status != CheckPass {
			t.Fatalf("constraint check = %s, want pass; reason = %s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifyBufferOverflowInBounds(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "b.c")
	if err := os.WriteFile(srcPath, []byte(bufferSrc), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(bufferSrc)), LOC: 4})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "w", StartLine: 2, EndLine: 4})
	_, _ = s.InsertFileScopeVariable(context.Background(), &db.FileScopeVariable{FileID: fileID, Name: "g_buf"})

	c := Claim{
		ClaimID:  "b2",
		VulnType: "buffer-overflow",
		Target: Target{
			File:      srcPath,
			Function:  "w",
			Line:      3,
			Variable:  "g_buf",
			Statement: "g_buf[12] = 0;",
		},
		CapacityRef: &Target{File: srcPath, Line: 1},
		IndexExpr:   "5", // in-bounds, contradicting the claimed defect
	}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
}

// insertNullEvents indexes NULL_VALUE / DEREFERENCE security events for a
// variable, mirroring what a real scan persists. The deref column mirrors the
// real indexer's 1-based column (the cond-clause deref's column), which the
// for-header resolution depends on.
func insertNullEvents(t *testing.T, s db.Store, fileID int64, nullLine, derefLine int, variable string) {
	t.Helper()
	insertNullEventsCols(t, s, fileID, nullLine, 0, derefLine, 0, variable)
}

func insertNullEventsCols(t *testing.T, s db.Store, fileID int64, nullLine, nullCol, derefLine, derefCol int, variable string) {
	t.Helper()
	ctx := context.Background()
	mkLoc := func(line, col int) int64 {
		id, err := s.InsertLocation(ctx, &db.Location{FileID: fileID, Line: line, Column: col})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	nullLoc := mkLoc(nullLine, nullCol)
	derefLoc := mkLoc(derefLine, derefCol)
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "NULL_VALUE", LocationID: nullLoc,
		Properties: `{"definite":"true","variable":"` + variable + `"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "DEREFERENCE", LocationID: derefLoc,
		Properties: `{"expression":"*` + variable + `","variable":"` + variable + `"}`}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyNullReachabilityReaches(t *testing.T) {
	root := t.TempDir()
	src := "int f(void) {\n    int *p = NULL;\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "n.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: 4})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4})
	insertNullEvents(t, s, fileID, 2, 3, "p")

	c := Claim{ClaimID: "n1", VulnType: "null-deref", Target: Target{File: srcPath, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED; checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "null_reachability" && chk.Status != CheckPass {
			t.Fatalf("null_reachability = %s, want pass; reason = %s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifyNullReachabilityKilled(t *testing.T) {
	root := t.TempDir()
	src := "int f(int *input) {\n    int *p = NULL;\n    p = input;\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "n2.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: 5})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 5})
	insertNullEvents(t, s, fileID, 2, 4, "p")

	c := Claim{ClaimID: "n2", VulnType: "null-deref", Target: Target{File: srcPath, Function: "f", Line: 4, Variable: "p", Statement: "return *p;"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "null_reachability" && chk.Status != CheckFail {
			t.Fatalf("null_reachability = %s, want fail; reason = %s", chk.Status, chk.Reason)
		}
	}
}

// conditionalKillSrc is the issue #367 negative control for path-sensitive
// kills: the kill `p = input` sits inside an if-branch, so the fall-through
// path still dereferences the NULL from line 2. The source-order heuristic
// wrongly REFUTED this (treating the conditional kill as certain); the
// CFG path-sensitive check must keep the null source REACHABLE.
const conditionalKillSrc = "int f(int *input, int c) {\n    int *p = NULL;\n    if (c) {\n        p = input;\n    }\n    return *p;\n}\n"

func TestVerifyNullReachabilityConditionalKillNotCertain(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "n3.c")
	if err := os.WriteFile(srcPath, []byte(conditionalKillSrc), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(conditionalKillSrc)), LOC: 7})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 7})
	insertNullEvents(t, s, fileID, 2, 6, "p")

	c := Claim{ClaimID: "n3", VulnType: "null-deref", Target: Target{File: srcPath, Function: "f", Line: 6, Variable: "p", Statement: "return *p;"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED (the conditional kill does not mask the NULL on the fall-through path); checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "null_reachability" && chk.Status != CheckPass {
			t.Fatalf("null_reachability = %s, want pass (a CFG path reaches the deref with no kill); reason = %s", chk.Status, chk.Reason)
		}
	}
	if res.Strength != StrengthConstraintChecked {
		t.Fatalf("strength = %s, want CONSTRAINT_CHECKED (a passing null_reachability is a constraint check)", res.Strength)
	}
}

func TestVerifyInvalidStanceRejected(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Stance = "maybe"
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateError {
		t.Fatalf("state = %s, want ERROR (invalid stance); checks = %+v", res.State, res.Checks)
	}
}

// forCondDerefSrc is the exact cJSON print_string_ptr production shape
// (PR #364's REFUTED auto-confirm): a NULL-initialized pointer whose loop
// header REASSIGNS it in the for-init, with the dereference in the for-COND —
// the cond has no CFG node of its own, so a column-blind resolution attributes
// the deref to the init leaf and then removes that kill, letting the null
// source "reach" (the bug found while re-running the cJSON end-to-end).
const forCondDerefSrc = "const char *f(const char *input) {\n    const char *p = NULL;\n    for (p = input; *p; p++)\n    {\n        if (*p == 'x')\n        {\n            return p;\n        }\n    }\n    return NULL;\n}\n"

func TestVerifyNullReachabilityForCondDerefKilledByInit(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "n4.c")
	if err := os.WriteFile(srcPath, []byte(forCondDerefSrc), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(forCondDerefSrc)), LOC: 11})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 11})
	// NULL source at line 2; the DEREFERENCE event at line 3 sits in the cond
	// clause (`*p` starts at 1-based column 22), between the init and update.
	insertNullEventsCols(t, s, fileID, 2, 0, 3, 22, "p")

	c := Claim{ClaimID: "n4", VulnType: "null-deref", Target: Target{File: srcPath, Function: "f", Line: 3, Variable: "p", Statement: "for (p = input; *p; p++)"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED (the for-init reassignment kills the null on every path); checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("finding_direction = %s, want against_finding", res.FindingDirection)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "null_reachability" && chk.Status != CheckFail {
			t.Fatalf("null_reachability = %s, want fail (init-kill must dominate the cond); reason = %s", chk.Status, chk.Reason)
		}
	}
}

func claimPtr(c Claim) *Claim { return &c }

// --- issue #367 follow-up (DeepSeek-V4.1-Flash re-review): the positive
// constraint checks (null reachability, boundary) must be stance-oriented just
// like the counter-evidence checks, and a dismissal with no machine-checkable
// basis must never verify. ---

// TestVerifyNullReachabilityAbsentStance covers both orientations of the null
// path for a defect_absent (dismissal) claim: a live null path OVERTURNS the
// dismissal (REFUTED / supports_finding), while a fully-killed null path
// SUPPORTS it (VERIFIED / against_finding). The pre-fix behavior read a live
// null path as "supported" — the direction-inversion bug this pins.
func TestVerifyNullReachabilityAbsentStance(t *testing.T) {
	// Reaches: f has a NULL source that reaches the deref (no kill).
	root := t.TempDir()
	src := "int f(void) {\n    int *p = NULL;\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "na.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(context.Background(), filepath.Join(root, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: 4})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4})
	insertNullEvents(t, s, fileID, 2, 3, "p")

	reaches := Claim{ClaimID: "abs-reaches", VulnType: "null-deref", Stance: StanceDefectAbsent,
		Target: Target{File: srcPath, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"}}
	res := New(s, srcPath).Verify(context.Background(), &reaches)
	if res.State != StateRefuted {
		t.Fatalf("null reaches + defect_absent: state = %s, want REFUTED (dismissal overturned); checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionSupportsFinding {
		t.Fatalf("null reaches + defect_absent: direction = %s, want supports_finding", res.FindingDirection)
	}

	// Killed: the null is overwritten before the deref → the dismissal holds.
	root2 := t.TempDir()
	src2 := "int f(int *input) {\n    int *p = NULL;\n    p = input;\n    return *p;\n}\n"
	srcPath2 := filepath.Join(root2, "nk.c")
	if err := os.WriteFile(srcPath2, []byte(src2), 0644); err != nil {
		t.Fatal(err)
	}
	d2, err := db.Open(context.Background(), filepath.Join(root2, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	s2 := db.NewStore(d2)
	t.Cleanup(func() { s2.Close() })
	fileID2, _ := s2.InsertFile(context.Background(), &db.File{Path: srcPath2, Checksum: sha256Hex([]byte(src2)), LOC: 5})
	_, _ = s2.InsertFunction(context.Background(), &db.Function{FileID: fileID2, Name: "f", StartLine: 1, EndLine: 5})
	insertNullEvents(t, s2, fileID2, 2, 4, "p")

	killed := Claim{ClaimID: "abs-killed", VulnType: "null-deref", Stance: StanceDefectAbsent,
		Target: Target{File: srcPath2, Function: "f", Line: 4, Variable: "p", Statement: "return *p;"}}
	res2 := New(s2, srcPath2).Verify(context.Background(), &killed)
	if res2.State != StateVerified {
		t.Fatalf("null killed + defect_absent: state = %s, want VERIFIED (dismissal holds); checks = %+v", res2.State, res2.Checks)
	}
	if res2.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("null killed + defect_absent: direction = %s, want against_finding", res2.FindingDirection)
	}
}

// TestVerifyVacuousDismissalUnsupported pins the anti-vacuous guard: a
// defect_absent claim on a vulnerability type the kernel cannot constrain (and
// with no counter-evidence) must be UNSUPPORTED, never a silent VERIFIED
// dismissal.
func TestVerifyVacuousDismissalUnsupported(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := Claim{ClaimID: "vac", VulnType: "hardcoded-secret", Stance: StanceDefectAbsent,
		Target: Target{File: srcPath, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateUnsupported {
		t.Fatalf("vacuous dismissal: state = %s, want UNSUPPORTED; checks = %+v", res.State, res.Checks)
	}
	if res.FindingDirection != DirectionInconclusive {
		t.Fatalf("vacuous dismissal: direction = %s, want inconclusive", res.FindingDirection)
	}
}

// TestVerifyBoundaryAbsentStance pins the stance orientation of the buffer
// boundary check: a proven boundary violation OVERTURNS a dismissal
// (REFUTED / supports_finding), while an in-bounds index SUPPORTS it
// (VERIFIED / against_finding).
func TestVerifyBoundaryAbsentStance(t *testing.T) {
	root := t.TempDir()
	srcPath := filepath.Join(root, "b.c")
	if err := os.WriteFile(srcPath, []byte(bufferSrc), 0644); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(context.Background(), filepath.Join(root, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	t.Cleanup(func() { s.Close() })
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(bufferSrc)), LOC: 4})
	_, _ = s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "w", StartLine: 2, EndLine: 4})
	_, _ = s.InsertFileScopeVariable(context.Background(), &db.FileScopeVariable{FileID: fileID, Name: "g_buf"})

	base := Claim{ClaimID: "b-abs", VulnType: "buffer-overflow", Stance: StanceDefectAbsent,
		Target:      Target{File: srcPath, Function: "w", Line: 3, Variable: "g_buf", Statement: "g_buf[12] = 0;"},
		CapacityRef: &Target{File: srcPath, Line: 1}}

	oob := base
	oob.IndexExpr = "12" // 12 >= 10 → violation → dismissal overturned
	res := New(s, srcPath).Verify(context.Background(), &oob)
	if res.State != StateRefuted || res.FindingDirection != DirectionSupportsFinding {
		t.Fatalf("boundary violation + defect_absent: got %s/%s, want REFUTED/supports_finding; checks=%+v", res.State, res.FindingDirection, res.Checks)
	}

	inb := base
	inb.ClaimID = "b-abs2"
	inb.IndexExpr = "5" // 5 < 10 → in bounds → dismissal holds
	res2 := New(s, srcPath).Verify(context.Background(), &inb)
	if res2.State != StateVerified || res2.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("in-bounds + defect_absent: got %s/%s, want VERIFIED/against_finding; checks=%+v", res2.State, res2.FindingDirection, res2.Checks)
	}
}

// The pointer-ness check now resolves the declaration from the parser AST.
// A pointer parameter/local passes; a non-pointer parameter is a fact-level
// refutation rather than an unverified "appears in source" heuristic.
func TestVerifyPointerDeclarationFromAST(t *testing.T) {
	ptrSrc := "int f(void) {\n    int x = 0;\n    int *p = &x;\n    return *p;\n}\n"
	s, srcPath := setup(t, ptrSrc)
	c := Claim{
		ClaimID: "ptr-local", VulnType: "null-deref",
		Target: Target{File: srcPath, Function: "f", Line: 4, Variable: "p", Statement: "return *p;"},
	}
	if res := New(s, srcPath).Verify(context.Background(), &c); res.State != StateVerified {
		t.Fatalf("pointer local: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}

	nonPtrSrc := "int f(int p) {\n    return *p;\n}\n"
	s2, path2 := setup(t, nonPtrSrc)
	c2 := Claim{
		ClaimID: "nonptr-param", VulnType: "null-deref",
		Target: Target{File: path2, Function: "f", Line: 2, Variable: "p", Statement: "return *p;"},
	}
	res := New(s2, path2).Verify(context.Background(), &c2)
	if res.State != StateRefuted {
		t.Fatalf("non-pointer parameter: state=%s, want REFUTED; checks=%+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "variable_kind" && chk.Status != CheckFail {
			t.Fatalf("variable_kind = %s, want fail; reason=%s", chk.Status, chk.Reason)
		}
	}
}

// The guard check now requires the null-safe branch to be the only branch
// reaching the sink. A guard that merely appears before the sink and dominates
// it must not refute the defect when the null-unsafe branch can also reach it.
func TestVerifyGuardBranchPolarity(t *testing.T) {
	protectsSrc := "int f(int *p) {\n    if (p != NULL) {\n        return *p;\n    }\n    return 0;\n}\n"
	s, path := setup(t, protectsSrc)
	c := Claim{
		ClaimID: "guard-protects", VulnType: "null-deref",
		Target:  Target{File: path, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"},
		Counter: []Counterevidence{{Kind: "guard", File: path, Line: 2, Variable: "p"}},
	}
	res := New(s, path).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("null-safe branch only: state=%s, want REFUTED (guard protects); checks=%+v", res.State, res.Checks)
	}

	nonProtectsSrc := "int f(int *p) {\n    if (p != NULL) {\n        p = p;\n    }\n    return *p;\n}\n"
	s2, path2 := setup(t, nonProtectsSrc)
	c2 := Claim{
		ClaimID: "guard-not-protect", VulnType: "null-deref",
		Target:  Target{File: path2, Function: "f", Line: 5, Variable: "p", Statement: "return *p;"},
		Counter: []Counterevidence{{Kind: "guard", File: path2, Line: 2, Variable: "p"}},
	}
	res2 := New(s2, path2).Verify(context.Background(), &c2)
	if res2.State != StateUnknown {
		t.Fatalf("null-unsafe branch also reaches sink: state=%s, want UNKNOWN; checks=%+v", res2.State, res2.Checks)
	}
	foundGuard := false
	for _, chk := range res2.Checks {
		if chk.Kind == "guard_dominance" {
			foundGuard = true
			if chk.Status != CheckUnknown {
				t.Fatalf("guard_dominance = %s, want unknown; reason=%s", chk.Status, chk.Reason)
			}
		}
	}
	if !foundGuard {
		t.Fatalf("missing guard_dominance check: %+v", res2.Checks)
	}
}

func TestVerifyDivideByZeroRange(t *testing.T) {
	cases := []struct {
		name string
		src  string
		line int
		want State
	}{
		{
			name: "definitely zero",
			src:  "int f(int n) {\n    int d = 0;\n    return n / d;\n}\n",
			line: 3, want: StateVerified,
		},
		{
			name: "provably nonzero",
			src:  "int f(int n) {\n    int d = 1;\n    return n / d;\n}\n",
			line: 3, want: StateRefuted,
		},
		{
			name: "interval includes zero",
			src:  "int f(int n, int c) {\n    int d = 0;\n    if (c) { d = 1; }\n    return n / d;\n}\n",
			line: 4, want: StateUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, path := setup(t, tc.src)
			c := Claim{
				ClaimID: "dz-" + tc.name, VulnType: "divide-by-zero",
				Target: Target{File: path, Function: "f", Line: tc.line, Variable: "d", Statement: "return n / d;"},
			}
			res := New(s, path).Verify(context.Background(), &c)
			if res.State != tc.want {
				t.Fatalf("state=%s, want %s; checks=%+v", res.State, tc.want, res.Checks)
			}
		})
	}
}

func TestVerifyOutOfBoundsConstraint(t *testing.T) {
	src := "int f(void) {\n    char buf[4];\n    buf[5] = 0;\n}\n"
	s, path := setup(t, src)
	c := Claim{
		ClaimID: "oob", VulnType: "out-of-bounds",
		Target:      Target{File: path, Function: "f", Line: 3, Variable: "buf", Statement: "buf[5] = 0;"},
		CapacityRef: &Target{File: path, Line: 2},
		IndexExpr:   "5",
	}
	res := New(s, path).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("out-of-bounds constraint: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}
	if res.Strength != StrengthConstraintChecked {
		t.Fatalf("strength=%s, want CONSTRAINT_CHECKED", res.Strength)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "constraint" && chk.Status != CheckPass {
			t.Fatalf("constraint=%s, want pass; reason=%s", chk.Status, chk.Reason)
		}
	}
}

// Verdict-fact evidence is now bound to the finding's persisted auto-confirm
// facts, not merely to a readable source line. A fabricated ref/ID fails; a
// finding with no persisted facts degrades to UNKNOWN rather than passing.
func TestVerifyVerdictFactProvenanceBinding(t *testing.T) {
	s, path := setup(t, nullDerefSrc)
	ctx := context.Background()
	fid, err := s.InsertFinding(ctx, &db.Finding{
		RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed,
		FilePath: path, LineNumber: 3, FunctionName: "f", Variable: "p",
		Properties: `{"auto_confirm_verdict_facts":[{"token":"sink","detail":"dereference of p"}]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	base := Claim{
		ClaimID: "vf", FindingID: fid, VulnType: "null-deref",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"},
	}
	c := base
	c.Evidence = []EvidenceRef{{Kind: "verdict_fact", Ref: "sink", Provenance: path + ":3"}}
	if res := New(s, path).Verify(ctx, &c); res.State != StateVerified {
		t.Fatalf("persisted verdict_fact: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}

	c2 := base
	c2.ClaimID = "vf-bad"
	c2.Evidence = []EvidenceRef{{Kind: "verdict_fact", Ref: "fabricated@fact", Provenance: path + ":3"}}
	res := New(s, path).Verify(ctx, &c2)
	if res.State != StateRefuted {
		t.Fatalf("fabricated verdict_fact: state=%s, want REFUTED; checks=%+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "evidence_fact" && chk.Status != CheckFail {
			t.Fatalf("evidence_fact=%s, want fail; reason=%s", chk.Status, chk.Reason)
		}
	}

	// A finding with no persisted facts cannot bind a verdict_fact; it must not
	// silently pass just because the source line is readable.
	nofactID, err := s.InsertFinding(ctx, &db.Finding{
		RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed",
		FilePath: path, LineNumber: 3, FunctionName: "f", Variable: "p", ScanID: "sc_nofact",
	})
	if err != nil {
		t.Fatal(err)
	}
	c3 := base
	c3.ClaimID = "vf-nofact"
	c3.FindingID = nofactID
	c3.Evidence = []EvidenceRef{{Kind: "verdict_fact", Ref: "sink", Provenance: path + ":3"}}
	res = New(s, path).Verify(ctx, &c3)
	if res.State != StateUnknown {
		t.Fatalf("missing persisted facts: state=%s, want UNKNOWN; checks=%+v", res.State, res.Checks)
	}
}

// Program entity references (event/graph_edge) and graph-edge evidence are
// resolved against the persisted SGRE graph, not accepted by name alone.
func TestVerifyProgramEntityBindings(t *testing.T) {
	s, path := setup(t, nullDerefSrc)
	ctx := context.Background()
	file, err := s.GetFileByPath(ctx, path)
	if err != nil || file == nil {
		t.Fatalf("get file: %v", err)
	}
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 3, Column: 12})
	if err != nil {
		t.Fatal(err)
	}
	eventID, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "DEREFERENCE", LocationID: locID, Properties: `{"variable":"p"}`})
	if err != nil {
		t.Fatal(err)
	}
	n1, err := s.GetOrCreateGraphNode(ctx, "function", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	n2, err := s.GetOrCreateGraphNode(ctx, "function", 2, "")
	if err != nil {
		t.Fatal(err)
	}
	edgeID, err := s.InsertGraphEdge(ctx, &db.GraphEdge{SrcID: n1, DstID: n2, EdgeType: "CALL"})
	if err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "entities", VulnType: "null-deref",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"},
		Entities: []ProgramEntity{
			{Kind: "function", Name: "f"},
			{Kind: "variable", Name: "p"},
			{Kind: "event", ID: eventID, Name: "DEREFERENCE"},
			{Kind: "graph_edge", ID: edgeID, Name: "CALL"},
		},
		Evidence: []EvidenceRef{{Kind: "graph_edge", Ref: fmt.Sprintf("CALL:%d", edgeID), Provenance: path + ":3"}},
	}
	if res := New(s, path).Verify(ctx, &c); res.State != StateVerified {
		t.Fatalf("real event/graph entities: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}

	c2 := c
	c2.ClaimID = "entities-fake"
	c2.Entities = []ProgramEntity{{Kind: "event", ID: 999999}}
	c2.Evidence = nil
	res := New(s, path).Verify(ctx, &c2)
	if res.State != StateRefuted {
		t.Fatalf("fake event entity: state=%s, want REFUTED; checks=%+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "program_entity" && chk.Status != CheckFail {
			t.Fatalf("program_entity=%s, want fail; reason=%s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifyProvenanceMacroFieldGlobalArray(t *testing.T) {
	src := "int f(int *p) {\n    return *p;\n}\n#define LIMIT 4\nstruct S { int field; };\nint g[4];\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, err := s.GetFileByPath(ctx, path)
	if err != nil || file == nil {
		t.Fatalf("get file: %v", err)
	}
	if _, err := s.InsertFileScopeVariable(ctx, &db.FileScopeVariable{FileID: file.ID, Name: "g", DeclarationLine: 6}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "provenance", VulnType: "null-deref",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "p", Statement: "return *p;"},
		Evidence: []EvidenceRef{
			{Kind: "macro", Ref: "LIMIT", Provenance: path + ":4"},
			{Kind: "field", Ref: "field", Provenance: path + ":5"},
			{Kind: "global_array", Ref: "g", Provenance: path + ":6"},
		},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified {
		t.Fatalf("macro/field/global_array provenance: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "evidence_fact" && chk.Status != CheckPass {
			t.Fatalf("evidence_fact=%s, want pass; reason=%s", chk.Status, chk.Reason)
		}
	}
}
