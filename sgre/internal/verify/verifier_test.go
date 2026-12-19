//go:build !nosqlite

package verify

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

const nullDerefSrc = "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"

// setup builds an in-memory SQLite store indexing one source file with one
// function and one pointer variable, mirroring what a scan would persist.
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

	fileID, err := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: 4})
	if err != nil {
		t.Fatal(err)
	}
	fnID, err := s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertVariable(context.Background(), &db.Variable{FunctionID: fnID, Name: "p", IsPointer: true}); err != nil {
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

func TestVerifyGuardCounterevidenceReal(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 2, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED (the cited guard is a real fact); checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "counterevidence" && chk.Status != CheckPass {
			t.Fatalf("counterevidence check = %s, want pass; reason = %s", chk.Status, chk.Reason)
		}
	}
}

func TestVerifyGuardCounterevidenceFabricated(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	// Cite line 3 (the dereference itself) as a "guard" — it is not a guard.
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 3, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
}

func TestVerifyGuardDominance(t *testing.T) {
	s, srcPath := setup(t, nullDerefSrc)
	c := nullClaim(srcPath)
	c.Counter = []Counterevidence{{Kind: "guard", File: srcPath, Line: 2, Variable: "p"}}
	res := New(s, srcPath).Verify(context.Background(), &c)
	for _, chk := range res.Checks {
		if chk.Kind == "guard_dominance" && chk.Status != CheckPass {
			t.Fatalf("guard_dominance = %s, want pass; reason = %s", chk.Status, chk.Reason)
		}
	}
	if res.State != StateVerified {
		t.Fatalf("state = %s, want VERIFIED; checks = %+v", res.State, res.Checks)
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
	fnID, _ := s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 6})
	_, _ = s.InsertVariable(context.Background(), &db.Variable{FunctionID: fnID, Name: "p", IsPointer: true})
	_, _ = s.InsertVariable(context.Background(), &db.Variable{FunctionID: fnID, Name: "flag"})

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
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED (conditional guard does not dominate); checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "guard_dominance" && chk.Status != CheckFail {
			t.Fatalf("guard_dominance = %s, want fail; reason = %s", chk.Status, chk.Reason)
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
// variable, mirroring what a real scan persists.
func insertNullEvents(t *testing.T, s db.Store, fileID int64, nullLine, derefLine int, variable string) {
	t.Helper()
	ctx := context.Background()
	mkLoc := func(line int) int64 {
		id, err := s.InsertLocation(ctx, &db.Location{FileID: fileID, Line: line})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	nullLoc := mkLoc(nullLine)
	derefLoc := mkLoc(derefLine)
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

func claimPtr(c Claim) *Claim { return &c }
