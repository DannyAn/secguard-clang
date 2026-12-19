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

func TestVerifyWrongVariableKind(t *testing.T) {
	root := t.TempDir()
	src := "int f(int n) {\n    return n + 1;\n}\n"
	srcPath := filepath.Join(root, "c.c")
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
	fileID, _ := s.InsertFile(context.Background(), &db.File{Path: srcPath, Checksum: sha256Hex([]byte(src)), LOC: 3})
	fnID, _ := s.InsertFunction(context.Background(), &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 3})
	_, _ = s.InsertVariable(context.Background(), &db.Variable{FunctionID: fnID, Name: "n", IsPointer: false})

	c := Claim{
		ClaimID:  "k1",
		VulnType: "null-deref", // requires a pointer, but n is not one
		Target: Target{
			File:      srcPath,
			Function:  "f",
			Line:      2,
			Variable:  "n",
			Statement: "return n + 1;",
		},
	}
	res := New(s, srcPath).Verify(context.Background(), &c)
	if res.State != StateRefuted {
		t.Fatalf("state = %s, want REFUTED; checks = %+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "variable_kind" && chk.Status != CheckFail {
			t.Fatalf("variable_kind check = %s, want fail; reason = %s", chk.Status, chk.Reason)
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

func claimPtr(c Claim) *Claim { return &c }
