//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func insertLifetimeEvent(t *testing.T, s db.Store, fileID int64, eventType string, line int, props string) {
	t.Helper()
	locID, err := s.InsertLocation(context.Background(), &db.Location{FileID: fileID, Line: line, Column: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(context.Background(), &db.SecurityEvent{EventType: eventType, LocationID: locID, Properties: props}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyUseAfterFreeReachability(t *testing.T) {
	liveSrc := "int f(int *p) {\n    free(p);\n    return *p;\n}\n"
	s, path := setup(t, liveSrc)
	file, _ := s.GetFileByPath(context.Background(), path)
	insertLifetimeEvent(t, s, file.ID, "USE_AFTER_FREE", 3, `{"variable":"p","free_line":2,"use_line":3}`)
	c := Claim{
		ClaimID: "uaf-live", VulnType: "use-after-free",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "p", Statement: "return *p;"},
	}
	res := New(s, path).Verify(context.Background(), &c)
	if res.State != StateVerified {
		t.Fatalf("uaf live: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}
	if res.Strength != StrengthConstraintChecked {
		t.Fatalf("uaf live: strength=%s, want CONSTRAINT_CHECKED", res.Strength)
	}
	found := false
	for _, chk := range res.Checks {
		if chk.Kind == "lifetime_reachability" {
			found = true
			if chk.Status != CheckPass {
				t.Fatalf("lifetime_reachability=%s, want pass; reason=%s", chk.Status, chk.Reason)
			}
		}
	}
	if !found {
		t.Fatalf("missing lifetime_reachability check: %+v", res.Checks)
	}

	killedSrc := "int f(int *p) {\n    free(p);\n    p = 0;\n    return *p;\n}\n"
	s2, path2 := setup(t, killedSrc)
	file2, _ := s2.GetFileByPath(context.Background(), path2)
	insertLifetimeEvent(t, s2, file2.ID, "USE_AFTER_FREE", 4, `{"variable":"p","free_line":2,"use_line":4}`)
	c2 := Claim{
		ClaimID: "uaf-killed", VulnType: "use-after-free",
		Target: Target{File: path2, Function: "f", Line: 4, Variable: "p", Statement: "return *p;"},
	}
	res2 := New(s2, path2).Verify(context.Background(), &c2)
	if res2.State != StateRefuted {
		t.Fatalf("uaf killed: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
	c2.ClaimID = "uaf-killed-absent"
	c2.Stance = StanceDefectAbsent
	res3 := New(s2, path2).Verify(context.Background(), &c2)
	if res3.State != StateVerified || res3.FindingDirection != DirectionAgainstFinding {
		t.Fatalf("uaf killed + absent: got %s/%s, want VERIFIED/against_finding; checks=%+v", res3.State, res3.FindingDirection, res3.Checks)
	}
}

func TestVerifyDoubleFreeReachability(t *testing.T) {
	liveSrc := "int f(int *p) {\n    free(p);\n    free(p);\n}\n"
	s, path := setup(t, liveSrc)
	file, _ := s.GetFileByPath(context.Background(), path)
	insertLifetimeEvent(t, s, file.ID, "DOUBLE_FREE", 3, `{"variable":"p","first_free":2,"second_free":3}`)
	c := Claim{
		ClaimID: "df-live", VulnType: "double-free",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "p", Statement: "free(p);"},
	}
	res := New(s, path).Verify(context.Background(), &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("double-free live: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	killedSrc := "int f(int *p) {\n    free(p);\n    p = malloc(1);\n    free(p);\n}\n"
	s2, path2 := setup(t, killedSrc)
	file2, _ := s2.GetFileByPath(context.Background(), path2)
	insertLifetimeEvent(t, s2, file2.ID, "DOUBLE_FREE", 4, `{"variable":"p","first_free":2,"second_free":4}`)
	c2 := Claim{
		ClaimID: "df-killed", VulnType: "double-free",
		Target: Target{File: path2, Function: "f", Line: 4, Variable: "p", Statement: "free(p);"},
	}
	res2 := New(s2, path2).Verify(context.Background(), &c2)
	if res2.State != StateRefuted {
		t.Fatalf("double-free killed: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}
