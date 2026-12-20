//go:build !nosqlite

package verify

import (
	"context"
	"fmt"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

func TestVerifyExpressionWitnessForRegisteredTypes(t *testing.T) {
	src := "int f(void) {\n    int x = 1;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 8})
	if err != nil {
		t.Fatal(err)
	}
	for vt, eventType := range expressionWitnessTypes {
		spec, err := planner.GetVulnTypeSpec(vt)
		if err != nil {
			t.Fatalf("spec %s: %v", vt, err)
		}
		props := `{"expression":"1","category":"event_expression"}`
		if len(spec.Categories) > 0 {
			props = fmt.Sprintf(`{"expression":"1","category":%q}`, spec.Categories[0])
		}
		if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: eventType, LocationID: locID, Properties: props}); err != nil {
			t.Fatalf("%s: insert event: %v", vt, err)
		}
	}
	for vt := range expressionWitnessTypes {
		c := Claim{
			ClaimID: "expr-" + vt, VulnType: vt,
			Target: Target{File: path, Function: "f", Line: 2, Variable: "x", Statement: "int x = 1;"},
		}
		res := New(s, path).Verify(ctx, &c)
		if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
			t.Fatalf("%s: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", vt, res.State, res.Strength, res.Checks)
		}
	}
}
