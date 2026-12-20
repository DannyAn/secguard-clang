//go:build !nosqlite

package verify

import (
	"context"
	"fmt"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

// A non-specialised type must bind to a real detector seed event at the target
// line. This is intentionally weaker than a dedicated constraint check, but it
// prevents a claim from passing on file/function/statement facts alone when the
// target is not an actual SGRE seed location.
func TestVerifySeedEventBinding(t *testing.T) {
	src := "int f(void) {\n    return system(\"id\");\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, err := s.GetFileByPath(ctx, path)
	if err != nil || file == nil {
		t.Fatalf("get file: %v", err)
	}
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "DANGEROUS_FUNCTION", LocationID: locID, Properties: `{}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "dangerous", VulnType: "dangerous-function",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "system", Statement: `return system("id");`},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified {
		t.Fatalf("dangerous-function with seed event: state=%s, want VERIFIED; checks=%+v", res.State, res.Checks)
	}
	found := false
	for _, chk := range res.Checks {
		if chk.Kind == "seed_event" {
			found = true
			if chk.Status != CheckPass {
				t.Fatalf("seed_event=%s, want pass; reason=%s", chk.Status, chk.Reason)
			}
		}
	}
	if !found {
		t.Fatalf("missing seed_event check: %+v", res.Checks)
	}

	if err := s.ClearSecurityEvents(ctx); err != nil {
		t.Fatal(err)
	}
	res = New(s, path).Verify(ctx, &c)
	if res.State != StateUnknown {
		t.Fatalf("missing seed event: state=%s, want UNKNOWN; checks=%+v", res.State, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "seed_event" && chk.Status != CheckUnknown {
			t.Fatalf("seed_event=%s, want unknown; reason=%s", chk.Status, chk.Reason)
		}
	}
}

// Every registered non-specialised type must have its seed event checked at the
// target line. This is the guard against silently stopping coverage at a few
// hand-picked types: adding a new registry type without a seed event or a
// dedicated constraint fails here.
func TestVerifyEveryRegisteredTypeHasStructuredCoverage(t *testing.T) {
	src := "int f(void) {\n    int *x = 0;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, err := s.GetFileByPath(ctx, path)
	if err != nil || file == nil {
		t.Fatalf("get file: %v", err)
	}
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 8})
	if err != nil {
		t.Fatal(err)
	}
	var claims []Claim
	for _, vt := range planner.AllVulnTypes() {
		spec, err := planner.GetVulnTypeSpec(vt)
		if err != nil {
			t.Fatalf("spec %s: %v", vt, err)
		}
		kind := verifierCoverageKind(vt)
		if kind != "constraint" && kind != "seed_event" {
			t.Fatalf("%s: unsupported verifier coverage kind %q", vt, kind)
		}
		if kind == "constraint" {
			continue
		}
		if spec.SeedEventType == "" {
			t.Fatalf("%s: no dedicated constraint and no seed event type", vt)
		}
		props := "{}"
		if len(spec.Categories) > 0 {
			props = fmt.Sprintf(`{"category":%q}`, spec.Categories[0])
		}
		if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: spec.SeedEventType, LocationID: locID, Properties: props}); err != nil {
			t.Fatalf("%s: insert seed event: %v", vt, err)
		}
		claims = append(claims, Claim{
			ClaimID: "cover-" + vt, VulnType: vt,
			Target: Target{File: path, Function: "f", Line: 2, Variable: "x", Statement: "int *x = 0;"},
		})
	}
	for i := range claims {
		c := claims[i]
		res := New(s, path).Verify(ctx, &c)
		if res.State != StateVerified {
			t.Fatalf("%s: state=%s, want VERIFIED; checks=%+v", c.VulnType, res.State, res.Checks)
		}
		found := false
		for _, chk := range res.Checks {
			if chk.Kind == "seed_event" && chk.Status == CheckPass {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: seed_event did not pass; checks=%+v", c.VulnType, res.Checks)
		}
	}
}

// The acceptance target is full registered-type coverage: every type must have
// a dedicated verifier path, not only the generic seed-event fallback.
func TestVerifyAllRegisteredTypesHaveDedicatedCheck(t *testing.T) {
	for _, vt := range planner.AllVulnTypes() {
		if kind := verifierCoverageKind(vt); kind != "constraint" {
			t.Errorf("%s: coverage kind = %q, want dedicated constraint", vt, kind)
		}
	}
}
