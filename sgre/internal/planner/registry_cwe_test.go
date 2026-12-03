package planner

import (
	"context"
	"strings"
	"testing"
)

func TestActiveVulnTypes_DisabledSwitch(t *testing.T) {
	all := AllVulnTypes()
	if len(all) == 0 {
		t.Fatal("registry must not be empty")
	}

	// nil/empty disabled set = all types, unchanged.
	if got := ActiveVulnTypes(nil); len(got) != len(all) {
		t.Fatalf("ActiveVulnTypes(nil) = %d types, want %d", len(got), len(all))
	}

	disabled := map[string]bool{"path-traversal": true, "divide-by-zero": true}
	active := ActiveVulnTypes(disabled)
	if len(active) != len(all)-2 {
		t.Fatalf("ActiveVulnTypes(2 disabled) = %d types, want %d", len(active), len(all)-2)
	}
	activeSet := make(map[string]bool, len(active))
	for _, n := range active {
		activeSet[n] = true
	}
	if activeSet["path-traversal"] || activeSet["divide-by-zero"] {
		t.Errorf("disabled types must be removed: %v", active)
	}
	// Every active type is still a registered type.
	for _, n := range active {
		if CWEForType(n) == "" {
			t.Errorf("active type %q is not registered", n)
		}
	}
	// Disabling an unknown name must be a no-op (it matches no registered type).
	if got := ActiveVulnTypes(map[string]bool{"does-not-exist": true}); len(got) != len(all) {
		t.Errorf("unknown disabled name must not change the list: %d vs %d", len(got), len(all))
	}
}

func TestCWEForType_AllRegisteredTypesHaveCWE(t *testing.T) {
	for _, name := range AllVulnTypes() {
		if CWEForType(name) == "" {
			t.Errorf("vuln type %q has no CWE — every VulnTypeSpec must set CWE", name)
		}
	}
}

func TestCWEForType_KnownMappings(t *testing.T) {
	cases := []struct{ vuln, cwe string }{
		{"null-deref", "CWE-476"},
		{"buffer-overflow", "CWE-787"},
		{"out-of-bounds", "CWE-125"},
		{"divide-by-zero", "CWE-369"},
		{"unchecked-return", "CWE-252"},
		{"path-traversal", "CWE-22"},
		{"signed-compare", "CWE-681"},
		{"sizeof-misuse", "CWE-467"},
		{"injection", "CWE-78"},
	}
	for _, c := range cases {
		if got := CWEForType(c.vuln); got != c.cwe {
			t.Errorf("CWEForType(%q) = %q, want %q", c.vuln, got, c.cwe)
		}
	}
}

func TestCWEForType_UnknownTypeReturnsEmpty(t *testing.T) {
	if got := CWEForType("nonexistent"); got != "" {
		t.Errorf("CWEForType unknown type = %q, want empty", got)
	}
}

func TestTypeForCWE_RoundTrip(t *testing.T) {
	for _, name := range AllVulnTypes() {
		cwe := CWEForType(name)
		if cwe == "" {
			continue
		}
		got := TypeForCWE(cwe)
		if got != name {
			t.Errorf("TypeForCWE(CWEForType(%q)) = %q, want %q", name, got, name)
		}
	}
}

func TestTypeForCWE_CaseInsensitive(t *testing.T) {
	if got := TypeForCWE("cwe-476"); got != "null-deref" {
		t.Errorf("TypeForCWE(\"cwe-476\") = %q, want null-deref", got)
	}
}

func TestTypeForCWE_LegacyCWEs(t *testing.T) {
	cases := map[string]string{
		"CWE-89":  "injection",
		"cwe-326": "crypto-misuse",
		"CWE-338": "crypto-misuse",
	}
	for cwe, want := range cases {
		if got := TypeForCWE(cwe); got != want {
			t.Errorf("TypeForCWE(%q) = %q, want %q (legacy CWE must reverse-map)", cwe, got, want)
		}
	}
}

func TestAllCWEs_IncludesLegacyCWE89(t *testing.T) {
	cwes := AllCWEs()
	if !cwes["CWE-89"] {
		t.Error("AllCWEs() must include legacy CWE-89 for backward-compatible injection findings")
	}
	if !cwes["CWE-78"] {
		t.Error("AllCWEs() must include CWE-78 (canonical injection)")
	}
}

func TestAllCWEs_IncludesLegacyCryptoCWEs(t *testing.T) {
	cwes := AllCWEs()
	if !cwes["CWE-326"] {
		t.Error("AllCWEs() must include legacy CWE-326 (undersized key) for crypto-misuse")
	}
	if !cwes["CWE-338"] {
		t.Error("AllCWEs() must include legacy CWE-338 (weak PRNG) for crypto-misuse")
	}
	if !cwes["CWE-327"] {
		t.Error("AllCWEs() must include CWE-327 (canonical crypto-misuse)")
	}
}

func TestAllCWEs_ContainsAll20CanonicalCWEs(t *testing.T) {
	cwes := AllCWEs()
	expected := []string{
		"CWE-476", "CWE-787", "CWE-125", "CWE-401", "CWE-78",
		"CWE-404", "CWE-457", "CWE-416", "CWE-415", "CWE-134",
		"CWE-190", "CWE-362", "CWE-798", "CWE-667", "CWE-662", "CWE-327",
		"CWE-369", "CWE-252", "CWE-22", "CWE-681", "CWE-467", "CWE-686", "CWE-843",
		"CWE-88", "CWE-91", "CWE-93", "CWE-117",
		"CWE-562", "CWE-761", "CWE-484", "CWE-478", "CWE-762",
		"CWE-758", "CWE-732", "CWE-1284", "CWE-835",
	}
	for _, cwe := range expected {
		if !cwes[cwe] {
			t.Errorf("AllCWEs() missing %q", cwe)
		}
	}
}

func TestAllCWEs_CountIs25CanonicalPlus3LegacyPlus4CategoryCWEs(t *testing.T) {
	cwes := AllCWEs()
	// 33 canonical + 4 legacy (CWE-89, CWE-326, CWE-338, CWE-762) + 8 category
	// CWEs (CWE-88, CWE-91, CWE-93, CWE-117, CWE-478, CWE-758, CWE-732, CWE-754)
	// + CWE-606 (loop-bound's unchecked_input_bound) = 45. CWE-484 and CWE-834
	// dedupe with their type's canonical CWE.
	if len(cwes) != 45 {
		t.Errorf("AllCWEs() has %d entries, want 45 (33 canonical + 4 legacy + 8+1 category CWEs)", len(cwes))
	}
}

func TestCryptoMisuse_CategoryConfidence(t *testing.T) {
	spec, err := GetVulnTypeSpec("crypto-misuse")
	if err != nil {
		t.Fatal(err)
	}
	// weak_algorithm / weak_random / undersized_key name a primitive that IS
	// weak, but whether that is a SECURITY defect depends on context, so there
	// is no confirmed override — everything falls back to the suspected default.
	if spec.DefaultSuspicion != "suspected" {
		t.Errorf("crypto-misuse default suspicion = %q, want suspected", spec.DefaultSuspicion)
	}
	for _, category := range []string{"weak_algorithm", "undersized_key", "weak_random"} {
		if got := spec.CategoryConfidence[category]; got != "" {
			t.Errorf("crypto-misuse category %q confidence = %q, want empty (no confirmed override)", category, got)
		}
	}
}

func TestInjection_ConvergeKey_DistinctSinks(t *testing.T) {
	spec, err := GetVulnTypeSpec("injection")
	if err != nil {
		t.Fatal(err)
	}
	// Two independent sqlite3_exec sinks in one function must not merge.
	a := Candidate{FileID: 1, FunctionName: "f", Category: "sql_injection", VariableName: "q1", Line: 10}
	b := Candidate{FileID: 1, FunctionName: "f", Category: "sql_injection", VariableName: "q2", Line: 20}
	if spec.ConvergeKey(a) == spec.ConvergeKey(b) {
		t.Errorf("distinct buffers q1/q2 must produce distinct converge keys")
	}
	// A sprintf source and its sqlite3_exec sink sharing one buffer must merge.
	src := Candidate{FileID: 1, FunctionName: "f", Category: "sql_injection", VariableName: "query", Line: 48}
	sink := Candidate{FileID: 1, FunctionName: "f", Category: "sql_injection", VariableName: "query", Line: 49}
	if spec.ConvergeKey(src) != spec.ConvergeKey(sink) {
		t.Errorf("sprintf source and sqlite3_exec sink sharing buffer must merge")
	}
}

func TestNullDeref_EvidenceRoles(t *testing.T) {
	spec, err := GetVulnTypeSpec("null-deref")
	if err != nil {
		t.Fatal(err)
	}
	frags := spec.BuildEvidence(Candidate{
		FunctionName:      "f",
		VariableName:      "p",
		Line:              42,
		HasNullableSource: true,
		IsReachable:       true,
		HasDataFlow:       true,
	})
	roles := map[string]bool{}
	for _, e := range frags {
		roles[e.Role] = true
	}
	if !roles["source"] || !roles["path"] {
		t.Errorf("null-deref evidence should carry source + path roles, got %v", roles)
	}

	def := spec.BuildEvidence(Candidate{
		FunctionName:    "f",
		VariableName:    "p",
		Line:            42,
		HasDefiniteNull: true,
	})
	for _, e := range def {
		if e.Role == "condition" {
			return
		}
	}
	t.Errorf("null-deref definite-null evidence should carry a condition role, got %+v", def)
}

func TestOutOfBounds_EvidenceCarriesBufferIndex(t *testing.T) {
	spec, err := GetVulnTypeSpec("out-of-bounds")
	if err != nil {
		t.Fatal(err)
	}
	frags := spec.BuildEvidence(Candidate{
		FunctionName: "parse",
		Line:         27,
		Array:        "buf",
		Index:        "user_len + 1",
		Size:         16,
	})
	var hasBuffer, hasIndex, hasPath bool
	for _, e := range frags {
		switch e.Type {
		case "buffer":
			hasBuffer = true
			if e.Detail != "array: buf (capacity: 16 elements)" {
				t.Errorf("buffer fragment detail = %q, want array + capacity", e.Detail)
			}
		case "index":
			hasIndex = true
			if e.Detail != "access index: user_len + 1" {
				t.Errorf("index fragment detail = %q, want the access index expression", e.Detail)
			}
		case "call_path":
			hasPath = true
		}
	}
	if !hasBuffer || !hasIndex || !hasPath {
		t.Errorf("out-of-bounds evidence should carry buffer + index + path, got buffer=%v index=%v path=%v (%+v)", hasBuffer, hasIndex, hasPath, frags)
	}

	// A heap OOB with no statically-known allocation size must not render an
	// empty capacity parenthetical.
	heap := spec.BuildEvidence(Candidate{FunctionName: "walk", Line: 9, Array: "blk", Index: "i"})
	for _, e := range heap {
		if e.Type == "buffer" && e.Detail != "array: blk" {
			t.Errorf("heap buffer detail = %q, want no capacity suffix when size is unknown", e.Detail)
		}
	}
}

func TestRegistry_SizeofMisuseCategoryConfidence(t *testing.T) {
	spec, err := GetVulnTypeSpec("sizeof-misuse")
	if err != nil {
		t.Fatal(err)
	}
	if spec.DefaultSuspicion != "suspected" {
		t.Errorf("sizeof-misuse DefaultSuspicion = %q, want suspected (backstop for unknown categories)", spec.DefaultSuspicion)
	}
	cases := map[string]string{
		"sizeof_pointer":       "suspected", // the "object size intended" context cannot be proved — stay suspected
		"sizeof_pointer_ambig": "suspected", // `**`: sizeof(p) may legitimately size an array of pointers
	}
	for category, want := range cases {
		if got := spec.CategoryConfidence[category]; got != want {
			t.Errorf("sizeof-misuse category %q confidence = %q, want %q", category, got, want)
		}
	}
}

func TestRegistry_SignedCompareCategoryConfidence(t *testing.T) {
	spec, err := GetVulnTypeSpec("signed-compare")
	if err != nil {
		t.Fatal(err)
	}
	if spec.DefaultSuspicion != "suspected" {
		t.Errorf("signed-compare DefaultSuspicion = %q, want suspected (backstop)", spec.DefaultSuspicion)
	}
	if got := spec.CategoryConfidence["signed_compare"]; got != "confirmed" {
		t.Errorf("signed-compare CategoryConfidence[signed_compare] = %q, want confirmed (declared unsigned type is provable)", got)
	}
}

func TestRegistry_UncheckedReturnChain(t *testing.T) {
	spec, err := GetVulnTypeSpec("unchecked-return")
	if err != nil {
		t.Fatal(err)
	}
	filters, err := (&Planner{}).buildFilters(context.Background(), spec)
	if err != nil {
		t.Fatalf("buildFilters: %v", err)
	}
	names := make([]string, 0, len(filters))
	for _, f := range filters {
		if f.Name() == "return_check" {
			return
		}
		names = append(names, f.Name())
	}
	t.Errorf("unchecked-return chain lacks return_check, want ReturnCheckFilter for deterministic convergence (got %v)", names)
}

func TestRegistry_BufferOverflowFormatOverflowConfidence(t *testing.T) {
	spec, err := GetVulnTypeSpec("buffer-overflow")
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.CategoryConfidence["format_overflow"]; got != "confirmed" {
		t.Errorf("buffer-overflow CategoryConfidence[format_overflow] = %q, want confirmed (constant output length provably >= capacity)", got)
	}
	if got := spec.CategoryConfidence["format_overflow_var"]; got != "suspected" {
		t.Errorf("buffer-overflow CategoryConfidence[format_overflow_var] = %q, want suspected (non-constant argument only possible, not provable)", got)
	}
}
func TestReadableNameForCWE(t *testing.T) {
	cases := map[string]string{
		// Canonical CWEs → the owning type's name (readable, unchanged).
		"CWE-476": "null-deref",
		"CWE-787": "buffer-overflow",
		"CWE-78":  "injection",
		"CWE-190": "integer-overflow",
		"CWE-484": "switch-fallthrough",
		"CWE-369": "divide-by-zero",
		"CWE-834": "loop-bound",
		// Sub-category CWEs → the kebab-ized category key (the fix: no raw
		// "CWE-89" in result.sarif).
		"CWE-89":  "sql-injection",
		"CWE-88":  "argument-injection",
		"CWE-91":  "xml-injection",
		"CWE-93":  "crlf-injection",
		"CWE-117": "log-injection",
		"CWE-478": "missing-default",
		"CWE-758": "shift-count-ub",
		"CWE-754": "secure-constraint-violation",
		"CWE-732": "world-writable-file",
		"CWE-606": "unchecked-input-bound",
		// Legacy CWEs → the historical category name they stood for.
		"CWE-326": "undersized-key",
		"CWE-338": "weak-random",
		"CWE-762": "mismatched-deallocation",
	}
	for cwe, want := range cases {
		if got := ReadableNameForCWE(cwe); got != want {
			t.Errorf("ReadableNameForCWE(%q) = %q, want %q", cwe, got, want)
		}
	}
	// Unknown / empty identifiers return "" so the caller falls back to the
	// raw CWE string rather than inventing a name.
	if got := ReadableNameForCWE("CWE-9999"); got != "" {
		t.Errorf("ReadableNameForCWE(unknown) = %q, want empty", got)
	}
	if got := ReadableNameForCWE(""); got != "" {
		t.Errorf("ReadableNameForCWE(empty) = %q, want empty", got)
	}
	if got := ReadableNameForCWE("cwe-89"); got != "sql-injection" {
		t.Errorf("ReadableNameForCWE(case-insensitive) = %q, want sql-injection", got)
	}
}

func TestCWEForCategory_Injection(t *testing.T) {
	cases := []struct {
		category string
		cwe      string
	}{
		{"command_injection", "CWE-78"},
		{"sql_injection", "CWE-89"},
		{"argument_injection", "CWE-88"},
		{"xml_xpath_injection", "CWE-91"},
		{"xml_injection", "CWE-91"},
		{"crlf_injection", "CWE-93"},
		{"log_injection", "CWE-117"},
	}
	for _, c := range cases {
		if got := CWEForCategory("injection", c.category); got != c.cwe {
			t.Errorf("CWEForCategory(\"injection\", %q) = %q, want %q", c.category, got, c.cwe)
		}
	}
}

func TestCWEForCategory_Fallback(t *testing.T) {
	if got := CWEForCategory("injection", ""); got != "CWE-78" {
		t.Errorf("CWEForCategory(\"injection\", \"\") = %q, want CWE-78 (fallback to canonical)", got)
	}
	if got := CWEForCategory("injection", "unknown_category"); got != "CWE-78" {
		t.Errorf("CWEForCategory(\"injection\", \"unknown_category\") = %q, want CWE-78 (fallback to canonical)", got)
	}
	if got := CWEForCategory("null-deref", ""); got != "CWE-476" {
		t.Errorf("CWEForCategory(\"null-deref\", \"\") = %q, want CWE-476 (nil CategoryCWEs fallback)", got)
	}
	if got := CWEForCategory("nonexistent", "command_injection"); got != "" {
		t.Errorf("CWEForCategory(\"nonexistent\", ...) = %q, want empty", got)
	}
}

func TestTypeForCWE_InjectionCategoryCWEs(t *testing.T) {
	cases := map[string]string{
		"CWE-88":  "injection",
		"CWE-91":  "injection",
		"CWE-93":  "injection",
		"CWE-117": "injection",
	}
	for cwe, want := range cases {
		if got := TypeForCWE(cwe); got != want {
			t.Errorf("TypeForCWE(%q) = %q, want %q (CategoryCWEs reverse mapping)", cwe, got, want)
		}
	}
}

func TestDivideByZero_EvidenceCarriesIntervalAndCallers(t *testing.T) {
	spec, err := GetVulnTypeSpec("divide-by-zero")
	if err != nil {
		t.Fatal(err)
	}
	frags := spec.BuildEvidence(Candidate{
		FunctionName:    "calc",
		VariableName:    "d",
		Line:            12,
		DivisorInterval: "[0, +inf)",
		DivisorCallers:  "3 direct call sites, 2 pass non-zero constants",
	})
	var hasInterval, hasCallers bool
	for _, e := range frags {
		switch e.Type {
		case "divisor_interval":
			hasInterval = true
			if e.Detail != "divisor d interval is [0, +inf) (includes 0)" {
				t.Errorf("divisor_interval detail = %q, want interval text", e.Detail)
			}
		case "param_flow":
			hasCallers = true
			if e.Detail != "divisor d is a parameter: 3 direct call sites, 2 pass non-zero constants" {
				t.Errorf("param_flow detail = %q, want caller census", e.Detail)
			}
		}
	}
	if !hasInterval || !hasCallers {
		t.Errorf("divide-by-zero evidence should carry interval + callers, got interval=%v callers=%v (%+v)", hasInterval, hasCallers, frags)
	}

	bare := spec.BuildEvidence(Candidate{FunctionName: "f", VariableName: "d", Line: 5})
	for _, e := range bare {
		if e.Type == "divisor_interval" || e.Type == "param_flow" {
			t.Errorf("candidate without interval/caller facts must not render them, got %+v", e)
		}
	}
}

// int_min_div is a CWE-190 signed overflow (INT_MIN / -1), NOT a divide-by-zero.
// Its sink evidence must say "signed integer overflow" — the shared "possible
// division by zero" wording leaked into the auto-confirmed summary/reasoning and
// mislabelled a real overflow as a divide-by-zero in result.sarif / report.md.
func TestDivideByZero_IntMinDivEvidenceWording(t *testing.T) {
	spec, err := GetVulnTypeSpec("divide-by-zero")
	if err != nil {
		t.Fatal(err)
	}
	frags := spec.BuildEvidence(Candidate{FunctionName: "im01_const_pair", Line: 2, Category: "int_min_div"})
	var sink string
	for _, e := range frags {
		if e.Role == "sink" {
			sink = e.Detail
		}
	}
	if sink == "" {
		t.Fatalf("int_min_div evidence has no sink fragment: %+v", frags)
	}
	if strings.Contains(sink, "division by zero") {
		t.Errorf("int_min_div sink must not claim a divide-by-zero: %q", sink)
	}
	if !strings.Contains(sink, "signed integer overflow") {
		t.Errorf("int_min_div sink must name the signed overflow: %q", sink)
	}

	plain := spec.BuildEvidence(Candidate{FunctionName: "f", VariableName: "d", Line: 5})
	var plainSink string
	for _, e := range plain {
		if e.Role == "sink" {
			plainSink = e.Detail
		}
	}
	if !strings.Contains(plainSink, "division by zero") {
		t.Errorf("non-int_min_div sink must keep the divide-by-zero wording: %q", plainSink)
	}
}
