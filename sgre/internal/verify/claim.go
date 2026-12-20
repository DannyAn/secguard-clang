// Package verify implements the deterministic, LLM-free Independent
// Verification Kernel (IVK) of the Evidence-Centered Verifiable Finding design
// (docs/design/evidence-centered-verifiable-finding.md). A verifier checks a
// structured Claim against the authoritative SGRE facts in the database and the
// source files themselves, and reports which of the claim's factual assertions
// are true, false, or unresolvable. It never consults an LLM, never trusts an
// AI-supplied verification status, and never mutates a finding.
package verify

import (
	"fmt"
	"strings"
)

// SourceSnapshot binds a claim to the exact source revision it was made against.
// The verifier compares FileSHA against the index's stored checksum so a claim
// made against an older tree cannot be silently applied to a newer one.
type SourceSnapshot struct {
	RepoCommit string `json:"repo_commit,omitempty"`
	FileSHA    string `json:"file_sha,omitempty"`
}

// Target is the program location a claim is about.
type Target struct {
	File     string `json:"file"`
	Function string `json:"function"`
	Line     int    `json:"line"`
	Column   int    `json:"column,omitempty"`
	Variable string `json:"variable"`
	// Statement is the exact source statement the claim asserts lives at Line
	// (e.g. "return *p;" or "buf[i] = 0;"). The verifier checks the real source
	// line contains it, so a hallucinated statement cannot pass.
	Statement string `json:"statement,omitempty"`
}

// ProgramEntity references one authoritative SGRE entity the claim depends on.
// The verifier re-resolves the entity by ID/name in the index; a fabricated
// function/variable/event/graph_edge reference fails.
type ProgramEntity struct {
	Kind string `json:"kind"` // function | variable | event | graph_edge
	ID   int64  `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	Role string `json:"role,omitempty"`
}

// EvidenceRef is one supporting-evidence citation with its provenance. The
// verifier binds Kind/Ref to an authoritative SGRE fact: verdict_fact must
// match the FindingID's persisted auto-confirm verdict facts, graph_edge uses
// edge_type:id or a numeric edge id, and macro/field/global_array must resolve
// at Provenance (or in the target file when Provenance is omitted).
type EvidenceRef struct {
	Kind       string `json:"kind"` // verdict_fact | graph_edge | macro | field | global_array
	Ref        string `json:"ref"`
	Provenance string `json:"provenance,omitempty"` // file:line
}

// Counterevidence is one claimed counter-example the claim asserts overturns
// the defect (a guard, a caller contract, a length check, ...).
type Counterevidence struct {
	Kind        string `json:"kind"` // guard | contract | length_check
	File        string `json:"file"`
	Line        int    `json:"line"`
	Variable    string `json:"variable,omitempty"`
	Description string `json:"description,omitempty"`
}

// Obligation is one verification obligation the claim asserts, mapped to a
// per-vulnerability-type proof template (see the design doc §2.3).
type Obligation struct {
	ID string `json:"id"` // e.g. OBJECT_IDENTIFIED, SINK_LOCATED, BOUNDARY_VIOLATION
}

// Stance is the claim's position on the defect (issue #356 §4.2 claim_type).
// It fixes the READING DIRECTION of the aggregate verdict: REFUTED means the
// claim's position was overturned, so a defect_present claim refuted leans
// false-positive while a defect_absent claim refuted leans true-positive.
const (
	// StanceDefectPresent: the claim asserts the defect EXISTS (the default —
	// an auto-generated finding claim and an AI confirming a candidate both
	// take this stance).
	StanceDefectPresent = "defect_present"
	// StanceDefectAbsent: the claim asserts the defect DOES NOT hold (an AI
	// rejecting a finding on a cited guard/contract takes this stance).
	StanceDefectAbsent = "defect_absent"
)

// ValidStance reports whether s is a known stance.
func ValidStance(s string) bool {
	return s == StanceDefectPresent || s == StanceDefectAbsent
}

// Claim is a structured defect claim submitted for machine verification. It is
// the AI's assertion about WHAT the program facts are, not a free-text verdict:
// the verifier re-derives every fact from SGRE and compares.
type Claim struct {
	ClaimID   string `json:"claim_id"`
	FindingID int64  `json:"finding_id,omitempty"`
	VulnType  string `json:"vuln_type"`
	// Stance orients the verdict (see the Stance constants). Empty defaults
	// to defect_present, so pre-stance claims keep their original reading.
	Stance      string            `json:"stance,omitempty"`
	DetectorID  string            `json:"detector_id,omitempty"`
	Snapshot    SourceSnapshot    `json:"source_snapshot,omitempty"`
	Target      Target            `json:"target"`
	Entities    []ProgramEntity   `json:"program_entities,omitempty"`
	Evidence    []EvidenceRef     `json:"supporting_evidence,omitempty"`
	Counter     []Counterevidence `json:"counterevidence,omitempty"`
	Obligations []Obligation      `json:"obligations,omitempty"`
	Assumptions []string          `json:"assumptions,omitempty"`

	// CapacityRef points at the declaration that fixes the object boundary, for
	// the buffer-overflow constraint check: the verifier re-reads that line and
	// extracts the declared capacity rather than trusting a claimed number.
	CapacityRef *Target `json:"capacity_ref,omitempty"`
	// IndexExpr is the claimed access index expression for a buffer access
	// (e.g. "12" for a constant index, "i" for a symbol). A constant index is
	// checked against the capacity; a symbolic index degrades to UNKNOWN (the
	// range analysis that would settle it is P1).
	IndexExpr string `json:"index_expr,omitempty"`
}

// ValidateSchema checks the claim's required fields and shape only. It verifies
// no program fact.
func (c *Claim) ValidateSchema() error {
	if strings.TrimSpace(c.ClaimID) == "" {
		return fmt.Errorf("claim_id is required")
	}
	if c.Stance != "" && !ValidStance(c.Stance) {
		return fmt.Errorf("stance %q must be %q or %q", c.Stance, StanceDefectPresent, StanceDefectAbsent)
	}
	if strings.TrimSpace(c.VulnType) == "" {
		return fmt.Errorf("vuln_type is required")
	}
	if strings.TrimSpace(c.Target.File) == "" {
		return fmt.Errorf("target.file is required")
	}
	if strings.TrimSpace(c.Target.Function) == "" {
		return fmt.Errorf("target.function is required")
	}
	if strings.TrimSpace(c.Target.Variable) == "" {
		return fmt.Errorf("target.variable is required")
	}
	if c.Target.Line <= 0 {
		return fmt.Errorf("target.line must be positive")
	}
	return nil
}
