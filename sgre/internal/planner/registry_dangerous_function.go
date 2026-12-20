package planner

import "fmt"

func init() {
	RegisterVulnType(&VulnTypeSpec{
		Name:             "dangerous-function",
		CWE:              "CWE-676",
		SeedEventType:    "DANGEROUS_FUNCTION",
		EvidenceType:     "DANGEROUS_FUNCTION",
		DefaultSuspicion: "suspected",
		FilterFactories:  chainDefault(),
		// A banned-function call is a POLICY finding, not a machine-proved
		// defect: whether the banned function is actually UNSAFE in context
		// (an unbounded strcpy on caller input) or SAFE (a bounded memcpy, a
		// constant-size memset, an intentional exit) needs the AI to judge the
		// surrounding code. Auto-confirming every name match flooded mature
		// codebases with false positives (Redis: 747 auto-confirmed CWE-676).
		BuildVerdictFacts: buildDangerousFunctionVerdictFacts,
		BuildEvidence: func(c Candidate) []EvidenceFragment {
			return []EvidenceFragment{
				{Type: "dangerous_function", Role: "sink", Detail: fmt.Sprintf("call to banned %s() (%s) at line %d in function %s", c.VariableName, c.Category, c.Line, c.FunctionName)},
				{Type: "call_path", Role: "path", Detail: fmt.Sprintf("function %s is reachable from entry", c.FunctionName)},
			}
		},
	})
}

// buildDangerousFunctionVerdictFacts renders the decisive facts for a
// dangerous-function candidate: the detector category and banned API name plus
// the call's expression. The AI classifies from these + the whole-function Code
// Context without opening the raw source.
//
// The policy@<category> token is the key signal: process_exit is the
// policy-flagged category, while assert_usage needs the AI to judge whether the
// assert guards caller input (a defect) or an internal invariant (fine). Every
// category is still a policy finding, not a memory-safety proof.
func buildDangerousFunctionVerdictFacts(c Candidate) []VerdictFact {
	facts := make([]VerdictFact, 0, 4)
	if c.Category != "" {
		facts = append(facts, VerdictFact{
			Token:  "policy@" + c.Category,
			Detail: "the banned-function POLICY category: " + c.Category + " (process_exit is the policy-flagged category; assert_usage needs intent judgment; there is no banned_function category)",
		})
	}
	if c.VariableName != "" {
		facts = append(facts, VerdictFact{
			Token:  "api@" + c.VariableName,
			Detail: "the banned/obsolete function being called",
		})
	}
	return facts
}
