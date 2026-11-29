package planner

import "fmt"

func init() {
	RegisterVulnType(&VulnTypeSpec{
		Name:             "blocking-while-locked",
		CWE:              "CWE-662",
		SeedEventType:    "BLOCKING_WHILE_LOCKED",
		EvidenceType:     "BLOCKING_WHILE_LOCKED",
		DefaultSuspicion: "suspected",
		FilterFactories:  chainDefault(),
		// No shape is auto-confirmed: the pipeline proves only that a
		// blocking-capable call is DEFINITELY reached with the lock held (the
		// must-hold fact). Whether that call actually blocks — and for how long
		// — depends on socket flags, file type, timeout arguments and runtime
		// context the name match cannot see, so the AI judges the call site.
		Categories: []string{"network_io", "file_io", "process_wait", "thread_wait", "sync_wait", "event_wait"},
		BuildVerdictFacts: func(c Candidate) []VerdictFact {
			return buildBlockingWhileLockedVerdictFacts(c)
		},
		BuildEvidence: func(c Candidate) []EvidenceFragment {
			frags := []EvidenceFragment{
				{Type: "blocking_call", Role: "sink", Detail: fmt.Sprintf("%s() is called while lock %s is held in %s at line %d", c.APIName, c.Mutex, c.FunctionName, c.Line)},
			}
			if c.LockLine > 0 {
				frags = append(frags, EvidenceFragment{Type: "lock_site", Role: "source", Detail: fmt.Sprintf("%s acquired at line %d", c.Mutex, c.LockLine)})
			}
			if c.UnlockLine > 0 {
				frags = append(frags, EvidenceFragment{Type: "unlock_site", Role: "condition", Detail: fmt.Sprintf("%s released at line %d", c.Mutex, c.UnlockLine)})
			}
			frags = append(frags, EvidenceFragment{Type: "call_path", Role: "path", Detail: fmt.Sprintf("function %s is reachable from an entry point", c.FunctionName)})
			return frags
		},
		ReviewAssumptions: []string{
			"The lock is held on every path reaching the blocking call (the detector's must-hold analysis)",
			"A name match in the blocking API catalog is a signal, not proof that the call blocks",
		},
		RequiredEvidence: []string{"lock acquisition site", "blocking call site", "lock release site (when determinable)", "the blocking API category"},
		KnownLimitations: []string{
			"A blocking call wrapped in a helper function is not traced into the caller yet (the detector sees only calls directly in the locking function)",
			"A lock object passed through a pointer alias is tracked by its textual name, so two names for the same lock may be treated as distinct",
			"A finite non-zero timeout is still flagged (a bounded wait can still hold the lock long enough to stall others)",
		},
	})
}

func buildBlockingWhileLockedVerdictFacts(c Candidate) []VerdictFact {
	facts := make([]VerdictFact, 0, 4)
	if c.Mutex != "" {
		facts = append(facts, VerdictFact{Token: "held-lock@" + c.Mutex, Detail: fmt.Sprintf("lock %s is definitely held on every path to the call", c.Mutex)})
	}
	if c.LockLine > 0 {
		facts = append(facts, VerdictFact{Token: "lock-line@" + lineStr(c.LockLine), Detail: fmt.Sprintf("%s is acquired at line %d", c.Mutex, c.LockLine)})
	}
	if c.UnlockLine > 0 {
		facts = append(facts, VerdictFact{Token: "unlock-line@" + lineStr(c.UnlockLine), Detail: fmt.Sprintf("%s is released at line %d", c.Mutex, c.UnlockLine)})
	}
	if c.Category != "" {
		facts = append(facts, VerdictFact{Token: "blocking-reason@" + c.Category, Detail: fmt.Sprintf("the call is a %s operation, which may block or wait", blockingCategoryLabel(c.Category))})
	}
	return facts
}

func blockingCategoryLabel(category string) string {
	switch category {
	case "network_io":
		return "network I/O"
	case "file_io":
		return "file/stream I/O"
	case "process_wait":
		return "process/subprocess wait"
	case "thread_wait":
		return "thread join"
	case "sync_wait":
		return "synchronization wait"
	case "event_wait":
		return "event/sleep wait"
	}
	return category
}
