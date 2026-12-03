package planner

import (
	"sort"
	"strings"
)

// ReadableNameForCWE returns the human-readable kebab-case display name for a
// CWE identifier, derived from the vulnerability-type registry (the single
// source of truth for CWE mappings, never a parallel hardcoded map):
//
//   - a canonical CWE resolves to its owning type's name (CWE-476 →
//     "null-deref");
//   - a per-category CWE resolves to its kebab-ized category key (CWE-89 →
//     "sql-injection", CWE-758 → "shift-count-ub");
//   - a legacy CWE resolves to the historical category name it stood for
//     (CWE-326 → "undersized-key", CWE-762 → "mismatched-deallocation").
//
// It returns "" for an unknown identifier so the caller can fall back to the
// raw CWE string. Canonical CWEs are matched before category CWEs so a CWE
// that is one type's canonical AND another type's category (CWE-190 is
// integer-overflow's canonical and divide-by-zero's int_min_div category)
// keeps its canonical owner's name. Category keys are sorted so a CWE shared
// by two categories of one type (CWE-91 xml_injection / xml_xpath_injection)
// resolves deterministically to the shorter, more general name.
func ReadableNameForCWE(cwe string) string {
	norm := strings.ToUpper(strings.TrimSpace(cwe))
	if norm == "" {
		return ""
	}
	names := AllVulnTypes()

	for _, name := range names {
		spec := vulnTypeRegistry[name]
		if strings.ToUpper(spec.CWE) == norm {
			return spec.Name
		}
	}

	for _, name := range names {
		spec := vulnTypeRegistry[name]
		cats := make([]string, 0, len(spec.CategoryCWEs))
		for cat := range spec.CategoryCWEs {
			cats = append(cats, cat)
		}
		sort.Strings(cats)
		for _, cat := range cats {
			if strings.ToUpper(spec.CategoryCWEs[cat]) == norm {
				return strings.ReplaceAll(cat, "_", "-")
			}
		}
	}

	return legacyCWEDisplayName(norm)
}

// legacyCWEDisplayName names the historical CWEs that carry no category key in
// the registry (they are persisted for backward compatibility only, never
// emitted by the current detectors).
func legacyCWEDisplayName(cwe string) string {
	switch cwe {
	case "CWE-326":
		return "undersized-key"
	case "CWE-338":
		return "weak-random"
	case "CWE-762":
		return "mismatched-deallocation"
	}
	return ""
}
