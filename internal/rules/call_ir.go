package rules

import "slices"

// CallIR is the intermediate representation of one tool call. Extraction
// populates the fields, then validation normalizes text in place. Matching
// keeps resolved paths and temporary lowercase strings in a matchContext.
type CallIR struct {
	Operation     Operation   // primary operation after priority and explicit overrides
	Operations    []Operation // all operations this command performs (deduplicated)
	Paths         []string
	Hosts         []string
	Command       string // Canonical command text for matching
	Content       string // Extracted content, initially the full argument JSON
	RawJSON       string // Full re-marshaled argument JSON, normalized during validation
	RawArgs       map[string]any
	EnvVars       map[string]string // env vars set by the command (name → value)
	Evasive       bool              // true if command uses shell tricks that prevent static analysis
	EvasiveReason string            // human-readable reason for evasion detection
	ExfilRedirect bool              // true if command redirects to file + uses network exfil tool
}

// recordOperation keeps first-seen order and reports whether op is new.
func (info *CallIR) recordOperation(op Operation) bool {
	if slices.Contains(info.Operations, op) {
		return false
	}
	info.Operations = append(info.Operations, op)
	return true
}

// addOperation promotes a newly discovered operation according to priority.
func (info *CallIR) addOperation(op Operation) {
	if info.recordOperation(op) && operationPriority(op) > operationPriority(info.Operation) {
		info.Operation = op
	}
}

// addCommandOperations keeps extra capabilities available for matching
// without letting them override the command's primary classification.
func (info *CallIR) addCommandOperations(cmd *CommandInfo) {
	info.addOperation(cmd.Operation)
	for _, op := range cmd.ExtraOps {
		info.recordOperation(op)
	}
}

// forceOperation sets info.Operation regardless of priority and adds op to
// info.Operations. Use when runtime argument analysis reveals a more specific
// primary classification than the command's general category — for example,
// when interpreter -c code reads a file (OpRead overrides OpExecute), or when
// a WebFetch URL is a file:// path (OpRead overrides OpNetwork).
func (info *CallIR) forceOperation(op Operation) {
	info.Operation = op
	info.recordOperation(op)
}

// normalizeText normalizes identical content and argument JSON just once.
// Writes and edits can have distinct text, so both fields must be retained.
func (info *CallIR) normalizeText() {
	if info.Command != "" {
		info.Command = NormalizeUnicode(info.Command)
	}
	same := info.Content == info.RawJSON
	if info.Content != "" {
		info.Content = NormalizeUnicode(info.Content)
	}
	if same {
		info.RawJSON = info.Content
	} else if info.RawJSON != "" {
		info.RawJSON = NormalizeUnicode(info.RawJSON)
	}
}
