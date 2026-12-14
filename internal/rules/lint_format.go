package rules

import (
	"fmt"
	"iter"
	"strings"
)

// VisibleIssues yields lint issues in report order, optionally including info.
func (r LintResult) VisibleIssues(showInfo bool) iter.Seq[LintIssue] {
	return func(yield func(LintIssue) bool) {
		for _, issue := range r.Issues {
			if issue.Severity == LintInfo && !showInfo {
				continue
			}
			if !yield(issue) {
				return
			}
		}
	}
}

// FormatIssues returns a plain-text lint report.
func (r LintResult) FormatIssues(showInfo bool) string {
	var sb strings.Builder
	for issue := range r.VisibleIssues(showInfo) {
		var icon string
		switch issue.Severity {
		case LintError:
			icon = "X"
		case LintWarning:
			icon = "!"
		case LintInfo:
			icon = "i"
		default:
			icon = "?"
		}
		fmt.Fprintf(&sb, "  %s [%s] %s: %s - %s\n",
			icon, issue.Severity, issue.RuleName, issue.Field, issue.Message)
	}

	return sb.String()
}
