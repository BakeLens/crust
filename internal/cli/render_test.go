package cli

import (
	"strings"
	"testing"

	"github.com/BakeLens/crust/internal/rules"
	"github.com/BakeLens/crust/internal/tui"
)

func TestFormatLintIssues(t *testing.T) {
	previous := tui.IsPlainMode()
	t.Cleanup(func() { tui.SetPlainMode(previous) })
	report := rules.LintResult{Issues: []rules.LintIssue{
		{Severity: rules.LintError, RuleName: "duplicate", Field: "name", Message: "already exists"},
		{Severity: rules.LintInfo, RuleName: "extra", Field: "pattern", Message: "check pattern"},
	}}
	tui.SetPlainMode(true)
	const first = "  X [error] duplicate: name - already exists\n"
	const second = "  i [info] extra: pattern - check pattern\n"
	if got := FormatLintIssues(report, false); got != first {
		t.Errorf("plain error = %q", got)
	}
	if got := FormatLintIssues(report, true); got != first+second {
		t.Errorf("plain report = %q", got)
	}
	tui.SetPlainMode(false)
	got := FormatLintIssues(report, false)
	if !strings.Contains(got, tui.IconCross) || !strings.Contains(got, "duplicate") || strings.Contains(got, "extra") {
		t.Errorf("styled report = %q", got)
	}
	if got := FormatLintIssues(report, true); !strings.Contains(got, tui.IconInfo) || !strings.Contains(got, "extra") {
		t.Errorf("styled report with info = %q", got)
	}
}
