package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/BakeLens/crust/internal/rules"
	"github.com/BakeLens/crust/internal/tui"

	"github.com/charmbracelet/lipgloss"
)

var (
	styleFaint  = lipgloss.NewStyle().Faint(true)
	levelStyles = map[string]lipgloss.Style{
		"TRACE": lipgloss.NewStyle().Foreground(lipgloss.Color("#E8C872")),
		"DEBUG": lipgloss.NewStyle().Foreground(lipgloss.Color("#F0C674")),
		"INFO":  lipgloss.NewStyle().Foreground(lipgloss.Color("#A8B545")),
		"WARN":  lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD93D")),
		"ERROR": lipgloss.NewStyle().Foreground(lipgloss.Color("#E05A3A")),
	}
)

// RenderLog writes a log line using the CLI color palette.
func RenderLog(w io.Writer, timestamp, levelStr, prefix, msg string) {
	style := levelStyles[levelStr]
	label := style.Render("[" + levelStr + "]")
	fmt.Fprintf(w, "%s %s %s %s\n",
		styleFaint.Render(timestamp), label, styleFaint.Render("["+prefix+"]"), msg)
}

// FormatLintIssues renders the CLI lint report, respecting plain output mode.
func FormatLintIssues(result rules.LintResult, showInfo bool) string {
	if tui.IsPlainMode() {
		return result.FormatIssues(showInfo)
	}
	var sb strings.Builder
	for issue := range result.VisibleIssues(showInfo) {
		icon := "?"
		switch issue.Severity {
		case rules.LintError:
			icon = tui.StyleError.Render(tui.IconCross)
		case rules.LintWarning:
			icon = tui.StyleWarning.Render(tui.IconWarning)
		case rules.LintInfo:
			icon = tui.StyleInfo.Render(tui.IconInfo)
		}
		fmt.Fprintf(&sb, "  %s %s %s: %s - %s\n", icon, tui.SeverityBadge(string(issue.Severity)), tui.StyleBold.Render(issue.RuleName), issue.Field, issue.Message)
	}
	return sb.String()
}
