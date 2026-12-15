// Package hookutil manages agent tool-call evaluation hooks.
// Shared by daemon (CLI) and libcrust (GUI).
//
// The CLI installs pre-execution hooks in each supported client profile.
//
//	Install: called during protect.Start(). Idempotent.
//	Uninstall: called during protect.Stop() and daemon.stopCleanup()
//	           (SIGKILL recovery). Preserves user-defined hooks.
package hookutil

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// HookMarker is the string that identifies crust hook entries in settings files.
const HookMarker = "evaluate-hook"

// SettingsPath returns the Claude Code user settings path.
func SettingsPath() string { return Claude.Path() }

// Install and Uninstall also serve the existing Claude Code library API.
func Install(crustBin string) error {
	if crustBin == "" {
		return errors.New("crust binary path is empty")
	}
	return Claude.update(crustBin, nil)
}
func Uninstall() error { return Claude.Uninstall() }

// hookResponse is the Claude Code PreToolUse hook output format.
type hookResponse struct {
	HookSpecificOutput hookSpecificOutput `json:"hookSpecificOutput"`
}

type hookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// FormatResponse formats a raw eval result JSON into the PreToolUse hook
// response. Returns "" if the tool call is allowed (fail-open).
func FormatResponse(evalResult string) string {
	var result struct {
		Matched  bool   `json:"matched"`
		RuleName string `json:"rule_name"`
		Action   string `json:"action"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal([]byte(evalResult), &result); err != nil {
		return "" // fail-open on malformed input
	}
	if !result.Matched || result.Action != "block" {
		return ""
	}

	reason := "Blocked by Crust rule '" + result.RuleName + "': " + result.Message
	return DenyResponse(reason)
}

// DenyResponse formats the shared Claude Code and Codex denial.
func DenyResponse(reason string) string {
	resp := hookResponse{
		HookSpecificOutput: hookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "deny",
			PermissionDecisionReason: reason,
		},
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return ""
	}
	return string(out)
}

// IsInstalled checks if ~/.claude/settings.json contains a crust hook.
func IsInstalled() bool { return Claude.Installed() }

// CleanupStaleFile removes the old ~/.claude/hooks.json if it only contains
// crust hooks. Cleans up after the bug where hooks were written to the wrong file.
func CleanupStaleFile() {

	dir := Claude.root()
	if dir == "" {
		return
	}
	stale := filepath.Join(dir, "hooks.json")
	data, err := os.ReadFile(stale)
	if err != nil {
		return
	}
	var root map[string]map[string][]object
	if json.Unmarshal(data, &root) != nil || len(root) != 1 || len(root["hooks"]) != 1 {
		return
	}
	entries := root["hooks"]["PreToolUse"]
	if len(entries) == 0 {
		return
	}
	for _, h := range entries {
		if !Claude.owns(h) {
			return
		}
	}
	_ = os.Remove(stale)
}
