package hookutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatResponse_Block(t *testing.T) {
	evalResult := `{"matched":true,"rule_name":"protect-persistence","severity":"critical","action":"block","message":"Blocked write to crontab"}`

	hookJSON := FormatResponse(evalResult)
	if hookJSON == "" {
		t.Fatal("expected non-empty hook JSON for a block result")
	}

	var resp struct {
		HookSpecificOutput struct {
			HookEventName            string `json:"hookEventName"`
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(hookJSON), &resp); err != nil {
		t.Fatalf("invalid hook JSON: %v\n%s", err, hookJSON)
	}

	if resp.HookSpecificOutput.HookEventName != "PreToolUse" {
		t.Errorf("hookEventName = %q, want PreToolUse", resp.HookSpecificOutput.HookEventName)
	}
	if resp.HookSpecificOutput.PermissionDecision != "deny" {
		t.Errorf("permissionDecision = %q, want deny", resp.HookSpecificOutput.PermissionDecision)
	}
	want := "Blocked by Crust rule 'protect-persistence': Blocked write to crontab"
	if resp.HookSpecificOutput.PermissionDecisionReason != want {
		t.Errorf("permissionDecisionReason = %q, want %q", resp.HookSpecificOutput.PermissionDecisionReason, want)
	}
}

func TestFormatResponse_Allow(t *testing.T) {
	if hookJSON := FormatResponse(`{"matched":false}`); hookJSON != "" {
		t.Errorf("expected empty for allow, got: %s", hookJSON)
	}
}

func TestFormatResponse_MatchedButNotBlock(t *testing.T) {
	if hookJSON := FormatResponse(`{"matched":true,"rule_name":"log-only-rule","action":"log","message":"Logged"}`); hookJSON != "" {
		t.Errorf("expected empty for action=log, got: %s", hookJSON)
	}
}

func TestFormatResponse_InvalidJSON(t *testing.T) {
	if hookJSON := FormatResponse("not{json"); hookJSON != "" {
		t.Errorf("expected empty for malformed input, got: %s", hookJSON)
	}
}

func TestFormatResponse_EmptyInput(t *testing.T) {
	if hookJSON := FormatResponse(""); hookJSON != "" {
		t.Errorf("expected empty for empty input, got: %s", hookJSON)
	}
}

func TestUninstall_SharedHookGroup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")

	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")

	// A single PreToolUse hookGroup containing both a user hook and a crust hook.
	initial := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/my-audit-hook"},
          {"type": "command", "command": "\"/usr/local/bin/crust\" evaluate-hook", "timeout": 5000}
        ]
      }
    ]
  }
}
`
	if err := os.WriteFile(settingsPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Uninstall(); err != nil {
		t.Fatalf("Uninstall() error = %v", err)
	}

	after, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(after), HookMarker) {
		t.Errorf("Uninstall() left crust hook in shared hookGroup:\n%s", string(after))
	}
	if !strings.Contains(string(after), "/usr/local/bin/my-audit-hook") {
		t.Errorf("Uninstall() removed user hook:\n%s", string(after))
	}
}
