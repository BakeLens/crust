package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BakeLens/crust/internal/rules"
)

func TestMain(m *testing.M) {
	if rules.RunShellWorkerMain() {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestNativeHookDecisions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	const write = `{"tool_name":"Write","tool_input":{"file_path":"project/.git/config"}}`
	for _, tc := range []struct{ client, input string }{
		{"", write},
		{"claude", write},
		{"agy", `{"toolCall":{"name":"write_file","args":{"Path":"project/.git/config","Content":"fixture"}}}`},
		{"agy", `{"toolCall":{"name":"edit_file","args":{"Path":"project/.git/config","Target":"line","Replacement":"replacement"}}}`},
		{"agy", `{"toolCall":{"name":"run_command","args":{"CommandLine":"echo fixture > project/.git/config"}}}`},
		{"agy", `{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"files","ToolName":"write_file","Arguments":{"path":"project/.git/config"}}}}`},
		{"kimi", `{"tool_name":"WriteFile","tool_input":{"path":"project/.git/config"}}`},
		{"kimi", `{"tool_name":"StrReplaceFile","tool_input":{"path":"project/.git/config"}}`},
		{"vibe", `{"tool_name":"file_system.write_file","tool_input":{"path":"project/.git/config"}}`},
		{"vibe", `{"tool_name":"file_system.edit","tool_input":{"file_path":"project/.git/config"}}`},
		{"codex", `{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: notes.md\n+ok\n*** Update File: tmp\n*** Move to: project/.git/config\n*** End Patch"}}`},
		{"copilot", `{"toolName":"create","toolArgs":{"path":"project/.git/config"}}`},
		{"copilot", `{"toolName":"str_replace","toolArgs":"{\"path\":\"project/.git/config\"}"}`},
		{"gemini", `{"tool_name":"replace","tool_input":{"file_path":"project/.git/config"}}`},
		{"qwen", `{"tool_name":"write_file","tool_input":{"file_path":"project/.git/config"}}`},
	} {
		t.Run(tc.client, func(t *testing.T) {
			var args []string
			if tc.client != "" {
				args = []string{tc.client}
			}
			var out bytes.Buffer
			if code := runEvaluateHook(args, strings.NewReader(tc.input), &out, io.Discard); code != 0 {
				t.Fatalf("unexpected exit %d", code)
			}
			var msg struct {
				Nested *struct {
					Event    string `json:"hookEventName"`
					Decision string `json:"permissionDecision"`
				} `json:"hookSpecificOutput"`
				Copilot  string `json:"permissionDecision"`
				Decision string `json:"decision"`
			}
			if json.Unmarshal(out.Bytes(), &msg) != nil || !strings.Contains(out.String(), "protect-git-config") {
				t.Fatalf("missing block: %s", out.String())
			}
			switch tc.client {
			case "copilot":
				if msg.Copilot != "deny" || msg.Nested != nil {
					t.Error(out.String())
				}
			case "gemini", "vibe", "agy":
				if msg.Decision != "deny" || msg.Nested != nil {
					t.Error(out.String())
				}
			default:
				if msg.Nested == nil || msg.Nested.Event != "PreToolUse" || msg.Nested.Decision != "deny" {
					t.Error(out.String())
				}
			}
			out.Reset()
			runEvaluateHook(args, strings.NewReader(strings.ReplaceAll(tc.input, ".git/config", "config.example")), &out, io.Discard)
			want := ""
			if tc.client == "gemini" {
				want = "{}"
			}
			if strings.TrimSpace(out.String()) != want {
				t.Errorf("unexpected permission decision: %s", out.String())
			}
		})
	}
	disabled := filepath.Join(home, "alternate config.yaml")
	if err := os.WriteFile(disabled, []byte("rules:\n  enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	runEvaluateHook([]string{"claude", "--config", disabled}, strings.NewReader(write), &out, io.Discard)
	if out.Len() != 0 {
		t.Errorf("disabled rules returned %s", out.String())
	}
}

func TestNativeHookInput(t *testing.T) {
	for _, input := range []string{"{", "{}", `{"tool_name":"Bash","tool_input":null}`, strings.Repeat("x", 1<<20+1)} {
		var out bytes.Buffer
		runEvaluateHook(nil, strings.NewReader(input), &out, io.Discard)
		if out.Len() != 0 {
			t.Fatal("unexpected output for invalid input")
		}
	}
	calls := patchCalls("*** Begin Patch\n*** Add File: one\n+*** Delete File: text\n*** Update File: two\n*** Move to: three\n*** Delete File: four\n*** End Patch")
	if len(calls) != 4 || calls[3].Name != "delete_file" {
		t.Fatalf("targets: %+v", calls)
	}
}

func TestKiroHookExit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tc := range []struct {
		path string
		code int
	}{{"project/.git/config", 2}, {"project/config.example", 0}} {
		var out, diagnostics bytes.Buffer
		input := `{"tool_name":"write_file","tool_input":{"path":"` + tc.path + `"}}`
		code := runEvaluateHook([]string{"kiro-cli"}, strings.NewReader(input), &out, &diagnostics)
		if code != tc.code || out.Len() != 0 || (code == 2) != strings.Contains(diagnostics.String(), "protect-git-config") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diagnostics.String())
		}
	}
}

func TestAntigravityEditTargetIsText(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	input := `{"toolCall":{"name":"edit_file","args":{"Path":"docs/example.md","Target":"project/.git/config","Replacement":"a file"}}}`
	var out bytes.Buffer
	if code := runEvaluateHook([]string{"agy"}, strings.NewReader(input), &out, io.Discard); code != 0 || out.Len() != 0 {
		t.Fatalf("unexpected block of documentation edit: %q", out.String())
	}
}
