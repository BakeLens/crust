package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/BakeLens/crust/internal/hookutil"
	"github.com/BakeLens/crust/internal/rules"
)

// Keep native tool inputs local. Only a deny produces a decision, leaving
// the client's own permission checks intact for everything else.
func runEvaluateHook(args []string, input io.Reader, output, diagnostics io.Writer) int {
	client := "claude" // Legacy Claude hooks pass no arguments.
	if len(args) > 0 {
		client, args = args[0], args[1:]
	}
	switch client {
	case "claude", "codex", "copilot", "qwen", "gemini", "kimi", "kiro-cli", "vibe", "agy":
	default:
		return 0
	}
	fs := flag.NewFlagSet("evaluate-hook", flag.ContinueOnError)
	flags := registerCommonFlags(fs)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 0
	}

	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || len(data) > limit {
		return 0
	}
	calls := nativeToolCalls(data, client)
	if len(calls) == 0 {
		return 0
	}
	cfg := flags.loadRules()
	if !cfg.Enabled {
		return 0
	}
	engine := flags.newEngine("evaluate-hook", cfg, true)
	defer engine.Close()
	for _, call := range calls {
		result := engine.Evaluate(call)
		if !result.Matched || result.Action != rules.ActionBlock {
			continue
		}
		reason := "Blocked by Crust rule '" + result.RuleName + "': " + result.Message
		var err error
		switch client {
		case "copilot":
			err = json.NewEncoder(output).Encode(map[string]string{"permissionDecision": "deny", "permissionDecisionReason": reason})
		case "kiro-cli":
			fmt.Fprintln(diagnostics, reason)
			return 2
		case "gemini", "vibe", "agy":
			err = json.NewEncoder(output).Encode(map[string]string{"decision": "deny", "reason": reason})
		default:
			_, err = fmt.Fprintln(output, hookutil.DenyResponse(reason))
		}
		if err != nil {
			fmt.Fprintln(diagnostics, "crust evaluate-hook: cannot write denial:", err)
		}
		return 0
	}
	if client == "gemini" {
		fmt.Fprintln(output, "{}")
	}
	return 0
}

func nativeToolCalls(data []byte, client string) []rules.ToolCall {
	var event struct {
		ToolCall struct {
			Name string          `json:"name"`
			Args json.RawMessage `json:"args"`
		} `json:"toolCall"`
		Name         string          `json:"tool_name"`
		Input        json.RawMessage `json:"tool_input"`
		CopilotName  string          `json:"toolName"`
		CopilotInput json.RawMessage `json:"toolArgs"`
	}
	if json.Unmarshal(data, &event) != nil {
		return nil
	}
	name, input := event.Name, event.Input
	switch client {
	case "agy":
		name, input = event.ToolCall.Name, event.ToolCall.Args
	case "copilot":
		name, input = event.CopilotName, event.CopilotInput
		// Older Copilot versions encode the argument object as a JSON string.
		if len(input) > 0 && input[0] == '"' {
			var raw string
			if json.Unmarshal(input, &raw) != nil {
				return nil
			}
			input = json.RawMessage(strings.TrimSpace(raw))
		}
		switch name {
		case "view":
			name = "Read"
		case "create":
			name = "Write"
		case "str_replace", "str_replace_editor":
			name = "Edit"
		}
	}
	if name == "" || len(input) == 0 || input[0] != '{' || !json.Valid(input) {
		return nil
	}
	switch client {
	case "agy":
		switch name {
		case "edit_file":
			// Antigravity's Target is text to replace, not a second file path.
			var edit struct {
				Path        string `json:"Path"`
				Replacement string `json:"Replacement"`
			}
			if json.Unmarshal(input, &edit) != nil {
				return nil
			}
			data, err := json.Marshal(map[string]string{"path": edit.Path, "new_string": edit.Replacement})
			if err != nil {
				return nil
			}
			input = data
		case "call_mcp_tool":
			var mcp struct {
				Name string          `json:"ToolName"`
				Args json.RawMessage `json:"Arguments"`
			}
			if json.Unmarshal(input, &mcp) == nil && mcp.Name != "" && len(mcp.Args) > 0 && mcp.Args[0] == '{' {
				// Keep the native wrapper visible to policies on the server or tool name.
				return []rules.ToolCall{{Name: name, Arguments: input}, {Name: mcp.Name, Arguments: mcp.Args}}
			}
		}
	case "kimi":
		switch name {
		case "WriteFile":
			name = "Write"
		case "StrReplaceFile":
			name = "Edit"
		case "ReadFile", "ReadMediaFile":
			name = "Read"
		}
	case "vibe":
		name = strings.TrimPrefix(name, "file_system.")
		if name == "search_replace" {
			name = "Edit"
		}
	case "kiro-cli":
		switch name {
		case "fs_write":
			name = "Write"
		case "fs_read":
			name = "Read"
		case "execute_bash", "execute_pwsh":
			name = "Bash"
		}
	case "gemini", "qwen":
		switch name {
		case "run_shell_command":
			name = "Bash"
		case "replace":
			name = "Edit"
		}
	}
	if client == "codex" && name == "apply_patch" {
		var patch struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &patch) == nil && strings.HasPrefix(strings.TrimSpace(patch.Command), "*** Begin Patch") {
			return patchCalls(patch.Command)
		}
	}
	return []rules.ToolCall{{Name: name, Arguments: input}}
}

// Codex places the entire patch in command. Evaluate the targets separately
// so the diff body is never interpreted as a shell command.
func patchCalls(patch string) []rules.ToolCall {
	var calls []rules.ToolCall
	for line := range strings.SplitSeq(patch, "\n") {
		header, path, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok || path == "" {
			continue
		}
		name := "apply_patch"
		switch header {
		case "*** Add File", "*** Update File", "*** Move to":
		case "*** Delete File":
			name = "delete_file"
		default:
			continue
		}
		data, err := json.Marshal(map[string]string{"file_path": path})
		if err != nil {
			return nil
		}
		calls = append(calls, rules.ToolCall{Name: name, Arguments: data})
	}
	return calls
}
