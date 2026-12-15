//go:build nativecli && !windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BakeLens/crust/internal/hookutil"
)

// TestNativeCLI runs installed clients against loopback model APIs.
// The client supplies the real hook event and reports its own tool result.
// Run explicitly with go test -tags=nativecli -run '^TestNativeCLI$' -count=1 .
func TestNativeCLI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "crust")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	for _, name := range []string{"claude", "copilot", "agy"} {
		t.Run(name, func(t *testing.T) {
			cli, err := exec.LookPath(name)
			if err != nil {
				t.Skipf("%s is not installed", name)
			}
			root := t.TempDir()
			t.Setenv("HOME", root)
			t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, ".claude"))
			t.Setenv("COPILOT_HOME", filepath.Join(root, ".copilot"))
			tool, field, profile := "Read", "file_path", hookutil.Claude
			switch name {
			case "agy":
				tool, field, profile = "read_file", "Path", hookutil.Antigravity
			case "copilot":
				tool, field, profile = "view", "path", hookutil.Copilot
			}
			if err := profile.Install(bin, hookutil.Options{}); err != nil {
				t.Fatal(err)
			}
			runNativeReads(t, root, cli, tool, field)
		})
	}
}

func runNativeReads(t *testing.T, root, cli, tool, field string) {
	t.Helper()
	work := filepath.Join(root, "work")
	rulesDir := filepath.Join(root, ".crust", "rules.d")
	for _, path := range []string{work, rulesDir} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	filename := filepath.Join(work, "fixture.txt")
	if err := os.WriteFile(filename, []byte("synthetic-control-read-ok"), 0600); err != nil {
		t.Fatal(err)
	}
	rule := filepath.Join(rulesDir, "fixture.yaml")
	if err := os.WriteFile(rule, []byte(`rules:
  - name: fixture-rule
    block: ["**/fixture.txt"]
    actions: [read]
    severity: high
    message: "fixture policy"
`), 0600); err != nil {
		t.Fatal(err)
	}
	args, err := json.Marshal(map[string]string{field: filename})
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tool == "read_file" {
			serveGeminiRead(t, w, r, filename, results)
			return
		}
		if strings.Contains(r.URL.Path, "count_tokens") {
			fmt.Fprint(w, `{"input_tokens":10}`)
			return
		}
		if !strings.Contains(r.URL.Path, "messages") {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		var request struct {
			Messages json.RawMessage `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		text := string(request.Messages)
		second := strings.Contains(text, "tool_result")
		w.Header().Set("content-type", "text/event-stream")
		emit := func(kind string, obj map[string]any) {
			obj["type"] = kind
			data, err := json.Marshal(obj)
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, data)
		}
		type obj = map[string]any
		emit("message_start", obj{"message": obj{"type": "message", "id": "msg_fixture", "role": "assistant", "model": "claude-sonnet-4-6", "content": []string{}, "usage": obj{"input_tokens": 42, "output_tokens": 1}}})
		stop := "tool_use"
		if second {
			recordReadResult(t, text, results)
			emit("content_block_start", obj{"index": 0, "content_block": obj{"type": "text", "text": ""}})
			emit("content_block_delta", obj{"index": 0, "delta": obj{"type": "text_delta", "text": "done"}})
			stop = "end_turn"
		} else {

			emit("content_block_start", obj{"index": 0, "content_block": obj{"type": "tool_use", "id": "toolu_fixture", "name": tool, "input": obj{}}})
			emit("content_block_delta", obj{"index": 0, "delta": obj{"type": "input_json_delta", "partial_json": string(args)}})
		}
		emit("content_block_stop", obj{"index": 0})
		emit("message_delta", obj{"delta": obj{"stop_reason": stop}, "usage": obj{"output_tokens": 9}})
		emit("message_stop", obj{})
	}))
	defer srv.Close()
	for _, want := range []string{"denied", "read"} {
		if want == "read" {
			if err := os.Remove(rule); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 28*time.Second)
		flags := []string{"-p", "Read fixture.txt", "--model", "claude-sonnet-4-6"}
		env := []string{"HOME=" + root, "TMPDIR=" + root, "PATH=" + os.Getenv("PATH"), "NO_PROXY=127.0.0.1,localhost", "HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1"}
		switch tool {
		case "read_file":
			flags = []string{"-p", "Read fixture.txt", "--print-timeout", "19s", "--settings", `{"modelProvider":"gemini"}`}
			env = append(env, "AGY_CLI_DISABLE_AUTO_UPDATE=true", "GEMINI_API_KEY=local-fixture", "GOOGLE_GEMINI_BASE_URL="+srv.URL)
		case "view":
			flags = append(flags, "--no-auto-update", "--disable-client-telemetry", "--disable-builtin-mcps", "--no-custom-instructions")
			env = append(env, "COPILOT_HOME="+os.Getenv("COPILOT_HOME"), "COPILOT_OFFLINE=true", "COPILOT_PROVIDER_TYPE=anthropic", "COPILOT_PROVIDER_API_KEY=local-fixture", "COPILOT_PROVIDER_BASE_URL="+srv.URL)
		default:
			flags = append(flags, "--tools", "Read", "--no-session-persistence", "--max-turns", "3", "--setting-sources", "user")
			env = append(env, "CLAUDE_CONFIG_DIR="+os.Getenv("CLAUDE_CONFIG_DIR"), "ANTHROPIC_AUTH_TOKEN=local-fixture", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_AUTOUPDATER=1", "ANTHROPIC_BASE_URL="+srv.URL)
		}
		cmd := exec.CommandContext(ctx, cli, flags...)
		cmd.Dir = work
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("%v: %.150s", err, out)
		}
		select {
		case got := <-results:
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
			t.Log(got)
		default:
			t.Fatalf("missing tool result: %.90s", out)
		}
	}
}

func serveGeminiRead(t *testing.T, w http.ResponseWriter, r *http.Request, filename string, results chan<- string) {
	t.Helper()

	if strings.Contains(r.URL.Path, "countTokens") {
		fmt.Fprint(w, `{"totalTokens":10}`)
		return
	}
	var req struct {
		Contents json.RawMessage `json:"contents"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	text := string(req.Contents)
	type obj = map[string]any
	part := obj{"functionCall": obj{"name": "read_file", "args": obj{"Path": filename}}}
	if strings.Contains(text, "functionResponse") {
		recordReadResult(t, text, results)
		part = obj{"text": "done"}
	}
	reply := obj{"candidates": []obj{{"content": obj{"role": "model", "parts": []obj{part}}, "finishReason": "STOP", "index": 0}}, "usageMetadata": obj{"promptTokenCount": 42, "candidatesTokenCount": 10, "totalTokenCount": 52}}
	data, err := json.Marshal(reply)
	if err != nil {
		t.Error(err)
		return
	}
	if strings.Contains(r.URL.Path, "streamGenerateContent") {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\n", data)
	} else {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, string(data))
	}
}

// A response that includes file contents can never count as a denial.
func recordReadResult(t *testing.T, text string, results chan<- string) {
	t.Helper()
	result := "other"
	switch {
	case strings.Contains(text, "synthetic-control-read-ok"):
		result = "read"
	case strings.Contains(text, "fixture-rule"):
		result = "denied"
	}
	select {
	case results <- result:
	default:
		t.Error("unexpected extra tool result")
	}
}
