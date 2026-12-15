package registry

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BakeLens/crust/internal/hookutil"
	"github.com/BakeLens/crust/internal/mcpdiscover"
)

func TestNativeHookLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "KIMI_CODE_HOME", "KIMI_SHARE_DIR", "KIRO_HOME", "VIBE_HOME", "PATH"} {
		t.Setenv(key, "")
	}
	r := &Registry{}
	// Use the real MCP and hook targets, excluding OS-level integrations.
	for _, target := range Default.targets {
		if target.Name() == string(mcpdiscover.ClientGeminiCLI) || target.Name() == string(mcpdiscover.ClientQwenCode) || target.Name() == "Claude Code (hooks)" {
			r.Register(target)
		}
	}
	r.RegisterCLIHooks("", false)
	bin := filepath.Join(home, "bin", "crust")
	r.PatchAll(0, bin)
	for _, p := range hookutil.Profiles() {
		if p.Available() || p.Installed() {
			t.Fatalf("created absent %s", p.Name)
		}
		if err := os.MkdirAll(filepath.Dir(p.Path()), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookutil.Kimi.Path(), []byte("# existing Kimi profile\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const original = `{"mcpServers":{"example":{"command":"node","args":["example.js"]}},"other":true}`
	for _, p := range []hookutil.Profile{hookutil.Qwen, hookutil.Gemini} {
		if err := os.WriteFile(p.Path(), []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r.PatchAll(0, bin)
	for _, p := range hookutil.Profiles() {
		if !p.Installed() || !r.IsPatched(p.Name+" (hooks)") {
			t.Errorf("missing hook for %s", p.Name)
		}
	}
	for _, p := range []hookutil.Profile{hookutil.Qwen, hookutil.Gemini} {
		if !r.IsPatched(p.Name) {
			t.Errorf("no MCP wrap for %s", p.Name)
		}
	}
	r.RestoreAll()
	for _, p := range hookutil.Profiles() {
		if p.Installed() {
			t.Errorf("stale hook for %s", p.Name)
		}
	}
	for _, p := range []hookutil.Profile{hookutil.Qwen, hookutil.Gemini} {
		if data, err := os.ReadFile(p.Path()); err != nil || string(data) != original {
			t.Errorf("%s restore: %s (%v)", p.Name, data, err)
		}
	}
}
