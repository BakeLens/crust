package hookutil

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func profileHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "KIMI_CODE_HOME", "KIMI_SHARE_DIR", "KIRO_HOME", "VIBE_HOME"} {
		t.Setenv(key, filepath.Join(home, key))
	}
	return home
}

func TestProfileRoundTrip(t *testing.T) {
	for _, p := range []Profile{Claude, Codex, Copilot, Gemini, Qwen} {
		t.Run(p.executable, func(t *testing.T) {
			home := profileHome(t)
			bin := filepath.Join(home, "test user's bin", "crust")
			opts := Options{ConfigPath: filepath.Join(home, "user's config.yaml"), DisableBuiltin: true}
			if !strings.HasPrefix(p.Path(), home+string(filepath.Separator)) {
				t.Fatal("profile escaped home")
			}
			if err := os.MkdirAll(filepath.Dir(p.Path()), 0700); err != nil {
				t.Fatal(err)
			}
			event := "PreToolUse"
			if p == Gemini {
				event = "BeforeTool"
			}
			if p == Copilot {
				event = "preToolUse"
			}
			original := `{"model":"local","id":1234567890123456789,"hooks":{"` + event + `":[{"matcher":"Bash","hooks":[{"type":"command","command":"\"/usr/bin/other\" evaluate-hook","async":true}]}],"Stop":[{"custom":"keep"}]}}`
			if p != Copilot {
				if err := os.WriteFile(p.Path(), []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.Install(bin, opts); err != nil {
				t.Fatal(err)
			}
			first, err := os.ReadFile(p.Path())
			if err != nil || !p.Installed() {
				t.Fatalf("missing hook: %v %s", err, first)
			}
			if err := p.Install(bin, opts); err != nil {
				t.Fatal(err)
			}
			second, err := os.ReadFile(p.Path())
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("non-idempotent: %v", err)
			}
			var cfg struct {
				Version int `json:"version"`
				Hooks   map[string][]struct {
					Exec  string   `json:"exec"`
					Args  []string `json:"args"`
					Hooks []struct {
						Command string `json:"command"`
						Timeout int    `json:"timeout"`
					} `json:"hooks"`
				} `json:"hooks"`
			}
			if err := json.Unmarshal(first, &cfg); err != nil {
				t.Fatal(err)
			}
			entries := cfg.Hooks[event]
			if p == Copilot {
				if cfg.Version != 1 || len(entries) != 1 || entries[0].Exec != bin || strings.Join(entries[0].Args, " ") != "evaluate-hook copilot --disable-builtin --config "+opts.ConfigPath {
					t.Fatal(string(first))
				}
			} else {
				timeout := 10
				if p == Gemini {
					timeout = 10000
				}
				if len(entries) != 2 || len(entries[1].Hooks) != 1 || entries[1].Hooks[0].Timeout != timeout || !strings.Contains(entries[1].Hooks[0].Command, "evaluate-hook "+p.executable+" --disable-builtin --config ") {
					t.Fatal(string(first))
				}
			}
			for range 2 {
				if err := p.Uninstall(); err != nil {
					t.Fatal(err)
				}
			}
			if p.Installed() {
				t.Error("stale hook")
			}
			data, err := os.ReadFile(p.Path())
			if p == Copilot {
				if !os.IsNotExist(err) {
					t.Errorf("dedicated profile remains: %v", err)
				}
			} else if err != nil || !bytes.Contains(data, []byte("1234567890123456789")) || !bytes.Contains(data, []byte("async")) || !bytes.Contains(data, []byte("other")) || !bytes.Contains(data, []byte("keep")) || bytes.Contains(data, []byte("--config")) {
				t.Errorf("lost settings: %v %s", err, data)
			}
		})
	}
}

func TestProfileRefusesInvalidOrOccupiedFiles(t *testing.T) {
	home := profileHome(t)
	for p, src := range map[Profile]string{Claude: `{"hooks":null}`, Codex: `{"hooks":{"PreToolUse":{}}}`, Gemini: `{"hooks":`, Qwen: `{}{}`, Copilot: `{"version":1,"hooks":{}}`} {
		if err := os.MkdirAll(filepath.Dir(p.Path()), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Path(), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.Install(filepath.Join(home, "crust"), Options{}); err == nil {
			t.Errorf("%s unexpectedly installed", p.Name)
		}
		if data, err := os.ReadFile(p.Path()); err != nil || string(data) != src {
			t.Errorf("modified %s: %v", p.Name, err)
		}
	}
}

func TestCodexHookFileOwnership(t *testing.T) {
	home := profileHome(t)
	bin := filepath.Join(home, "crust")
	if err := Codex.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Codex.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Codex.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected generated file removal, got %v", err)
	}
	if err := os.WriteFile(Codex.Path(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Codex.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Codex.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(Codex.Path()); err != nil || strings.TrimSpace(string(data)) != "{}" {
		t.Fatalf("original file: %s (%v)", data, err)
	}
	if err := Codex.replace([]byte("stale"), []byte("{}")); err == nil {
		t.Error("expected concurrent update detection")
	}
}
