package hookutil

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func writeProfile(t *testing.T, p Profile, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p.Path()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Path(), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func profileData(t *testing.T, p Profile) []byte {
	t.Helper()
	data, err := os.ReadFile(p.Path())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNativeTOMLRoundTrip(t *testing.T) {
	for _, p := range []Profile{Kimi, Vibe} {
		t.Run(p.executable, func(t *testing.T) {
			home := profileHome(t)
			bin := filepath.Join(home, "test user's bin", "crust")
			opts := Options{ConfigPath: filepath.Join(home, "rules dir", "config.yaml"), DisableBuiltin: true}
			original := []byte("# owner settings\r\n[[hooks]]\r\ncommand = 'existing' # leave alone\r\n")
			if p == Kimi {
				original = append(original, []byte("event = 'Stop'\r\n[providers.example]\r\nname = 'example'")...)
			} else {
				original = append(original, []byte("name = 'audit'\r\ntype = 'pre_tool'")...)
			}
			writeProfile(t, p, original)
			if err := p.Install(bin, opts); err != nil {
				t.Fatal(err)
			}
			data := profileData(t, p)
			if !bytes.HasPrefix(data, original) || !p.Installed() {
				t.Fatal("original settings changed or hook missing")
			}
			var cfg hookTables
			if err := toml.Unmarshal(data, &cfg); err != nil || len(cfg.Hooks) != 2 {
				t.Fatalf("invalid hook settings: %v", err)
			}
			h := cfg.Hooks[1]
			if h["command"] != p.command(bin, &opts) || h["timeout"] != int64(10) {
				t.Fatalf("incorrect hook: %v", h)
			}
			if p == Kimi && (h["event"] != "PreToolUse" || len(h) != 3) || p == Vibe && (h["name"] != vibeHookName || h["type"] != "pre_tool") {
				t.Fatalf("incorrect schema: %v", h)
			}
			if err := p.Install(bin, opts); err != nil || !bytes.Equal(profileData(t, p), data) {
				t.Fatalf("reinstall: %v", err)
			}
			change := []byte("\n# keep this edit\n")
			writeProfile(t, p, append(data, change...))
			for range 2 {
				if err := p.Uninstall(); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(profileData(t, p), append(original, change...)) {
				t.Fatal("lost unrelated settings or formatting")
			}
		})
	}
}

func TestKimiProfileSelection(t *testing.T) {
	home := profileHome(t)
	t.Setenv("KIMI_CODE_HOME", "")
	t.Setenv("KIMI_SHARE_DIR", "")
	if Kimi.Available() {
		t.Fatal("empty home should not create a Kimi configuration")
	}
	legacy := filepath.Join(home, ".kimi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(legacy), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("# legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if Kimi.Path() != legacy || !Kimi.Available() {
		t.Fatal(Kimi.Path())
	}
	t.Setenv("KIMI_SHARE_DIR", filepath.Join(home, "legacy"))
	if Kimi.Path() != filepath.Join(home, "legacy", "config.toml") {
		t.Fatal(Kimi.Path())
	}
	t.Setenv("KIMI_CODE_HOME", filepath.Join(home, "current"))
	if Kimi.Path() != filepath.Join(home, "current", "config.toml") {
		t.Fatal(Kimi.Path())
	}
	t.Setenv("KIMI_CODE_HOME", "relative")
	if Kimi.Path() != "" || Kimi.Available() {
		t.Fatal("accepted relative override")
	}
}

func TestDedicatedHookFiles(t *testing.T) {
	for _, p := range []Profile{Kiro, Vibe} {
		t.Run(p.executable, func(t *testing.T) {
			home := profileHome(t)
			bin := filepath.Join(home, "bin", "crust")
			for range 2 {
				if err := p.Install(bin, Options{}); err != nil {
					t.Fatal(err)
				}
			}
			if !p.Installed() {
				t.Fatal("hook not detected")
			}
			if p == Kiro {
				data := profileData(t, p)
				var cfg struct {
					Version string `json:"version"`
					Hooks   []struct {
						Trigger string `json:"trigger"`
						Action  struct {
							Type    string `json:"type"`
							Command string `json:"command"`
						} `json:"action"`
					} `json:"hooks"`
				}
				if err := json.Unmarshal(data, &cfg); err != nil || cfg.Version != "v1" || len(cfg.Hooks) != 1 || cfg.Hooks[0].Trigger != "PreToolUse" || cfg.Hooks[0].Action.Type != "command" || cfg.Hooks[0].Action.Command != p.command(bin, &Options{}) {
					t.Fatalf("unexpected Kiro schema %s", data)
				}
			}
			if err := p.Uninstall(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(p.Path()); !os.IsNotExist(err) {
				t.Fatalf("expected file removal: %v", err)
			}
		})
	}
}

func TestRejectHookConflicts(t *testing.T) {
	home := profileHome(t)
	for _, tc := range []struct {
		p   Profile
		src string
	}{
		{Kimi, "[providers\n"},
		{Kimi, "hooks = []\n"},
		{Vibe, "[[hooks]]\nname = 'crust-pre-tool'\ncommand = 'other'\ntype = 'pre_tool'\n"},
		{Kiro, `{"version":"v1","hooks":[{"name":"unrelated"}]}`},
	} {
		writeProfile(t, tc.p, []byte(tc.src))
		if err := tc.p.Install(filepath.Join(home, "crust"), Options{}); err == nil {
			t.Errorf("%s unexpectedly patched", tc.p.Name)
		}
		if string(profileData(t, tc.p)) != tc.src {
			t.Errorf("%s modified existing profile", tc.p.Name)
		}
	}
}
