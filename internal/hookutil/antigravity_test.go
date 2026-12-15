package hookutil

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAntigravityDiscovery(t *testing.T) {
	home := profileHome(t)
	t.Setenv("PATH", "")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0700); err != nil {
		t.Fatal(err)
	}
	if !Antigravity.Available() || Gemini.Available() {
		t.Fatal("Antigravity profile confused with Gemini CLI")
	}
	if err := os.Remove(filepath.Join(home, ".gemini", "antigravity-cli")); err != nil {
		t.Fatal(err)
	}
	writeProfile(t, Gemini, []byte("{}"))
	if Antigravity.Available() || !Gemini.Available() {
		t.Fatal("Gemini profile confused with Antigravity CLI")
	}
}

func TestAntigravityNamedHooks(t *testing.T) {
	home := profileHome(t)
	p := Antigravity
	if p.Path() != filepath.Join(home, ".gemini", "config", "hooks.json") {
		t.Fatal(p.Path())
	}
	bin := filepath.Join(home, "user's bin", "crust")
	opts := Options{ConfigPath: filepath.Join(home, "config file.yaml")}
	for _, original := range []string{"", "{}", `{"audit":{"enabled":false,"PreToolUse":[{"matcher":"read_file","hooks":[{"command":"audit"}]}]}}`} {
		if original != "" {
			writeProfile(t, p, []byte(original))
		}
		if err := p.Install(bin, opts); err != nil {
			t.Fatal(err)
		}
		first := profileData(t, p)
		if !p.Installed() {
			t.Fatal("hook not detected")
		}
		if err := p.Install(bin, opts); err != nil || !bytes.Equal(first, profileData(t, p)) {
			t.Fatalf("non-idempotent: %v", err)
		}
		root, err := decodeSettings(first)
		if err != nil {
			t.Fatal(err)
		}
		hook, ok := root["crust-pre-tool"].(object)
		if !ok || hook["enabled"] == false || root["hooks"] != nil {
			t.Fatalf("unexpected hook definition: %s", first)
		}
		groups, ok := hook["PreToolUse"].([]any)
		if !ok || len(groups) != 1 || groups[0].(object)["matcher"] != ".*" {
			t.Fatalf("unexpected matcher: %s", first)
		}
		if err := p.Uninstall(); err != nil {
			t.Fatal(err)
		}
		if original == "" {
			if _, err := os.Stat(p.Path()); !os.IsNotExist(err) {
				t.Fatalf("generated file remains: %v", err)
			}
		} else {
			before, err := decodeSettings([]byte(original))
			if err != nil {
				t.Fatal(err)
			}
			after, err := decodeSettings(profileData(t, p))
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("lost settings: %v", err)
			}
		}
	}
}

func TestAntigravityPreservesDisabledOrConflictingHooks(t *testing.T) {
	home := profileHome(t)
	p := Antigravity
	bin := filepath.Join(home, "crust")
	if err := p.Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	disabled := bytes.Replace(profileData(t, p), []byte(`"enabled": true`), []byte(`"enabled": false`), 1)
	for _, src := range [][]byte{disabled, []byte(`{"crust-pre-tool":{"Stop":[{"command":"user-hook"}]}}`)} {
		writeProfile(t, p, src)
		if p.Installed() {
			t.Fatal("inactive hook reported as installed")
		}
		if err := p.Install(bin, Options{}); err == nil || !bytes.Equal(src, profileData(t, p)) {
			t.Fatal("overrode user hook preferences")
		}
	}
}
