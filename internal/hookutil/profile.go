package hookutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BakeLens/crust/internal/fileutil"
	"mvdan.cc/sh/v3/shell"
)

// Profiles are resolved when the daemon starts or stops, never at import time.
type Profile struct {
	Name, executable, env, dir, file string
}

var (
	Antigravity = Profile{"Antigravity CLI", "agy", "", ".gemini", "config/hooks.json"}
	Kimi        = Profile{"Kimi Code CLI", "kimi", "KIMI_CODE_HOME", ".kimi-code", "config.toml"}
	Kiro        = Profile{"Kiro CLI", "kiro-cli", "KIRO_HOME", ".kiro", "hooks/crust.json"}
	Vibe        = Profile{"Mistral Vibe", "vibe", "VIBE_HOME", ".vibe", "hooks.toml"}
	Gemini      = Profile{"Gemini CLI", "gemini", "", ".gemini", "settings.json"}
	Qwen        = Profile{"Qwen Code", "qwen", "", ".qwen", "settings.json"}
	Claude      = Profile{"Claude Code", "claude", "CLAUDE_CONFIG_DIR", ".claude", "settings.json"}
	Codex       = Profile{"Codex CLI", "codex", "CODEX_HOME", ".codex", "hooks.json"}
	Copilot     = Profile{"GitHub Copilot CLI", "copilot", "COPILOT_HOME", ".copilot", "hooks/crust.json"}
)

// Profiles lists clients with native command hooks.
func Profiles() []Profile {
	return []Profile{Claude, Codex, Copilot, Gemini, Qwen, Kimi, Kiro, Vibe, Antigravity}
}

func (p Profile) root() string {
	if p == Kimi && os.Getenv(p.env) == "" && os.Getenv("KIMI_SHARE_DIR") != "" {
		p.env = "KIMI_SHARE_DIR"
	}
	if dir := os.Getenv(p.env); p.env != "" && dir != "" {
		if filepath.IsAbs(dir) {
			return dir
		}
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	dir := filepath.Join(home, p.dir)
	if p == Kimi {
		// Prefer the current profile when both generations are installed.
		if _, err := os.Lstat(filepath.Join(dir, p.file)); os.IsNotExist(err) {
			legacy := filepath.Join(home, ".kimi")
			if _, err := os.Lstat(filepath.Join(legacy, p.file)); err == nil {
				return legacy
			}
		}
	}
	return dir
}

func (p Profile) Path() string {
	dir := p.root()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, p.file)
}

func (p Profile) Available() bool {
	dir := p.root()
	if dir == "" {
		return false
	}
	if p == Kimi {
		st, err := os.Lstat(p.Path())
		if err != nil {
			return false
		}
		return st.Mode().IsRegular()
	}
	if _, err := exec.LookPath(p.executable); err == nil {
		return true
	}
	// A shared ~/.gemini directory alone identifies neither client.
	switch p {
	case Gemini:
		st, err := os.Stat(p.Path())
		if err != nil {
			return false
		}
		return st.Mode().IsRegular()
	case Antigravity:
		dir = filepath.Join(dir, "antigravity-cli")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return false
	}
	return st.IsDir()
}

type object = map[string]any

func (p Profile) readFile() ([]byte, error) {
	path := p.Path()
	if path == "" {
		return nil, errors.New("profile path unavailable")
	}
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return nil, errors.New("expected a regular hook settings file")
	}
	return fileutil.ReadFileWithLock(path)
}

// Preserve other settings, including the precision of JSON numbers.
func decodeSettings(b []byte) (object, error) {
	if !json.Valid(b) {
		return nil, errors.New("invalid hook settings JSON")
	}
	var root object
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil, errors.New("expected a hook settings object")
	}
	return root, nil
}

// Antigravity indexes definitions by name instead of a shared "hooks" key.
func (p Profile) hookKey() string {
	if p == Antigravity {
		return "crust-pre-tool"
	}
	return "hooks"
}

func (p Profile) event() string {
	if p == Copilot {
		return "preToolUse"
	}
	if p == Gemini {
		return "BeforeTool"
	}
	return "PreToolUse"
}

// Options carries only the daemon's rule selection. Credentials never become
// command arguments. The library uses the original argument-free Claude hook.
type Options struct {
	ConfigPath     string
	DisableBuiltin bool
}

func quotePath(path string) string {
	path = filepath.ToSlash(path)
	if runtime.GOOS == "windows" {
		return `"` + path + `"`
	}
	return "'" + strings.ReplaceAll(path, "'", "'\"'\"'") + "'"
}

func (p Profile) args(opts *Options) []string {
	args := []string{HookMarker}
	if opts != nil {
		args = append(args, p.executable)
		if opts.DisableBuiltin {
			args = append(args, "--disable-builtin")
		}
		if opts.ConfigPath != "" {
			path := opts.ConfigPath
			if p != Copilot {
				path = quotePath(path)
			}
			args = append(args, "--config", path)
		}
	}
	return args
}

func (p Profile) command(bin string, opts *Options) string {
	return quotePath(bin) + " " + strings.Join(p.args(opts), " ")
}

func (p Profile) entry(bin string, opts *Options) object {
	if p == Copilot {
		return object{"type": "command", "exec": bin, "args": p.args(opts), "timeoutSec": 10}
	}
	timeout := 10
	if p == Gemini {
		timeout = 10000 // Gemini uses milliseconds.
	}
	cmd := object{"type": "command", "command": p.command(bin, opts), "timeout": timeout}
	group := object{"hooks": []any{cmd}}
	if p == Antigravity {
		group["matcher"] = ".*"
	}
	return group
}

// Recognize only the command form we install, including the previous
// double-quoted Claude command. Never remove a handler by substring.
func (p Profile) owns(h object) bool {
	if h["type"] != "command" {
		return false
	}
	var argv []string
	if p == Copilot {
		bin, _ := h["exec"].(string)
		argv = []string{bin}
		args, _ := h["args"].([]any)
		for _, arg := range args {
			value, ok := arg.(string)
			if !ok {
				return false
			}
			argv = append(argv, value)
		}
	} else {
		cmd, _ := h["command"].(string)
		if !strings.Contains(cmd, HookMarker) {
			return false
		}
		var err error
		argv, err = shell.Split(cmd)
		if err != nil {
			return false
		}
	}
	if len(argv) < 2 || argv[1] != HookMarker {
		return false
	}
	if len(argv) == 2 && p == Claude {
		base := strings.ToLower(filepath.Base(argv[0]))
		return base == "crust" || base == "crust.exe" || base == "crust-app" || base == "crust-app.exe"
	}
	if len(argv) < 3 || !filepath.IsAbs(argv[0]) || argv[2] != p.executable {
		return false
	}
	args := argv[3:]
	if len(args) > 0 && args[0] == "--disable-builtin" {
		args = args[1:]
	}
	return len(args) == 0 || len(args) == 2 && args[0] == "--config" && filepath.IsAbs(args[1])
}

// Filter individual commands, including legacy shared groups, without
// serializing unrelated handlers through a lossy typed representation.
func (p Profile) withoutCrust(entries []any) ([]any, bool) {
	var keep []any
	removed := false
	for _, entry := range entries {
		group, _ := entry.(object)
		if p == Copilot {
			if p.owns(group) {
				removed = true
				continue
			}
		} else if handlers, ok := group["hooks"].([]any); ok {
			var rest []any
			for _, item := range handlers {
				h, _ := item.(object)
				if p.owns(h) {
					removed = true
					continue
				}
				rest = append(rest, item)
			}
			if len(rest) < len(handlers) {
				if len(rest) == 0 {
					continue
				}
				group["hooks"] = rest
			}
		}
		keep = append(keep, entry)
	}
	return keep, removed
}

func (p Profile) Installed() bool {
	data, err := p.readFile()
	if err != nil {
		return false
	}
	switch p {
	case Kimi, Vibe:
		_, found, err := p.stripTOML(data)
		return err == nil && found
	case Kiro:
		return p.ownsKiroFile(data)
	}
	root, err := decodeSettings(data)
	if err != nil {
		return false
	}
	hooks, _ := root[p.hookKey()].(object)
	if p == Antigravity && hooks["enabled"] == false {
		return false
	}
	entries, _ := hooks[p.event()].([]any)
	_, found := p.withoutCrust(entries)
	return found
}

func (p Profile) Install(bin string, opts Options) error {
	if !filepath.IsAbs(bin) || (opts.ConfigPath != "" && !filepath.IsAbs(opts.ConfigPath)) {
		return errors.New("native hooks require absolute paths")
	}
	return p.update(bin, &opts)
}

func (p Profile) Uninstall() error { return p.update("", nil) }

func (p Profile) update(bin string, opts *Options) error {
	const codexDescription = "Crust native tool checks"
	original, err := p.readFile()
	missing := os.IsNotExist(err)
	if missing && bin == "" {
		return nil
	}
	if !missing && err != nil {
		return err
	}
	switch p {
	case Kimi, Vibe:
		return p.updateTOML(original, missing, bin, opts)
	case Kiro:
		return p.updateKiro(original, missing, bin, opts)
	}
	var root object
	if missing {
		root = object{}
		switch p {
		case Copilot:
			root["version"] = 1
		case Codex:
			root["description"] = codexDescription
		}
	} else {
		root, err = decodeSettings(original)
		if err != nil {
			return err
		}
	}
	hooks, ok := root[p.hookKey()].(object)
	if !ok {
		if _, exists := root[p.hookKey()]; exists {
			return errors.New("invalid hooks object")
		}
		hooks = object{}
	}
	event := p.event()
	entries, ok := hooks[event].([]any)
	if _, exists := hooks[event]; !ok && exists {
		return fmt.Errorf("invalid %s hooks", event)
	}
	keep, found := p.withoutCrust(entries)
	if bin != "" {
		if p == Copilot && !missing && !found {
			return errors.New("existing Copilot crust.json belongs to another configuration")
		}
		if p == Antigravity {
			if _, exists := root[p.hookKey()]; exists && (!found || hooks["enabled"] == false) {
				return errors.New("existing Antigravity hook is disabled or uses the Crust name")
			}
			// Explicitly enable only when creating the entire file. In a shared
			// file the default is enabled; retain an existing empty file on stop.
			if missing {
				hooks["enabled"] = true
			}
		}
		hooks[event] = append(keep, p.entry(bin, opts))
		root[p.hookKey()] = hooks
	} else {
		if !found {
			return nil
		}
		if len(keep) > 0 {
			hooks[event] = keep
		} else {
			delete(hooks, event)
		}
		if p == Antigravity && len(hooks) == 1 && hooks["enabled"] == true {
			if len(root) == 1 {
				return p.replace(original, nil)
			}
			delete(hooks, "enabled")
		}
		if len(hooks) == 0 {
			delete(root, p.hookKey())
		}
		if p == Codex && root["description"] == codexDescription {
			delete(root, "description")
			if len(root) == 0 {
				return p.replace(original, nil)
			}
		}
		if p == Copilot && len(root) == 1 && root["version"] == json.Number("1") {
			return p.replace(original, nil)
		}
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return p.save(original, append(out, '\n'), missing)
}

func (p Profile) save(original, out []byte, missing bool) error {
	if missing {
		if err := os.MkdirAll(filepath.Dir(p.Path()), 0700); err != nil {
			return err
		}
		created, err := fileutil.WriteFileExclusive(p.Path(), out)
		if !created && err == nil {
			return errors.New("hook settings created concurrently")
		}
		return err
	}
	return p.replace(original, out)
}

// Avoid truncating a shared settings file on write failure. Recheck the
// snapshot immediately before replacing it to catch concurrent client edits.
func (p Profile) replace(original, out []byte) error {
	if bytes.Equal(original, out) {
		return nil
	}
	path := p.Path()
	var tmp string
	if out != nil {
		f, err := os.CreateTemp(filepath.Dir(path), ".crust-hook-*")
		if err != nil {
			return err
		}
		tmp = f.Name()
		defer os.Remove(tmp)
		_, err = f.Write(out)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	current, err := fileutil.ReadFileWithLock(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, original) {
		return errors.New("hook settings changed concurrently")
	}
	if out == nil {
		return os.Remove(path)
	}
	return os.Rename(tmp, path)
}
