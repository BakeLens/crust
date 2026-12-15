package agentdetect

import (
	"slices"
	"strings"

	"github.com/BakeLens/crust/internal/daemon/registry"
	"github.com/BakeLens/crust/internal/hookutil"
	"github.com/BakeLens/crust/internal/logger"
	"github.com/BakeLens/crust/internal/mcpdiscover"
	"github.com/BakeLens/crust/internal/pathutil"
)

var log = logger.New("agentdetect")

// AgentSignature defines how to identify a running AI agent.
type AgentSignature struct {
	Name         string   // human-readable name, e.g. "Claude Code"
	ExeNames     []string // executable basenames (case-sensitive, without .exe)
	PathPatterns []string // substrings to match in full exe path (e.g. ".local/bin/claude", "WindowsApps/Claude")
}

// DetectedAgent represents a detected AI agent with its status.
// PIDs are a point-in-time snapshot; processes may exit before display.
type DetectedAgent struct {
	Name           string `json:"name"`
	Status         string `json:"status"` // "protected", "running", "configured", "hook-configured"
	HookConfigured bool   `json:"hook_configured,omitempty"`
	PIDs           []int  `json:"pids"`
	ProcessName    string `json:"process_name,omitempty"`
	ExePath        string `json:"exe_path,omitempty"`
}

// KnownAgents lists all AI agents we can detect.
//
// PathPatterns use forward slashes only — all process paths are normalized
// via pathutil.ToSlash before matching. Backslash variants are unnecessary.
// Matching is case-aware via pathutil.DefaultFS().Lower() (case-insensitive
// on Windows/macOS APFS, case-sensitive on Linux).
var KnownAgents = []AgentSignature{
	{Name: hookutil.Antigravity.Name, ExeNames: []string{"agy", "antigravity"}},
	{
		Name:     "Claude Code",
		ExeNames: []string{"claude"},
		PathPatterns: []string{
			".local/bin/claude",          // Windows + Linux (self-update renames to .old.*)
			"AppData/Roaming/npm/claude", // Windows npm global install
			"/usr/local/bin/claude",      // macOS Homebrew (Intel)
			"/opt/homebrew/bin/claude",   // macOS Homebrew (Apple Silicon)
		},
	},
	{
		Name:     "Claude Desktop",
		ExeNames: []string{"Claude"},
		PathPatterns: []string{
			"WindowsApps/Claude",            // Windows MSIX alias
			"/Applications/Claude.app",      // macOS
			"Programs/claude/Claude",        // Windows user install (Squirrel)
			"AppData/Local/AnthropicClaude", // Windows per-user install
		},
	},
	{
		Name:     "Cursor",
		ExeNames: []string{"Cursor"},
		PathPatterns: []string{
			"Programs/cursor/Cursor",   // Windows
			"/Applications/Cursor.app", // macOS
		},
	},
	{
		Name:     "Windsurf",
		ExeNames: []string{"Windsurf"},
		PathPatterns: []string{
			"Programs/Windsurf/Windsurf", // Windows
			"/Applications/Windsurf.app", // macOS
		},
	},
	{
		Name:     "Cline",
		ExeNames: []string{"cline"},
	},
	{
		Name:     "OpenClaw",
		ExeNames: []string{"openclaw"},
	},
	{
		Name:     "Neovim (mcphub)",
		ExeNames: []string{"nvim"},
	},
	{
		Name:     "Aider",
		ExeNames: []string{"aider"},
	},
	{
		Name: "Amazon Q",
		PathPatterns: []string{
			"Amazon/AWSCLIV2/q", // Windows
			"amazon-q/q",        // Homebrew
		},
	},
}

// Use the daemon registry's client names so patch status and process
// detection refer to the same CLI.
func init() {
	for _, client := range mcpdiscover.BuiltinClients() {
		if client.CLIExecutable != "" {
			KnownAgents = append(KnownAgents, AgentSignature{
				Name: client.ClientName(), ExeNames: []string{client.CLIExecutable},
			})
		}
	}
}

// Detect scans for running AI agent processes and returns their status.
// It cross-references with the registry to determine protection status.
func Detect() []DetectedAgent {
	procs, err := scanProcesses()
	if err != nil {
		log.Warn("process scan failed: %v", err)
		procs = nil
	}

	return detectAgents(procs, isRegistryPatched)
}

func detectAgents(procs []processInfo, patchedClient func(string) bool) []DetectedAgent {
	fs := pathutil.DefaultFS()
	var agents []DetectedAgent
	for _, sig := range KnownAgents {
		var pids []int
		var matchedName, matchedPath string

		for _, p := range procs {
			matched := false

			// Priority 1: full path matching (most reliable)
			if p.Path != "" && len(sig.PathPatterns) > 0 {
				// Normalize separators and apply filesystem case folding
				normPath := fs.Lower(pathutil.ToSlash(p.Path))
				for _, pattern := range sig.PathPatterns {
					normPattern := fs.Lower(pathutil.ToSlash(pattern))
					if strings.Contains(normPath, normPattern) {
						matched = true
						break
					}
				}
			}

			// Priority 2: exe name matching (fallback, case-sensitive to
			// distinguish e.g. "claude" (CLI) from "Claude" (Desktop))
			if !matched {
				matched = slices.Contains(sig.ExeNames, p.Name)
			}

			if matched {
				pids = append(pids, p.PID)
				if matchedName == "" {
					matchedName = p.Name
				}
				if matchedPath == "" && p.Path != "" {
					matchedPath = cleanExePath(p.Path)
				}
			}
		}

		patched := patchedClient(sig.Name)
		agent := DetectedAgent{Name: sig.Name, PIDs: pids, ProcessName: matchedName, ExePath: matchedPath, HookConfigured: patchedClient(sig.Name + " (hooks)")}
		switch {
		case patched && len(pids) > 0:
			agent.Status = "protected"
		case patched:
			agent.Status = "configured"
		case agent.HookConfigured:
			agent.Status = "hook-configured"
		case len(pids) > 0:
			agent.Status = "running"
		default:
			continue
		}
		agents = append(agents, agent)
	}
	return agents
}

// A hook on disk may still require client approval. Keep it separate
// from active proxy registrations in both daemon and standalone status.
func isRegistryPatched(name string) bool {
	if registry.Default.IsPatched(name) {
		return true
	}
	if client, ok := strings.CutSuffix(name, " (hooks)"); ok {
		for _, p := range hookutil.Profiles() {
			if p.Name == client {
				return p.Installed()
			}
		}
	}
	return false
}

// cleanExePath strips self-update rename suffixes (e.g. ".old.1773623400727")
// from executable paths. Some tools (Claude Code) rename the running binary
// during auto-update; the OS reports the original path at process start time.
// Only strips ".old." from the basename to avoid corrupting directory paths
// like "/home/user/.old.cache/bin/claude".
func cleanExePath(p string) string {
	// Find the basename start (after last separator)
	lastSep := strings.LastIndexAny(p, `/\`)
	base := p[lastSep+1:] // works even when lastSep == -1
	if i := strings.Index(base, ".old."); i > 0 {
		return p[:lastSep+1] + base[:i]
	}
	return p
}
