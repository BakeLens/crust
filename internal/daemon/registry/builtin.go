package registry

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/BakeLens/crust/internal/hookutil"
	"github.com/BakeLens/crust/internal/mcpdiscover"
)

func init() {
	// ── HTTP proxy agents ─────────────────────────────────────────────────────
	// To add a new agent that uses HTTP URL replacement, append an HTTPAgent here.
	Register(&HTTPAgent{
		AgentName: "OpenClaw",
		ConfigPath: func() string {
			home, err := os.UserHomeDir()
			if err != nil || home == "" {
				return ""
			}
			return filepath.Join(home, ".openclaw", "openclaw.json")
		},
		URLKey: "baseUrl",
	})

	Register(hookTarget(hookutil.Claude, nil))

	// ── MCP clients ───────────────────────────────────────────────────────────
	for _, c := range mcpdiscover.BuiltinClients() {
		Register(&FuncTarget{
			AgentName: c.ClientName(),
			InstalledFunc: func() bool {
				path := c.ConfigPath()
				if path == "" {
					return false
				}
				_, err := os.Stat(path)
				return err == nil
			},
			PatchFunc:   func(_ int, bin string) error { return mcpdiscover.PatchClientDef(c, bin) },
			RestoreFunc: func() error { return mcpdiscover.RestoreClientDef(c) },
		})
	}
}

// RegisterCLIHooks runs once at CLI startup. Library callers keep the
// original Claude hook invocation supported by their host executable.
func (r *Registry) RegisterCLIHooks(configPath string, disableBuiltin bool) {
	opts := &hookutil.Options{ConfigPath: configPath, DisableBuiltin: disableBuiltin}
	for _, profile := range hookutil.Profiles() {
		target := hookTarget(profile, opts)
		// Replace the library's Claude target when running the CLI.
		idx := slices.IndexFunc(r.targets, func(t Target) bool { return t.Name() == target.Name() })
		if idx >= 0 {
			r.targets[idx] = target
		} else {
			r.Register(target)
		}
	}
}

func hookTarget(profile hookutil.Profile, opts *hookutil.Options) *FuncTarget {
	return &FuncTarget{
		AgentName:     profile.Name + " (hooks)",
		InstalledFunc: profile.Installed,
		PatchFunc: func(_ int, bin string) error {
			if !profile.Available() {
				return ErrNothingPatched
			}
			if profile == hookutil.Claude {
				hookutil.CleanupStaleFile()
			}
			if opts == nil {
				return hookutil.Install(bin)
			}
			return profile.Install(bin, *opts)
		},
		RestoreFunc: profile.Uninstall,
	}
}
