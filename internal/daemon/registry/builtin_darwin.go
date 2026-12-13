//go:build darwin

package registry

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/BakeLens/crust/internal/mcpdiscover"
)

func init() {
	// ── Claude Desktop / Cowork (macOS) ─────────────────────────────────────
	// Claude Desktop (and Cowork) is an Electron app that makes API calls
	// directly to api.anthropic.com. Unlike Claude Code, it has no proxy
	// config file. On macOS, Electron apps respect HTTPS_PROXY if set via
	// launchctl setenv (applies to all GUI apps launched by launchd).
	//
	// Patch: set HTTPS_PROXY to Crust's proxy URL via launchctl (only if
	// /Applications/Claude.app is installed).
	// Restore: unset HTTPS_PROXY/HTTP_PROXY only if currently pointing at
	// Crust's localhost proxy, preserving any user/corporate proxy settings.
	Register(&FuncTarget{
		AgentName: "Claude Desktop (proxy)",
		InstalledFunc: func() bool {
			_, err := os.Stat("/Applications/Claude.app")
			return err == nil
		},
		PatchFunc: func(proxyPort int, _ string) error {
			if _, err := os.Stat("/Applications/Claude.app"); err != nil {
				return mcpdiscover.ErrNothingPatched
			}
			proxyURL := fmt.Sprintf("http://localhost:%d", proxyPort)
			if err := launchctlSetenv("HTTPS_PROXY", proxyURL); err != nil {
				return fmt.Errorf("set HTTPS_PROXY for Claude Desktop: %w", err)
			}
			if err := launchctlSetenv("HTTP_PROXY", proxyURL); err != nil {
				return fmt.Errorf("set HTTP_PROXY for Claude Desktop: %w", err)
			}
			return nil
		},
		RestoreFunc: func() error {
			for _, key := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
				cur := launchctlGetenv(key)
				if strings.HasPrefix(cur, "http://localhost:") || strings.HasPrefix(cur, "http://127.0.0.1:") {
					if err := launchctlUnsetenv(key); err != nil {
						log.Debug("unsetenv %s: %v", key, err)
					}
				}
			}
			return nil
		},
	})
}

// launchctlGetenv reads a launchd environment variable, returning "" on error or unset.
func launchctlGetenv(key string) string {
	out, err := exec.CommandContext(context.Background(), "launchctl", "getenv", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// launchctlSetenv sets an environment variable for all GUI apps via launchd.
func launchctlSetenv(key, value string) error {
	return exec.CommandContext(context.Background(), "launchctl", "setenv", key, value).Run()
}

// launchctlUnsetenv removes an environment variable from launchd.
func launchctlUnsetenv(key string) error {
	return exec.CommandContext(context.Background(), "launchctl", "unsetenv", key).Run()
}
