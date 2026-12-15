# CLI Reference

## Commands

```bash
# Gateway
crust start                                 # Auto mode (default, zero interaction)
crust start --manual                        # Prompt for endpoint URL + API key
crust start --endpoint URL --api-key KEY    # Manual mode via flags
crust start --block-mode replace            # Show block messages to agent
crust start --foreground                    # Foreground mode (for Docker)
crust stop                                  # Stop the gateway
crust status [--json] [--live]              # Check if running
crust status --live --api-addr HOST:PORT    # Remote dashboard (Docker)
crust status --agents [--json] [--api-addr ADDR]  # Detect running AI agents
crust logs [-f] [-n N]                      # View logs

# Rules
crust list-rules [--json] [--api-addr ADDR] # List active rules
crust add-rule FILE                         # Add custom rules (hot reload)
crust remove-rule FILE                      # Remove user rules
crust list-rules --reload                   # Force reload all rules

# MCP / ACP Proxies (see [MCP setup guide](mcp.md), [ACP setup guide](acp.md))
crust wrap [flags] -- <cmd...>              # Auto-detect MCP or ACP (stdio proxy)

# Diagnostics
crust doctor                                # Diagnostics + MCP config scan
crust doctor [--timeout 5s] [--retries N]   # Check providers + scan for unguarded agents
crust doctor --report                       # Generate sanitized report for GitHub issues

# Other
crust version [--json]                      # Show version
crust completion [--install]                # Install shell completion (bash/zsh/fish)
crust uninstall                             # Complete removal
```

## Native CLI hooks

Run `crust start`, then open or restart the CLI. Crust detects clients by their profile directory or executable on `PATH`. No MCP server, API key change or endpoint override is required for native hooks.

| Client | Event | Default user file |
|--------|-------|-------------------|
| [Claude Code](https://code.claude.com/docs/en/hooks) | `PreToolUse` | `~/.claude/settings.json` |
| [Codex CLI](https://developers.openai.com/codex/hooks/) | `PreToolUse` | `~/.codex/hooks.json` |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/hooks-configuration) | `preToolUse` | `~/.copilot/hooks/crust.json` |
| [Antigravity CLI](https://antigravity.google/docs/hooks/) | `PreToolUse` | `~/.gemini/config/hooks.json` |
| [Gemini CLI](https://geminicli.com/docs/hooks/reference/) | `BeforeTool` | `~/.gemini/settings.json` |
| [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/) | `PreToolUse` | `~/.qwen/settings.json` |
| [Kimi Code](https://moonshotai.github.io/kimi-code/en/customization/hooks) | `PreToolUse` | `~/.kimi-code/config.toml` or [legacy](https://moonshotai.github.io/kimi-cli/en/customization/hooks.html) `~/.kimi/config.toml` |
| [Kiro CLI v3](https://kiro.dev/docs/hooks/) | `PreToolUse` | `~/.kiro/hooks/crust.json` |
| [Mistral Vibe](https://docs.mistral.ai/vibe/code/cli/hooks) | `pre_tool` | `~/.vibe/hooks.toml` |

Antigravity CLI (`agy`) loads the named `crust-pre-tool` hook from its global hooks file. This file is also shared with the Antigravity app and IDE. Open `/hooks` in a new session to check it. Crust respects disabled or conflicting entries and leaves project-level `.agents/hooks.json` untouched. The separate Gemini CLI integration requires `gemini` on `PATH` or a Gemini settings file.

Kimi needs an existing user configuration. Crust prefers the current Kimi profile when both default files exist. For Kimi and Vibe, Crust appends a marked `[[hooks]]` table. It skips incompatible inline arrays and leaves edited hook tables untouched. Kiro CLI v3 loads a dedicated global file. Vibe loads new hooks on the next session and gives matching project hook names precedence.

Crust respects `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME`, `KIMI_CODE_HOME`, `KIMI_SHARE_DIR`, `KIRO_HOME` and `VIBE_HOME`. Use the same absolute paths for start and stop. In Codex, open `/hooks` and review the new or changed hook before it can run. Crust leaves trust decisions and disabled hooks under your control. `crust status --agents` reports `hook-configured` for a hook alone. This confirms configuration only. A client may still require approval or a restart.

Each invocation runs `crust evaluate-hook` locally with the selected configuration and rules. A block returns a denial in the client’s format. Other calls follow the client’s normal permissions. Only events supplied by the CLI are inspected. Invalid input or events larger than 1 MiB yield no decision. Codex patch checks cover file targets, including move destinations. Use the [MCP gateway](mcp.md) for external server responses and the HTTP proxy for model traffic.

Run `crust stop` to remove Crust’s hooks, then restart clients that cache their settings.

## Start Flags

| Flag | Description |
|------|-------------|
| `--auto` | Resolve providers from model names (default when no flags given) |
| `--manual` | Prompt interactively for endpoint URL and API key |
| `--endpoint URL` | LLM API endpoint URL |
| `--api-key KEY` | API key (prefer `LLM_API_KEY` env var) |
| `--foreground` | Run in foreground (for Docker/containers) |
| `--listen-address ADDR` | Bind address (default `127.0.0.1`, use `0.0.0.0` for Docker) |
| `--block-mode MODE` | `remove` (delete tool calls) or `replace` (substitute with a text warning block) |
| `--no-color` | Disable colored output |
| `--proxy-port PORT` | Proxy server port (default from config) |
| `--log-level LEVEL` | `trace`, `debug`, `info`, `warn`, `error` |
| `--telemetry` | Enable telemetry |
| `--retention-days N` | Telemetry retention in days (0=forever) |
| `--db-key KEY` | Database encryption key (prefer `DB_KEY` env var) |
| `--config PATH` | Path to configuration file |
| `--disable-builtin` | Disable builtin security rules (locked rules remain active) |

## Status / List-Rules Flags

| Flag | Description |
|------|-------------|
| `--api-addr HOST:PORT` | Connect to a remote daemon (e.g. Docker) over TCP instead of the local Unix socket |

## Status --agents Flags

The `--agents` flag on `crust status` detects running AI agents and their protection status.

| Flag | Description |
|------|-------------|
| `--agents` | Show detected AI agents |
| `--json` | Output as JSON |
| `--api-addr HOST:PORT` | Query a remote daemon (e.g. Docker) over TCP instead of the local Unix socket |

Agent statuses:

| Status | Meaning |
|--------|---------|
| `protected` | Process detected and config patched to route through Crust |
| `running` | Process detected but not routed through Crust |
| `configured` | Config patched but process not currently running |

Works with or without the daemon running. When the daemon is running, `crust status --agents` queries it for accurate patch status (protected/configured). Without the daemon, it performs a local process scan only — detected agents show as `running` since patch status is unavailable.

## Doctor Flags

| Flag | Description |
|------|-------------|
| `--timeout DURATION` | Timeout per provider check (default `5s`) |
| `--retries N` | Retries for connection errors (default `1`, use `0` to disable) |
| `--report` | Generate a sanitized markdown report for GitHub issues |
| `--config PATH` | Path to configuration file |

## Wrap Flags

| Flag | Description |
|------|-------------|
| `--config PATH` | Path to configuration file |
| `--log-level LEVEL` | `trace`, `debug`, `info`, `warn` (default), `error` |
| `--rules-dir DIR` | Override user rules directory |
| `--disable-builtin` | Disable builtin security rules (locked rules remain active) |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `LLM_API_KEY` | API key for the LLM endpoint |
| `DB_KEY` | Database encryption key |
| `NO_COLOR` | Disable colored output (any value) |

## Examples

```bash
# Auto mode (default, zero interaction)
crust start

# Manual mode — interactive prompt for endpoint + API key
crust start --manual

# Manual mode with explicit flags
LLM_API_KEY=sk-xxx crust start --endpoint https://openrouter.ai/api/v1

# Docker/container mode
crust start --foreground --listen-address 0.0.0.0

# Follow logs
crust logs -f

# Add rules (validates automatically before adding)
crust add-rule my-rules.yaml

# Machine-readable output
crust status --json
crust list-rules --json

# Remote dashboard (daemon running in Docker)
crust status --live --api-addr localhost:9090
crust list-rules --api-addr localhost:9090

# Detect running AI agents
crust status --agents
crust status --agents --json
crust status --agents --api-addr localhost:9090   # query remote daemon

# Diagnostics — check providers + scan for unguarded agent servers
crust doctor
crust doctor --timeout 3s --retries 0
crust doctor --report              # sanitized report for GitHub issues

# Wrap agent for JetBrains/Zed (auto-detects MCP or ACP)
crust wrap -- goose acp
crust wrap --log-level debug -- goose acp
```
