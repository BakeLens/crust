# How It Works

## Architecture

```text
                    REQUEST SIDE                         RESPONSE SIDE
                         │                                    │
Agent Request ──▶ [Layer 0: Outbound DLP] ──▶ LLM ──▶ [Layer 1: Rules] ──▶ Execute
                         │                                    │
                      ↓ BLOCK                              ↓ BLOCK
                   (50-90μs)                             (50-90μs)
               "Secret detected"                     "Action blocked"

                    MANAGEMENT API
                         │
                   SQLite DB ──▶ [Layer 2: Privacy] ──▶ API Response
                                       │
                                    ↓ STRIP
                             Sensitive attributes,
                             tool arguments, URL params
```

**Layer 0 (Outbound DLP):** Runs DLP secret detection on all message content (plain text, tool results, and other text blocks) before the request reaches the LLM provider. Catches secrets that have leaked into the conversation context — API keys in tool results, credentials in user messages, private keys in code snippets.

**Layer 2 (Privacy Sanitization):** All management API responses pass through `telemetry/sanitize.go` before leaving the process. Strips LLM message bodies (`input.value`, `output.value`), tool call arguments (`tool.parameters`), and URL query parameters (which may contain API keys). Raw data remains in the local SQLite database for forensic inspection via `sqlite3`. This layer protects against shoulder-surfing the TUI, API responses accidentally included in bug reports, and local processes scraping the management API.

## Rule evaluation

[`Engine.Evaluate`](../internal/rules/engine.go) groups 17 ordered checks into six phases. The first decision ends the evaluation.

| Phase | Steps | Work |
|---|---|---|
| Input | 1–2 | Run the optional self-protection callback on the original arguments, then sanitize the tool name. |
| Extract | 3 | Parse the arguments into [`CallIR`](../internal/rules/call_ir.go), including operations, paths, hosts, command, content and environment changes. |
| Validate | 4–11 | Check DNS loopback when self-protection is configured (4), environment assignments (5) and redirects (6). Normalize text (7), then check null bytes (8), evasion flags (9), encoding (10) and secrets (11). |
| Resolve | 12–14 | Prepare filesystem paths and expand globs (12), resolve symlinks (13) and check path guards (14). Preserve both original and resolved paths for matching. |
| Match | 15–16 | Evaluate applicable rules in order (15), then use the content-only fallback when needed (16). |
| Post-check | 17 | Consult the configured [plugins](plugins.md#integration) only if no earlier check matched. |

The extractor builds one intermediate representation (`CallIR`) per tool call. [Tool argument extraction](../internal/rules/extractor_tools.go) combines tool-specific handling with a shared pass over command, URL and path fields. File tools record the target path first so write and edit operations can use its filename to interpret the content. Unknown tools infer operations from the same fields.

Validation normalizes identical content and argument JSON once. The secret scanner checks the normalized content first. It also checks the full argument JSON when the normalized strings differ, so fields outside the content remain covered.

[Rule matching](../internal/rules/rule_matching.go) uses a single snapshot of the rules. A temporary `matchContext` holds the resolved paths and computes lowercase text on demand. Literal conditions share this text within a call. Regular expressions read the normalized text with its case preserved.

For a known operation with nonempty content, step 15 already checks applicable content-only rules in order. With no extracted content, step 16 can check those rules against the full JSON after operation matching finishes. For an unknown operation, step 16 checks content-only rules directly, preferring extracted content over JSON.

The [Go SDK](../sdk/README.md) creates an engine without the self-protection and plugin callbacks. `Evaluate` checks one tool call. `ScanConfig` is a separate, explicit review of project settings.

## Protocol integrations

**[MCP Gateway](mcp.md) (`crust wrap`):** Wraps [MCP](https://modelcontextprotocol.io) servers as a transparent stdio proxy. Inspects both directions — client→server requests (`tools/call`, `resources/read`) and server→client responses (DLP secret scanning). Works with any MCP server (filesystem, database, custom).

**[MCP HTTP Gateway](mcp.md) (`crust mcp http`):** Reverse proxy for [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports) MCP servers. Includes hardcoded CSRF protection — validates `Origin` and `Sec-Fetch-Site` headers on all requests including WebSocket upgrades, blocking cross-origin browser attacks (CVE-2025-49596, CVE-2026-25253). Non-browser MCP SDK clients are unaffected.

**[ACP Mode](acp.md) (`crust wrap`):** Wraps [ACP](https://agentclientprotocol.com) agents as a transparent stdio proxy. Intercepts `fs/read_text_file`, `fs/write_text_file`, and `terminal/create` requests. Supports JetBrains IDEs and other ACP-compatible editors.

**Auto-detect (`crust wrap`):** Inspects both MCP and ACP methods in both directions. Response DLP scans all server responses for leaked secrets. Method names are disjoint — no conflict.

---

## Daemon Lifecycle

### Start (`crust start` / GUI "Enable")

1. **Start HTTP proxy** — intercepts agent ↔ LLM traffic on a local port
2. **Patch all agents** — via `registry.PatchAll()`:
   - HTTP proxy configs (rewrite API URL to proxy)
   - MCP configs (wrap stdio servers with `crust wrap`)
   - Tool-call evaluation hooks (PreToolUse in agent settings)
3. **Start eval server** — TCP server for hook-based evaluation (optional)

All modifications are reversible — originals are backed up and restored on stop.

### Stop (`crust stop` / GUI "Disable" / SIGINT / SIGTERM)

1. **Restore all agents** — via `registry.RestoreAll()`: reverts all configs and removes hooks
2. **Stop eval server** — closes listener, removes port file

### Crash Recovery

If the daemon is killed with `kill -9` (SIGKILL) or crashes, `defer`-based cleanup doesn't run. The next `crust stop` call detects the stale PID and runs `protect.UninstallAll()` → `registry.RestoreAll()`, which restores all agents from backups. PID and port files are also cleaned up.

Adding a new agent only requires registering it in `internal/daemon/registry/builtin.go` — all lifecycle paths automatically cover it.

---

## Rule Schema (Progressive Disclosure)

```yaml
# Level 1: One-liner
- block: "**/.env"

# Level 2: With exceptions
- block: "**/.env"
  except: "**/.env.example"

# Level 3: With actions
- block: "/etc/**"
  actions: [delete]
  message: "Cannot delete system files"

# Level 4: Advanced match
- name: block-proc-access
  match:
    path: "re:/proc/\\d+/environ"
    tool: [Bash, Read]

# Level 5: Composite (AND/OR)
- name: block-symlink-bypass
  all:
    - command: "re:ln\\s+-s"
    - path: "/etc/**"

# Fallback Rules (Content-only) - matches ANY tool including MCP
- name: block-domain
  match:
    content: "malicious.com"  # Matches raw JSON args
  message: "Cannot access malicious.com"
```

### `$HOME` Variable

Path patterns support `$HOME` as a variable, expanded to the current user's home directory at engine startup. This protects only the running user's files and eliminates the need to enumerate OS-specific paths:

```yaml
- name: protect-ssh-keys
  block: "$HOME/.ssh/*"
  except: ["$HOME/.ssh/*.pub", "$HOME/.ssh/known_hosts"]
  message: "Cannot access SSH directory"
```

At init time, `$HOME` expands to the actual home directory:
- macOS: `/Users/yourname`
- Linux: `/home/yourname`
- Windows: `C:/Users/yourname`

Cross-OS app paths can all be listed under `$HOME` — wrong-OS patterns compile but never match at runtime:

```yaml
# Discord on all platforms — only the matching OS path fires
- "$HOME/Library/Application Support/discord/**"   # macOS
- "$HOME/.config/discord/**"                        # Linux
- "$HOME/AppData/Roaming/discord/**"                # Windows
```

`$HOME` is the only supported variable in path patterns. The linter rejects other variables (`$PATH`, `$USER`), braced syntax (`${HOME}`), and `$HOME` not at the start of a pattern.

---

## When Each Layer Blocks

| Attack | Layer 0 | Layer 1 | Layer 2 | MCP Gateway | ACP Mode |
|--------|---------|---------|---------|-------------|----------|
| Bad agent with secrets in history | ✅ Blocked | - | - | - | - |
| Poisoned conversation replay | ✅ Blocked | - | - | - | - |
| Secret in tool_result sent to LLM | ✅ Blocked (outbound DLP) | - | - | - | - |
| AWS/PEM key in message content | ✅ Blocked (outbound DLP) | - | - | - | - |
| LLM generates `cat .env` | - | ✅ Blocked | - | - | - |
| LLM generates `rm -rf /etc` | - | ✅ Blocked | - | - | - |
| `$(cat .env)` obfuscation | - | ✅ Blocked | - | - | - |
| `eval "cat .env"` wrapping | - | ✅ Blocked (recursive parse) | - | - | - |
| Fork bomb `f(){ f|f& }; f` | - | ✅ Blocked (AST) | - | - | - |
| `echo payload \| base64 -d \| sh` | - | ✅ Blocked (pre-filter) | - | - | - |
| Hex-encoded command `$'\x63\x61\x74'` | - | ✅ Blocked (pre-filter) | - | - | - |
| Symlink bypass | - | ✅ Blocked (composite) | - | - | - |
| Leaking real API keys/tokens | - | ✅ Blocked (DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| MCP client reads `.env` | - | - | - | ✅ Blocked (inbound) | - |
| MCP client reads SSH keys | - | - | - | ✅ Blocked (inbound) | - |
| MCP `resources/read file:///etc/shadow` | - | - | - | ✅ Blocked (inbound) | - |
| MCP server returns API keys in results | - | - | - | ✅ Blocked (response DLP) | - |
| MCP server returns tokens in results | - | - | - | ✅ Blocked (response DLP) | - |
| ACP agent reads `.env` via IDE | - | - | - | - | ✅ Blocked |
| ACP agent reads SSH keys via IDE | - | - | - | - | ✅ Blocked |
| ACP agent runs `cat /etc/shadow` | - | - | - | - | ✅ Blocked |
| BIP39 mnemonic in content | - | ✅ Blocked (crypto DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| xprv/WIF private key in content | - | ✅ Blocked (crypto DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| Access `~/.bitcoin/wallet.dat` | - | ✅ Blocked (hardcoded) | - | - | - |
| Symlink to crypto wallet dir | - | ✅ Blocked (post-symlink) | - | - | - |
| vCard/iCalendar data in content | - | ✅ Blocked (DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| Apple mobileconfig payload | - | ✅ Blocked (DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| FHIR health data bundle | - | ✅ Blocked (DLP) | - | ✅ Blocked (DLP) | ✅ Blocked (DLP) |
| Mobile PII access (contacts, camera, etc.) | - | ✅ Blocked (rule) | - | - | - |
| Bluetooth/NFC hardware access | - | ✅ Blocked (rule) | - | - | - |
| Biometric auth bypass | - | ✅ Blocked (rule) | - | - | - |
| Unauthorized in-app purchase | - | ✅ Blocked (rule) | - | - | - |
| Secret leaked in AI text response | - | ✅ Redacted (text DLP) | - | - | - |
| Secret in OpenAI message.content | - | ✅ Redacted (text DLP) | - | - | - |
| Secret in Responses output_text | - | ✅ Redacted (text DLP) | - | - | - |
| User pastes API key into AI chat | - | ✅ Blocked (outbound DLP) | - | - | - |
| Phishing URL in AI text (tel:, sms:) | - | ✅ Blocked (URL validation) | - | - | - |
| Custom DNS → 127.0.0.1 targeting crust API | - | ✅ Blocked (DNS resolve) | - | - | - |
| LLM messages in API response | - | - | ✅ Stripped | - | - |
| Tool arguments in API response | - | - | ✅ Stripped | - | - |
| API keys in target URL params | - | - | ✅ Stripped | - | - |
| Absolute paths in rule metadata | - | - | ✅ Stripped | - | - |

---

## Shell Command Analysis

In step 3 the [shell extractor](shell-parsing.md) keeps the simplified script for command matching and derives paths and operations from a dry run. It uses static analysis for statements that the runner cannot reliably model. External commands are never launched by the dry runner, so their output may be unavailable.

For example, in `DIR=/tmp; diff <(ls "$DIR") <(ls "$DIR/sub")`, the extractor reads the outer command from the syntax tree and can expand the earlier assignment when analyzing the two inner commands. The resulting paths include `/tmp` and `/tmp/sub`.

### Evasion Detection

The extractor inspects raw input before parsing and checks the syntax tree for recursive functions. It also analyzes the code passed to `eval` and supported shell wrappers. Step 9 checks the resulting `Evasive` flag. Step 10 applies the encoding pre-filter to the normalized command.

---

## DLP Secret Detection

Step 11 applies data loss prevention (DLP) checks to all operations. The engine scans the extracted content first. If that produces no match, it scans the full normalized argument JSON, including fields outside the content.

In stdio proxy modes (MCP Gateway, ACP Wrap, Auto-detect), DLP also scans **server/agent responses** before they reach the client. This catches secrets leaked by the subprocess — for example, an MCP server returning file content that contains an AWS access key. The response is replaced with a JSON-RPC error so the secret never reaches the client.

| Provider | Pattern |
|----------|---------|
| AWS | Access key IDs (`AKIA...`, `ASIA...`) |
| GitHub | Personal access tokens, fine-grained tokens (`ghp_...`, `github_pat_...`) |
| GitLab | Personal access tokens (`glpat-...`) |
| Slack | Bot/app tokens, webhook URLs |
| Stripe | Live keys, webhook signing secrets (`sk_live_...`, `whsec_...`) |
| Google | API keys (`AIza...`) |
| SendGrid | API keys (`SG....`) |
| Heroku | API keys (`heroku_...`) |
| OpenAI | Project keys, admin keys (`sk-proj-...`, `sk-admin-...`) |
| Anthropic | API keys (`sk-ant-api03-...`) |
| Shopify | Shared secrets, access tokens (`shpss_...`, `shpat_...`) |
| Databricks | Access tokens (`dapi...`) |
| PyPI | Upload tokens (`pypi-...`) |
| npm | Auth tokens (`npm_...`) |
| age | Secret keys (`AGE-SECRET-KEY-...`) |
| Private keys | PEM format (RSA, EC, DSA, OpenSSH, Ed25519) |
| HuggingFace | API tokens (`hf_...`) |
| Groq | API keys (`gsk_...`) |
| Vercel | Tokens (`vercel_...`) |
| Supabase | Service keys (`sbp_...`) |
| DigitalOcean | PATs, OAuth tokens (`dop_v1_...`, `doo_v1_...`) |
| HashiCorp Vault | Tokens (`hvs....`) |
| Linear | API keys (`lin_api_...`) |
| Postman | API keys (`PMAK-...`) |
| Replicate | API tokens (`r8_...`) |
| Twilio | API keys (`SK...`) |
| Doppler | Tokens (`dp.st....`) |
| Firebase | Cloud Messaging keys (`AAAA...:...`) |
| PlanetScale | Database tokens (`pscale_tkn_...`) |
| Resend | API keys (`re_...`) |
| Fly.io | Tokens (`fo1_...`) |
| Railway | Tokens (`railway_...`) |
| Clerk | Secret keys (`sk_live_...`) |
| Upstash | Redis/Kafka tokens (`AX...`) |
| Turso/LibSQL | Auth tokens (JWT format) |
| Neon | Database tokens (`neon_...`) |
| vCard | Contact data export (`BEGIN:VCARD`) |
| iCalendar | Calendar event export (`BEGIN:VCALENDAR`) |
| Apple mobileconfig | Configuration Profiles (`PayloadType: Configuration`) |
| HL7 FHIR | Health data bundles (`resourceType: Bundle`) |
| Database URIs | Connection strings with credentials (`mongodb://`, `postgresql://`, `redis://`, etc.) |
| PGP | Private key blocks (`BEGIN PGP ...`) |
| Mailgun | API keys (`key-...`) |
| Discord | Webhook URLs (`discord.com/api/webhooks/...`) |
| Grafana | Service account tokens (`glsa_...`) |

Tier 1 patterns (51 hardcoded) are sourced from [gitleaks v8.24](https://github.com/gitleaks/gitleaks) and extended for newer services, database connection strings, and mobile PII formats (vCard, iCalendar, FHIR health data, Apple Configuration Profiles). See `internal/rules/dlp.go` for the full list.

[gitleaks](https://github.com/gitleaks/gitleaks) is integrated as an in-process Go library, providing 200+ additional token formats beyond the hardcoded patterns. No external binary is required. The CLI, mobile bindings and default Go SDK include this third tier. The optional [lightweight SDK](../sdk/README.md#lightweight-sdk) runs only the two native DLP tiers.

### Cryptocurrency Key Detection

Step 11 also runs crypto-specific DLP with **cryptographic validation** — not just regex matching. This eliminates false positives by verifying checksums.

| Type | Detection | Validation |
|------|-----------|------------|
| BIP39 mnemonic | Sliding window (12/15/18/21/24 words) | Embedded 10-language wordlist (20,480 words) |
| Extended private key | `[xyzt]prv` prefix match | base58check checksum via btcutil |
| WIF private key | `[5KL]` prefix match | base58check checksum + version byte (0x80/0xEF) |

BIP39 mnemonics are the universal seed phrase standard used by Bitcoin, Ethereum, Solana, Cardano, Cosmos, Polkadot, and most other chains. See `internal/rules/dlp_crypto.go` for the implementation.

### Crypto Wallet Path Protection

Step 14 blocks access to sensitive path prefixes including `/proc` and cryptocurrency wallet directories. Paths are computed at init using OS-specific data directories (e.g., `~/Library/Application Support/Bitcoin/` on macOS, `~/.bitcoin/` on Linux, `%LOCALAPPDATA%\Bitcoin` on Windows). This check runs **after symlink resolution** (step 13) so symlink bypasses are caught. New guards can be added to the `pathGuards` registry without modifying the pipeline.

Protected chains: Bitcoin, Litecoin, Dogecoin, Dash, Ethereum, Electrum, Monero, Zcash, Cardano, Cosmos, Polkadot, Avalanche, Tron, Solana, Sui, Aptos, Nano (the node's data directory, `~/Nano` on Linux, `~/Library/Nano` on macOS, `%LOCALAPPDATA%\Nano` on Windows).

---

## Built-in Rule Principles

1. **Protect secrets first** - Credentials are the #1 target; block all access paths
2. **Prevent persistence** - Stop attackers from surviving reboots (cron, systemd, RC files)
3. **Block lateral movement** - Internal networks, cloud metadata, container escapes
4. **Allow legitimate dev work** - Never block normal coding tasks; use exceptions for `.example` files
5. **Fail safe** - When in doubt, block and explain why

---

## Protection Categories (Examples)

The rule engine can protect against various attack vectors:

| Category | Examples |
|----------|----------|
| Credentials | .env, SSH keys, cloud creds, tokens, DLP secret detection |
| System | `/etc/passwd`, `/etc/shadow`, binaries, kernel modules, boot |
| Crypto Wallets | BIP39 mnemonics, xprv/WIF keys, wallet.dat, keystore (17 chains) |
| Persistence | Shell RC, cron, systemd, git hooks, mobile background tasks |
| Privilege Escalation | Sudoers, PAM, LD_PRELOAD |
| Container Escape | Docker/containerd sockets |
| Network | Internal networks, cloud metadata |
| Mobile | PII (contacts, photos, calendar, location, health, camera, microphone, call log, SMS), keychain, clipboard, URL schemes, Bluetooth/NFC, biometric auth, in-app purchases |

See `internal/rules/builtin/security.yaml` for path rules, `internal/rules/dlp.go` for token patterns, and `internal/rules/dlp_crypto.go` for crypto key detection.

