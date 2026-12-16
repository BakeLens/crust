# Shell Command Parsing Workflow

Shell analysis runs during **step 3** of the [rule evaluation pipeline](how-it-works.md#rule-evaluation). [`extractBashCommand`](../internal/rules/extractor_shell.go) builds a command string for matching and extracts operations, paths, hosts and environment changes.

## Pipeline

1. Collect nonblank commands from the [known command fields](../internal/rules/extractor.go). Inspect the original text before normalization. Keep it for the optional PowerShell worker.
2. Normalize Windows paths for Bash, parse with `mvdan.cc/sh` and simplify the syntax tree. If Bash parsing fails, an available PowerShell worker can still parse the original command. If neither parser accepts it, the extractor sets `Evasive`.
3. Check the tree for recursion and print the simplified command with the minifying printer. Join multiple command strings with semicolons in `info.Command`.
4. Run the [hybrid extraction](#hybrid-extraction) below. With subprocess isolation enabled, the [shell worker](../internal/rules/shellworker.go) parses the command in its own process. Both paths return the same result with commands, a symbol table and a flag indicating whether static analysis is needed.
5. Collect environment changes and inline assignments. Resolve command wrappers, inspect arguments and redirect targets, and recursively parse supported shell wrappers. The optional PowerShell worker can supplement these results.

## Hybrid extraction

[`runShellFile`](../internal/rules/shell_runner.go) checks each original top-level statement once to select its analysis path. When every statement can run in the dry interpreter, it processes the whole file together. External commands produce no output. The runner records arguments and redirects without running external programs.

For mixed scripts, the extractor processes statements in source order. Variable assignments carry forward even when a statement produces no command.

- **Dry run.** The interpreter expands variables using the current symbol table.
- **Adjusted dry run.** The extractor can clear background execution and remove unsupported redirects on a copy of the statement. It adds any removed file targets to the last command returned by the runner.
- **Static extraction.** When the copy still needs static analysis, [`extractFromAST`](../internal/rules/shell_ast.go) collects literal arguments, redirects and nested statements in one traversal of the original statement. The runner handles process substitutions and coprocesses separately so it can expand their variables. For ANSI-C quoting such as `$'one\ttwo'`, it decodes only the quoted segment with `expand.Literal`.

Supported redirects and ordinary heredocs can stay on the interpreter path. Some conditions, including `shopt -p`, `shopt -q` and file modification tests with `-N`, require static extraction because a dry run can choose a different branch from the user's shell.

A declaration such as `export "$(echo X=demo)"` determines its variable name at runtime. In this case the runner requests static analysis explicitly. At the top level, the extractor reads the full tree if the runner returned no commands and either requested fallback or the tree contains a command or process substitution.

## Why two views

For `DIR=/tmp; cat "$DIR/report.txt"`, command matching sees the simplified script and path matching can use `/tmp/report.txt`. The printed script also retains conditional branches that the dry runner may skip. The extracted paths reflect the values available during analysis, which can differ from runtime values.

Before each dry run, [`dynamicCommands`](../internal/rules/shell_ast.go) collects assignments and calls in one traversal. It then checks arguments against all variables assigned from command substitutions in that input, including later assignments. Calls with the same normalized command name share the `HasSubst` marker. The marker alone does not set `Evasive`. The [engine](../internal/rules/engine.go) checks the final flag in step 9 and runs the command pre-filter in step 10.

## Key types

| Type | Purpose |
|------|---------|
| [`CallIR`](../internal/rules/call_ir.go) | Intermediate representation shared by extraction, validation, rule matching and the optional post-check |
| `parsedCommand` | Intermediate: single command with name, args, redirect paths, subst flag |
| `CommandInfo` | Config: maps command names to operations, path argument positions, and interpreter code flags (`CodeFlag`) |

## Recursion

`sh -c`, `bash -c`, etc. trigger recursive parsing up to `maxShellRecursionDepth` (3). The parent's symbol table propagates to the child via `mergeEnvArgs` + `parseShellCommandsExpand`, so `env F=/etc/passwd sh -c 'cat $F'` correctly extracts `/etc/passwd`.

## Command Database

The [command database](../internal/rules/command_db.go) defines operations, path argument positions, path flags, skip flags and interpreter code flags. The extractor handles shell wrappers separately so it can analyze nested scripts.

### Interpreter Code Flags (`CodeFlag`)

Interpreter commands like `python`, `node`, `ruby`, `perl`, and `php` accept inline code via a flag (`-c`, `-e`, `-r`). The `CodeFlag` field in `CommandInfo` tells the extractor which flag carries inline code:

| Interpreter | CodeFlag | Example |
|-------------|----------|---------|
| python, python2, python3 | `-c` | `python3 -c 'open("/etc/shadow")'` |
| node | `-e` | `node -e 'require("fs").readFileSync("/etc/shadow")'` |
| ruby | `-e` | `ruby -e 'File.read("/etc/shadow")'` |
| perl | `-e` | `perl -e 'system("cat /etc/shadow")'` |
| php | `-r` | `php -r 'file_get_contents("/etc/shadow");'` |

When `CodeFlag` is set, `extractInterpreterAndRedirects` checks the inline code for paths, URLs and shell commands. A file path makes `OpRead` the primary operation while keeping `OpExecute` in the operation list. A host adds `OpNetwork`.

Shell interpreters in `shellInterpreters` use the recursive parsing described above for their `-c` arguments.

## Environment

`NewExtractor` snapshots the process environment. `NewExtractorWithEnv` accepts an explicit environment. Top-level and nested shells use `mergeEnvVarsFromSymtab` to record changes relative to each shell’s input. The extractor also reads inline assignments from the syntax tree.

## Windows Shell Coverage

On Windows, `Bash` tool calls may contain commands targeting any of the three shell environments: PowerShell, cmd.exe, or bash-on-Windows (MSYS2/Git Bash, WSL). Crust handles all three:

| Shell | How extracted |
|-------|--------------|
| **[PowerShell](https://learn.microsoft.com/en-us/powershell/)** (`pwsh.exe` / `powershell.exe`) | Dual-parse: bash AST + pwsh worker pool (see below) |
| **[cmd.exe](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)** (`cmd /c <inner>`) | Recursive parse: inner command string re-parsed as bash |
| **[WSL](https://learn.microsoft.com/en-us/windows/wsl/)** (`wsl <cmd>`) | Wrapper stripping: `wsl cat /etc/passwd` → extracts `cat /etc/passwd` |
| **[Batch files](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands)** (`.bat` / `.cmd`) | Detected and flagged as `OpExecute`; no inner parse |
| **[Invoke-Item](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/invoke-item) / ii** | PS cmdlet for shell-open; path extracted as `OpExecute` |

### Windows Path Normalization

Before Bash parsing, `normalizeWinPaths` converts Windows path separators to forward slashes so that Bash preserves the path components.

- `C:\Users\user\.env` → `C:/Users/user/.env`
- `\\server\share\file` → `//server/share/file`
- `%USERPROFILE%\.env` → `%USERPROFILE%/.env` (cmd.exe `%VAR%` syntax)

A drive letter must appear at the start of the input or after a delimiter such as whitespace, a quote, an assignment sign or a redirection operator. This preserves Bash escapes inside words. For example, `--out=C:\tmp\file` becomes `--out=C:/tmp/file`, while `wordB:\text` stays unchanged.

This step applies to all commands. The PowerShell worker receives the original input.

## PowerShell (Windows 10/11)

On Windows 10/11, `Bash` tool calls may contain PowerShell commands. The bash parser handles many PS cmdlets correctly (they look like POSIX commands), but fails on PS-specific syntax: `$var="value"` assignments, `C:\path\with\backslashes`, and `\\UNC\paths`.

Crust uses a **dual-parse** strategy on Windows:

```text
extractBashCommand (Windows path)
 │
 ├─ 1. looksLikePowerShell? (psVarAssignRe / PS cmdlet names)
 │
 ├─ 2. syntax.Parse (bash AST)
 │     ├─ Success → run hybrid extraction
 │     │             + if looksLikePowerShell: pwsh worker augments results
 │     │
 │     └─ Failure → pwsh worker as authoritative PS parser
 │                   ├─ PS parse OK → extract from PS AST
 │                   └─ PS parse error / crash → Evasive = true
 │
 └─ 3. Results merged: paths/hosts union, highest-severity operation wins
```

**pwsh worker pool** (`pwsh/pool.go`, `pwsh/worker.go`): a pool of `pwsh.exe` (PS 7+, preferred) or `powershell.exe` (5.1) subprocesses — up to `min(GOMAXPROCS, 4)` workers for concurrent parsing. The bootstrap script uses `[System.Management.Automation.Language.Parser]::ParseInput()` — a pure AST parser, never executes commands. JSON over stdin/stdout; workers auto-restart on crash. `$env:VAR` references in both quoted and unquoted arguments are resolved via `[System.Environment]::GetEnvironmentVariable`.

**Fallback** (no pwsh worker): heuristic `substitutePSVariables` + `normalizeWinPaths` pre-processing before bash parsing, gated behind `ShellEnvironment().HasPwsh()` (native Windows and MSYS2/Git Bash).

**Evasion**: a PS-looking command that crashes or times out a pool worker is blocked as evasive (fail-closed). When PowerShell reports a syntax error but Bash parsing succeeds, the engine evaluates the Bash results.
