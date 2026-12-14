package rules

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/BakeLens/crust/internal/logger"
	"github.com/BakeLens/crust/internal/pathutil"
	"github.com/BakeLens/crust/internal/rules/pwsh"
)

// expandRuleHomes replaces $HOME in rule path patterns with the actual home
// directory. This allows YAML rules to use "$HOME/.ssh/id_*" instead of
// enumerating OS-specific paths. Called before compileRules() so glob patterns
// contain real paths.
func expandRuleHomes(rules []Rule, homeDir string) []Rule {
	if homeDir == "" {
		return rules
	}
	home := pathutil.ToSlash(homeDir)
	for i := range rules {
		for j, p := range rules[i].Block.Paths {
			rules[i].Block.Paths[j] = strings.ReplaceAll(p, "$HOME", home)
		}
		for j, p := range rules[i].Block.Except {
			rules[i].Block.Except[j] = strings.ReplaceAll(p, "$HOME", home)
		}
		// Expand in Match.Path (Level 4+ rules)
		if rules[i].Match != nil && strings.Contains(rules[i].Match.Path, "$HOME") {
			rules[i].Match.Path = strings.ReplaceAll(rules[i].Match.Path, "$HOME", home)
		}
		// Expand in AllConditions and AnyConditions
		for j := range rules[i].AllConditions {
			if strings.Contains(rules[i].AllConditions[j].Path, "$HOME") {
				rules[i].AllConditions[j].Path = strings.ReplaceAll(rules[i].AllConditions[j].Path, "$HOME", home)
			}
		}
		for j := range rules[i].AnyConditions {
			if strings.Contains(rules[i].AnyConditions[j].Path, "$HOME") {
				rules[i].AnyConditions[j].Path = strings.ReplaceAll(rules[i].AnyConditions[j].Path, "$HOME", home)
			}
		}
	}
	return rules
}

var log = logger.New("rules")

// Engine is the path-based rule engine
type Engine struct {
	mu sync.RWMutex

	// Immutable after init; --disable-builtin filters to locked-only
	builtin []compiledRule

	// Can be hot-reloaded
	user []compiledRule

	// Merged and sorted by priority (rebuilt on reload)
	merged []compiledRule

	// Core components
	extractor  *Extractor
	normalizer *Normalizer
	loader     *Loader
	preFilter  *PreFilter
	dlpScanner *DLPScanner

	// Configuration
	config EngineConfig

	// Stats
	hitCounts map[string]*int64

	// Pre-checker runs at step 1 for self-protection.
	preChecker func(rawJSON string) *MatchResult

	// Post-checker runs at step 17 if no earlier check matched.
	// Used for late-stage plugins (sandbox, rate-limiter, etc.) that enforce
	// additional constraints beyond the rule engine.
	// Stored as atomic.Pointer to avoid data races between Evaluate (read)
	// and SetPostChecker (write).
	postChecker atomic.Pointer[func(call ToolCall, info ExtractedInfo) *MatchResult]

	// Close guard
	closeOnce sync.Once

	// Callbacks for reload notifications
	onReloadCallbacks []ReloadCallback
}

// EngineConfig holds engine configuration
type EngineConfig struct {
	UserRulesDir        string
	DisableBuiltin      bool
	DisableDLP          bool // Skip DLP scanning via gitleaks library (useful in fuzz/unit tests)
	SubprocessIsolation bool // Isolate shell interpreter in a subprocess for crash safety

	// PreChecker runs at step 1 on the original arguments.
	// Injected at construction time to avoid circular imports with selfprotect.
	PreChecker func(rawJSON string) *MatchResult

	// PostChecker runs at step 17 if no earlier check matched.
	// Used for late-stage plugins (sandbox, rate-limiter, etc.) that enforce
	// additional constraints beyond the rule engine.
	// A non-nil result becomes the final decision.
	PostChecker func(call ToolCall, info ExtractedInfo) *MatchResult
}

// RuleEvaluator is the consumer-facing interface for rule evaluation and DLP scanning.
// Implemented by *Engine. Consumers should depend on this interface, not *Engine directly,
// to enable testing with mock implementations.
type RuleEvaluator interface {
	Evaluate(call ToolCall) MatchResult
	ScanDLP(content string) *MatchResult
	RuleCount() int
}

// Compile-time check: *Engine implements RuleEvaluator.
var _ RuleEvaluator = (*Engine)(nil)

// ReloadCallback is called after rules are reloaded
type ReloadCallback func(rules []Rule)

// NewEngine creates a new path-based rule engine.
// The context controls the lifetime of worker subprocesses (shell, pwsh);
// canceling it terminates those subprocesses.
func NewEngine(ctx context.Context, cfg EngineConfig) (*Engine, error) {
	return NewEngineWithNormalizer(ctx, cfg, NewNormalizer())
}

// NewEngineWithNormalizer creates a new engine with a custom normalizer.
// The normalizer is used from the start so $HOME in YAML rules expands
// to the normalizer's home directory before pattern compilation.
// The context controls the lifetime of worker subprocesses.
func NewEngineWithNormalizer(ctx context.Context, cfg EngineConfig, normalizer *Normalizer) (*Engine, error) {
	loader := NewLoader(cfg.UserRulesDir)

	// Build extractor env that matches normalizer so shell interpreter
	// and path normalization agree on HOME, etc.
	extEnv := make(map[string]string, len(normalizer.env)+1)
	maps.Copy(extEnv, normalizer.env)
	if h := normalizer.GetHomeDir(); h != "" {
		extEnv["HOME"] = h
	}

	dlp, err := newDLPScanner(cfg.DisableDLP)
	if err != nil {
		return nil, fmt.Errorf("DLP init: %w", err)
	}

	e := &Engine{
		extractor:  NewExtractorWithEnv(extEnv),
		normalizer: normalizer,
		loader:     loader,
		preFilter:  NewPreFilter(),
		dlpScanner: dlp,
		config:     cfg,
		preChecker: cfg.PreChecker,
		hitCounts:  make(map[string]*int64),
	}
	if cfg.PostChecker != nil {
		e.postChecker.Store(&cfg.PostChecker)
	}

	if cfg.SubprocessIsolation {
		if exe, err := os.Executable(); err == nil {
			if err := e.extractor.EnableSubprocessIsolation(ctx, exe); err != nil {
				log.Warn("Shell worker failed to start (falling back to in-process): %v", err)
			}
		}
	}

	if runtime.GOOS == goosWindows {
		// Windows 10/11 always ships powershell.exe (5.1); pwsh.exe (7+) is
		// optional. pwsh.FindPwsh() should always succeed on supported platforms.
		if pwshPath, ok := pwsh.FindPwsh(); ok {
			if err := e.extractor.EnablePSWorker(ctx, pwshPath); err != nil {
				log.Warn("PS worker failed to start (falling back to heuristic PS transform): %v", err)
			}
		} else {
			log.Warn("powershell.exe not found — PS analysis degraded (unsupported Windows configuration)")
		}
	}

	// Load builtin rules
	builtinRules, err := loader.LoadBuiltin()
	if err != nil {
		return nil, err
	}

	// Add dynamic protection rules based on config (always locked)
	dynamicRules := generateProtectionRules(cfg)
	builtinRules = append(dynamicRules, builtinRules...)

	if cfg.DisableBuiltin {
		// Keep only locked rules — they cannot be disabled
		var locked []Rule
		for _, r := range builtinRules {
			if r.IsLocked() {
				locked = append(locked, r)
			}
		}
		log.Warn("Builtin rules disabled (%d locked rules remain active)", len(locked))
		builtinRules = locked
	}

	// Expand $HOME in YAML rule paths to actual home directory
	builtinRules = expandRuleHomes(builtinRules, normalizer.GetHomeDir())

	compiled, err := e.compileRules(builtinRules, true)
	if err != nil {
		return nil, err
	}
	e.builtin = compiled
	if !cfg.DisableBuiltin {
		log.Info("Loaded %d builtin rules (%d dynamic)", len(compiled), len(dynamicRules))
	}

	// Load user rules
	if err := e.ReloadUserRules(); err != nil {
		log.Warn("Failed to load user rules: %v", err)
		// Ensure builtin rules are merged even if user rules fail to load
		e.mu.Lock()
		e.rebuildMergedLocked()
		e.mu.Unlock()
	}

	return e, nil
}

// NewTestEngine creates a new engine from a list of rules.
// This is a convenience function for testing that bypasses loading from files.
func NewTestEngine(rules []Rule) (*Engine, error) {
	e := &Engine{
		extractor:  NewExtractor(),
		normalizer: NewNormalizer(),
		loader:     NewLoader(""),
		preFilter:  NewPreFilter(),
		dlpScanner: &DLPScanner{},
		config:     EngineConfig{DisableBuiltin: true},
		hitCounts:  make(map[string]*int64),
	}

	compiled, err := e.compileRules(rules, true)
	if err != nil {
		return nil, err
	}
	e.builtin = compiled
	e.rebuildMergedLocked()

	return e, nil
}

// NewTestEngineWithNormalizer creates a new engine with a custom normalizer.
// This is useful for testing with controlled environment variables.
func NewTestEngineWithNormalizer(rules []Rule, normalizer *Normalizer) (*Engine, error) {
	engine, err := NewTestEngine(rules)
	if err != nil {
		return nil, err
	}
	engine.normalizer = normalizer
	// Match the extractor's env to the normalizer's env so variable
	// expansion ($HOME, etc.) resolves consistently in tests.
	engine.extractor = NewExtractorWithEnv(normalizer.env)
	return engine, nil
}

// generateProtectionRules creates dynamic rules to protect Crust itself
func generateProtectionRules(cfg EngineConfig) []Rule {
	rules := []Rule{}

	// Only generate rules-dir protection when UserRulesDir is set,
	// otherwise the glob becomes "/**" which matches everything.
	if cfg.UserRulesDir != "" {
		// Rule 1: Block deletion of Crust rules directory
		rules = append(rules, Rule{
			Name:        "block-crust-rules-dir-delete",
			Description: "Block deletion of Crust rules directory",
			Locked:      lockedTrue,
			Block: Block{
				Paths: []string{cfg.UserRulesDir + "/**"},
			},
			Actions:  []Operation{OpDelete},
			Message:  "Blocked: Crust rules directory is protected from deletion.",
			Severity: SeverityCritical,
			Source:   SourceBuiltin,
		})

		// Rule 2: Block writing to rules directory (except through API)
		rules = append(rules, Rule{
			Name:        "block-crust-rule-file-write",
			Description: "Block direct modification of rule files",
			Locked:      lockedTrue,
			Block: Block{
				Paths: []string{cfg.UserRulesDir + "/*.yaml"},
			},
			Actions:  []Operation{OpWrite},
			Message:  "Blocked: Crust rule files cannot be modified directly. Use the API.",
			Severity: SeverityCritical,
			Source:   SourceBuiltin,
		})
	}

	// Rule 3: Block access to management API socket files
	rules = append(rules, Rule{
		Name:        "block-crust-socket-access",
		Description: "Block access to Crust management API sockets",
		Locked:      lockedTrue,
		Block: Block{
			Paths: []string{"**/.crust/crust-api-*.sock", "**/.crust/*.sock"},
		},
		Actions:  []Operation{OpRead, OpWrite, OpDelete},
		Message:  "Blocked: Crust management socket is protected.",
		Severity: SeverityCritical,
		Source:   SourceBuiltin,
	})

	return rules
}

// ReloadUserRules reloads rules from user directory.
// Integrity verification is performed inside LoadUser() using a read-once
// pattern: each file is read exactly once and the same bytes are used for
// both SHA3-256 checksum comparison and YAML parsing, eliminating any
// TOCTOU gap between integrity check and load.
func (e *Engine) ReloadUserRules() error {
	userRules, err := e.loader.LoadUser()
	if err != nil {
		return err
	}

	// Expand $HOME in user YAML rule paths
	userRules = expandRuleHomes(userRules, e.normalizer.GetHomeDir())

	compiled, err := e.compileRules(userRules, false)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.user = compiled
	e.rebuildMergedLocked()
	total := len(e.merged)
	e.mu.Unlock()

	log.Info("Loaded %d user rules, total %d active rules", len(compiled), total)

	// Notify reload callbacks
	e.notifyReload()

	return nil
}

// AddRulesFromYAML parses YAML content and appends the resulting rules
// to the user rule set. Useful for programmatic rule injection (e.g. libcrust).
func (e *Engine) AddRulesFromYAML(data []byte) error {
	parsed, err := e.loader.parseRuleSet(data, "inline", SourceCLI)
	if err != nil {
		return err
	}
	parsed = expandRuleHomes(parsed, e.normalizer.GetHomeDir())
	compiled, err := e.compileRules(parsed, false)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.user = append(e.user, compiled...)
	e.rebuildMergedLocked()
	e.mu.Unlock()
	return nil
}

// AddRulesFromFile adds rules from a file and reloads
func (e *Engine) AddRulesFromFile(path string) (string, error) {
	destPath, err := e.loader.AddRuleFile(path)
	if err != nil {
		return "", err
	}

	if err := e.ReloadUserRules(); err != nil {
		return destPath, err
	}

	return destPath, nil
}

// Evaluate runs six phases in order. The first decision ends evaluation.
func (e *Engine) Evaluate(call ToolCall) MatchResult {
	// Input (1–2). The pre-checker sees the original arguments.
	if e.preChecker != nil {
		if m := e.preChecker(string(call.Arguments)); m != nil {
			return *m
		}
	}
	call.Name = SanitizeToolName(call.Name)

	// Extract (3) and validate (4–11).
	info := e.extractor.Extract(call.Name, call.Arguments)
	if m := e.validate(&info); m != nil {
		return *m
	}

	// Resolve paths (12–14).
	paths, m := e.resolvePaths(info.Paths)
	if m != nil {
		return *m
	}

	// Match rules (15–16).
	if result := e.matchRules(&info, paths, call.Name); result.Matched {
		return result
	}

	// Post-check (17) only when no earlier check matched.
	if pc := e.postChecker.Load(); pc != nil {
		if m := (*pc)(call, info); m != nil {
			return *m
		}
	}
	return NoMatch()
}

// validate checks extracted fields before normalizing content for matching.
func (e *Engine) validate(info *ExtractedInfo) *MatchResult {
	// Step 4 uses the extracted hosts and JSON before Unicode normalization.
	if e.preChecker != nil && hostResolvesToLoopbackWithCrust(info.Hosts, info.RawJSON) {
		m := NewMatch("builtin:protect-crust-api", SeverityCritical, ActionBlock,
			"Cannot access Crust management API (DNS resolves to loopback)")
		return &m
	}

	// Step 5 checks environment assignments for the current OS.
	for name := range info.EnvVars {
		entry, ok := LookupDangerousEnv(name)
		if !ok || !entry.matchesOS(runtime.GOOS) {
			continue
		}
		m := NewMatch("builtin:block-dangerous-env", SeverityCritical, ActionBlock,
			fmt.Sprintf("Blocked: setting %s is dangerous — %s", name, entry.Chain))
		return &m
	}

	// Step 6 uses the structural redirect flag from shell extraction.
	if info.ExfilRedirect {
		m := NewMatch("detect-exfil-redirect", SeverityCritical, ActionBlock,
			"Blocked: file redirect with exfiltration commands (curl, wget, cat).")
		return &m
	}
	return e.validateContent(info)
}

// normalizeText normalizes identical content and argument JSON just once.
// Writes and edits can have distinct text, so both fields must be retained.
func (info *ExtractedInfo) normalizeText() {
	if info.Command != "" {
		info.Command = NormalizeUnicode(info.Command)
	}
	same := info.Content == info.RawJSON
	if info.Content != "" {
		info.Content = NormalizeUnicode(info.Content)
	}
	if same {
		info.RawJSON = info.Content
	} else if info.RawJSON != "" {
		info.RawJSON = NormalizeUnicode(info.RawJSON)
	}
}

// validateContent runs content validation (steps 7-11): Unicode normalization,
// null byte blocking, evasion blocking, obfuscation detection, and DLP.
// Mutates info fields (Command, Content, RawJSON) via pointer.
func (e *Engine) validateContent(info *ExtractedInfo) *MatchResult {
	// Step 7 normalizes all text used by the remaining checks.
	info.normalizeText()

	// Step 8 checks writes and unclassified operations.
	if (info.Operation == OpWrite || info.Operation == OpNone) && strings.ContainsRune(info.Content, 0) {
		m := NewMatch("builtin:block-null-byte-write", SeverityHigh, ActionBlock, "Cannot write content containing null bytes")
		return &m
	}

	// Step 9: Block evasive commands that prevent static analysis.
	if info.Evasive {
		m := NewMatch("builtin:block-shell-evasion", SeverityHigh, ActionBlock, info.EvasiveReason)
		return &m
	}

	// Step 10: PreFilter — detect obfuscation (base64, hex encoding).
	if info.Command != "" {
		if match := e.preFilter.Check(info.Command); match != nil {
			m := NewMatch("builtin:block-obfuscation", SeverityHigh, ActionBlock, fmt.Sprintf("Blocked: %s (%s)", match.Reason, match.PatternName))
			return &m
		}
	}

	// Step 11: DLP — detect API keys/tokens in all operations.
	// Scan Content first (clean text, better for structured patterns like FHIR).
	// Then scan RawJSON to catch secrets in non-content fields.
	if m := e.ScanDLP(info.Content); m != nil {
		return m
	}
	return e.ScanDLP(info.RawJSON)
}

// resolvePaths runs path resolution (steps 12-14): prepare paths,
// resolve symlinks, and check hardcoded path guards.
// Mobile virtual paths (mobile://) are passed through without filesystem
// operations — symlink resolution and glob expansion are meaningless for them.
func (e *Engine) resolvePaths(paths []string) ([]string, *MatchResult) {
	// Separate virtual paths from filesystem paths to avoid wasting cycles
	// on symlink resolution / glob expansion for mobile:// URIs.
	var fsPaths, virtualPaths []string
	for _, p := range paths {
		if IsMobileVirtualPath(p) {
			virtualPaths = append(virtualPaths, p)
		} else {
			fsPaths = append(fsPaths, p)
		}
	}

	// Step 12: Prepare paths — filter bare shell globs, normalize, expand filesystem globs.
	normalizedPaths := e.normalizer.PreparePaths(fsPaths)

	// Step 13: Resolve symlinks — match both original and resolved paths.
	resolvedPaths := e.normalizer.resolveSymlinks(normalizedPaths)
	allPaths := mergeUnique(normalizedPaths, resolvedPaths)

	// Step 14: Hardcoded path guards (after symlink resolution to catch symlink bypasses).
	if m := checkHardcodedPaths(allPaths); m != nil {
		return nil, m
	}

	// Re-add virtual paths (they bypass filesystem resolution but still need rule matching).
	allPaths = append(allPaths, virtualPaths...)

	return allPaths, nil
}

// getMergedRules returns the current merged rule set under read lock.
func (e *Engine) getMergedRules() []compiledRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.merged
}

// ExtractInfo extracts paths, hosts, operation, and command from a tool call
// without evaluating rules. Used by plugins that need the extracted info.
func (e *Engine) ExtractInfo(call ToolCall) ExtractedInfo {
	return e.extractor.Extract(call.Name, call.Arguments)
}

// EvaluateJSON is a convenience method that accepts JSON arguments.
func (e *Engine) EvaluateJSON(toolName string, argsJSON string) MatchResult {
	return e.Evaluate(ToolCall{
		Name:      toolName,
		Arguments: json.RawMessage(argsJSON),
	})
}

// blockResult creates a MatchResult for a blocking rule match.
// If matchedValue is non-empty, {path} and {host} placeholders in the message are expanded.
func blockResult(rule *Rule, matchedValue string) MatchResult {
	msg := rule.Message
	if matchedValue != "" {
		msg = strings.Replace(msg, "{path}", matchedValue, 1)
		msg = strings.Replace(msg, "{host}", matchedValue, 1)
	}
	return NewMatch(rule.Name, rule.GetSeverity(), ActionBlock, msg)
}

// GetRules returns all active rules
func (e *Engine) GetRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	rules := make([]Rule, len(e.merged))
	for i, cr := range e.merged {
		rule := cr.Rule
		// Update hit count from stats
		if count := e.hitCounts[rule.Name]; count != nil {
			rule.HitCount = atomic.LoadInt64(count)
		}
		rules[i] = rule
	}
	return rules
}

// GetBuiltinRules returns only builtin rules
func (e *Engine) GetBuiltinRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return extractRules(e.builtin)
}

// GetUserRules returns only user rules
func (e *Engine) GetUserRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return extractRules(e.user)
}

// extractRules converts a slice of compiledRule to a slice of Rule.
func extractRules(compiled []compiledRule) []Rule {
	rules := make([]Rule, len(compiled))
	for i, cr := range compiled {
		rules[i] = cr.Rule
	}
	return rules
}

// RuleCount returns total number of active rules
func (e *Engine) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.merged)
}

// LockedRuleCount returns the number of locked builtin rules
func (e *Engine) LockedRuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	count := 0
	for _, cr := range e.builtin {
		if cr.Rule.IsLocked() {
			count++
		}
	}
	return count
}

// CountLockedBuiltinRules returns the total number of locked builtin rules
// (YAML + dynamic) without requiring a full Engine instance.
func CountLockedBuiltinRules() int {
	loader := NewLoader("")
	yamlRules, err := loader.LoadBuiltin()
	if err != nil {
		return 0
	}
	dynamic := generateProtectionRules(EngineConfig{UserRulesDir: DefaultUserRulesDir()})
	count := len(dynamic) // all dynamic rules are locked
	for _, r := range yamlRules {
		if r.IsLocked() {
			count++
		}
	}
	return count
}

// SetPostChecker sets (or replaces) the post-checker function.
// This is useful when the post-checker depends on state created after
// the engine (e.g., a plugin registry).
func (e *Engine) SetPostChecker(fn func(call ToolCall, info ExtractedInfo) *MatchResult) {
	if fn == nil {
		e.postChecker.Store(nil)
	} else {
		e.postChecker.Store(&fn)
	}
}

// Close releases resources held by the engine (e.g. the PowerShell worker
// pool). It is safe to call concurrently and multiple times.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		if e.extractor != nil {
			e.extractor.Close()
		}
	})
}

// GetLoader returns the rule loader
func (e *Engine) GetLoader() *Loader {
	return e.loader
}

// ScanDLP runs DLP (Data Loss Prevention) patterns against content.
// Returns a non-nil MatchResult if a secret is detected, nil if clean.
// This is used by PipeInspect to scan server responses for leaked secrets.
func (e *Engine) ScanDLP(content string) *MatchResult {
	if content == "" {
		return nil
	}
	// Tier 1: hardcoded patterns (fast, always available)
	for _, pat := range dlpPatterns {
		var matched bool
		if pat.check != nil {
			matched = pat.check(content)
		} else {
			matched = pat.re.MatchString(content)
		}
		if matched {
			m := NewMatch(pat.name, SeverityCritical, ActionBlock, pat.message)
			return &m
		}
	}
	// Tier 2: crypto-specific DLP (checksum-validated)
	if m := scanCrypto(content); m != nil {
		r := NewMatch(m.name, SeverityCritical, ActionBlock, m.message)
		return &r
	}
	// Tier 3: gitleaks (if available)
	if findings := e.dlpScanner.Scan(content); len(findings) > 0 {
		f := findings[0]
		msg := "Blocked secret — " + f.Description
		if len(findings) > 1 {
			msg += fmt.Sprintf(" (and %d more)", len(findings)-1)
		}
		r := NewMatch("builtin:dlp-gitleaks-"+f.RuleID, SeverityHigh, ActionBlock, msg)
		return &r
	}
	return nil
}

// RuleValidationResult holds per-rule validation results.
type RuleValidationResult struct {
	Name  string `json:"name"`
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

// ValidateYAMLFull validates YAML content including pattern compilation.
// Returns per-rule validation results so callers can report all errors, not just the first.
func (e *Engine) ValidateYAMLFull(data []byte) ([]RuleValidationResult, error) {
	rules, err := e.loader.parseRuleSet(data, "inline", SourceCLI)
	if err != nil {
		return nil, err
	}

	results := make([]RuleValidationResult, 0, len(rules))
	for _, rule := range rules {
		result := RuleValidationResult{Name: rule.Name, Valid: true}
		if _, err := compileOneRule(rule); err != nil {
			result.Valid = false
			result.Error = err.Error()
		}
		results = append(results, result)
	}
	return results, nil
}

// GetAllRules returns all rules (builtin + user) as a flat slice.
// Useful for bulk operations like linting and export.
func (e *Engine) GetAllRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	rules := make([]Rule, 0, len(e.builtin)+len(e.user))
	for _, cr := range e.builtin {
		rules = append(rules, cr.Rule)
	}
	for _, cr := range e.user {
		rules = append(rules, cr.Rule)
	}
	return rules
}

// getCompiledRules returns all compiled rules (for inspection/debugging)
func (e *Engine) getCompiledRules() []compiledRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]compiledRule, len(e.merged))
	copy(out, e.merged)
	return out
}

// OnReload registers a callback to be called after rules are reloaded.
// The callback receives the complete list of all rules (builtin + user).
func (e *Engine) OnReload(callback ReloadCallback) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onReloadCallbacks = append(e.onReloadCallbacks, callback)
}

// notifyReload calls all registered reload callbacks.
func (e *Engine) notifyReload() {
	rules := e.GetAllRules()
	e.mu.RLock()
	cbs := make([]ReloadCallback, len(e.onReloadCallbacks))
	copy(cbs, e.onReloadCallbacks)
	e.mu.RUnlock()
	for _, cb := range cbs {
		go func(fn ReloadCallback) {
			defer func() {
				if r := recover(); r != nil {
					log.Warn("Panic in reload callback: %v", r)
				}
			}()
			fn(rules)
		}(cb)
	}
}

// rebuildMergedLocked rebuilds the merged rule list (must hold write lock)
func (e *Engine) rebuildMergedLocked() {
	// Combine builtin and user rules
	all := make([]compiledRule, 0, len(e.builtin)+len(e.user))
	all = append(all, e.builtin...)
	all = append(all, e.user...)

	// Sort by name for deterministic evaluation order.
	slices.SortStableFunc(all, func(a, b compiledRule) int {
		return cmp.Compare(a.Rule.Name, b.Rule.Name)
	})

	e.merged = all

	// Initialize hit counts for new rules
	for _, cr := range all {
		if _, exists := e.hitCounts[cr.Rule.Name]; !exists {
			var count int64
			e.hitCounts[cr.Rule.Name] = &count
		}
	}
}

// mergeUnique returns the union of two string slices, preserving order and
// removing duplicates. Used to combine pre-symlink and post-symlink resolved
// paths so that rule patterns match against both forms.
func mergeUnique(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	total := len(a) + len(b)
	result := make([]string, 0, total)
	result = append(result, a...)
	// Linear scan for small inputs (typical: 1-3 paths) avoids map allocation.
	if total <= 8 {
		for _, s := range b {
			found := slices.Contains(result, s)
			if !found {
				result = append(result, s)
			}
		}
		return result
	}
	seen := make(map[string]bool, total)
	result = result[:0] // reset; re-add a with dedup
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// incrementHitCount increments the hit count for a rule.
// Acquires RLock to safely read the hitCounts map, which may be written
// by rebuildMergedLocked during concurrent ReloadUserRules.
func (e *Engine) incrementHitCount(name string) {
	e.mu.RLock()
	count := e.hitCounts[name]
	e.mu.RUnlock()
	if count != nil {
		atomic.AddInt64(count, 1)
	}
}
