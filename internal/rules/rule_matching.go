package rules

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// matchRules uses one snapshot for both phases. Extract populates Operations.
func (e *Engine) matchRules(info *CallIR, paths []string, toolName string) MatchResult {
	rules := e.getMergedRules()
	if info.Operation != OpNone {
		// Step 15 includes content-only rules in the normal rule order.
		in := matchContext{
			paths:   paths,
			hosts:   info.Hosts,
			tool:    matchText{value: toolName},
			command: matchText{value: info.Command},
			content: matchText{value: info.Content},
		}
		for i := range rules {
			r := &rules[i]
			if !r.Rule.HasAnyAction(info.Operations) {
				continue
			}
			if ok, value := in.matchRule(r); ok {
				return e.ruleHit(&r.Rule, value)
			}
		}
		// With content present, step 16 would repeat the same matches.
		if info.Content != "" {
			return NoMatch()
		}
	}

	// Step 16 checks unknown operations or falls back to JSON when a
	// known operation had no extracted content. Keep the action filter
	// for known operations even when using the JSON fallback.
	text := matchText{value: cmp.Or(info.Content, info.RawJSON)}
	if text.value == "" {
		return NoMatch()
	}
	for i := range rules {
		r := &rules[i]
		if !r.Rule.IsContentOnly() || r.MatchCompiled == nil {
			continue
		}
		if info.Operation != OpNone && !r.Rule.HasAnyAction(info.Operations) {
			continue
		}
		if text.matches(r.MatchCompiled.ContentRegex, r.MatchCompiled.ContentLower) {
			return e.ruleHit(&r.Rule, "")
		}
	}
	return NoMatch()
}

func (e *Engine) ruleHit(rule *Rule, value string) MatchResult {
	e.incrementHitCount(rule.Name)
	return blockResult(rule, value)
}

// matchText caches case folding for literal patterns within one evaluation.
// Regexes always receive the original case.
type matchText struct {
	value string
	lower string
}

func (text *matchText) matches(re *regexp.Regexp, literal string) bool {
	if text.value == "" {
		return false
	}
	if re != nil {
		return re.MatchString(text.value)
	}
	return strings.Contains(text.lowercase(), literal)
}

func (text *matchText) lowercase() string {
	if text.lower == "" {
		text.lower = strings.ToLower(text.value)
	}
	return text.lower
}

// matchContext holds the inputs and lazy text caches for one rule pass.
type matchContext struct {
	paths, hosts           []string
	tool, command, content matchText
}

// matchRule returns the first matching path or host for message expansion.
func (in *matchContext) matchRule(r *compiledRule) (bool, string) {
	if r.PathMatcher != nil && len(in.paths) > 0 {
		if ok, path := r.PathMatcher.MatchAny(in.paths); ok {
			return true, path
		}
	}
	if r.HostMatcher != nil && len(in.hosts) > 0 {
		if ok, host := r.HostMatcher.MatchAnyHost(in.hosts); ok {
			return true, host
		}
	}
	if r.MatchCompiled != nil && in.matches(r.MatchCompiled) {
		return true, ""
	}
	if len(r.AllCompiledMatches) > 0 && in.matchesAll(r.AllCompiledMatches) {
		return true, ""
	}
	for i := range r.AnyCompiledMatches {
		if in.matches(&r.AnyCompiledMatches[i]) {
			return true, ""
		}
	}
	return false, ""
}

func (in *matchContext) matchesAll(conditions []compiledMatch) bool {
	for i := range conditions {
		if !in.matches(&conditions[i]) {
			return false
		}
	}
	return true
}

// matches requires every populated field of a single condition to match.
func (in *matchContext) matches(cm *compiledMatch) bool {
	m := &cm.Match
	if m.Path != "" && !matchAnyRegexGlob(in.paths, cm.PathRegex, cm.PathGlob, "") {
		return false
	}
	if m.Command != "" && !in.command.matches(cm.CommandRegex, cm.CommandLower) {
		return false
	}
	if m.Host != "" && !matchAnyRegexGlob(in.hosts, cm.HostRegex, cm.HostGlob, m.Host) {
		return false
	}
	if m.Content != "" && !in.content.matches(cm.ContentRegex, cm.ContentLower) {
		return false
	}
	return len(m.Tools) == 0 || slices.Contains(m.Tools, in.tool.lowercase())
}
