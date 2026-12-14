package rules

import (
	"fmt"
	"iter"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// safeShellParse wraps syntax.Parser.Parse with a recover guard.
// Defense-in-depth against potential parser panics on untrusted input.
// Known panics (declClause "export A0=$0(", etc.) were fixed upstream
// in mvdan.cc/sh v3.13.1-0.20260321; this guard remains for safety.
func safeShellParse(parser *syntax.Parser, cmd string) (file *syntax.File, err error) {
	defer func() {
		if r := recover(); r != nil {
			file = nil
			err = fmt.Errorf("parser panic: %v", r)
		}
	}()
	return parser.Parse(strings.NewReader(cmd), "")
}

// astForkBomb detects fork bomb patterns in a parsed shell AST.
// Returns a user-friendly reason string if a fork bomb is found, "" otherwise.
//
// Detects: :(){ :|:& };: and variants like bomb(){ bomb|bomb& };bomb
// AST shape: FuncDecl whose body calls the same function name.
func astForkBomb(file *syntax.File) string {
	for _, stmt := range file.Stmts {
		fd, ok := stmt.Cmd.(*syntax.FuncDecl)
		if !ok || fd.Name == nil {
			continue
		}
		funcName := fd.Name.Value
		// Walk the function body for a CallExpr referencing the same name
		selfCall := false
		syntax.Walk(fd.Body, func(node syntax.Node) bool {
			if selfCall {
				return false
			}
			ce, ok := node.(*syntax.CallExpr)
			if !ok || len(ce.Args) == 0 {
				return true
			}
			// First word of the call is the command name
			for _, part := range ce.Args[0].Parts {
				if lit, ok := part.(*syntax.Lit); ok && lit.Value == funcName {
					selfCall = true
					return false
				}
			}
			return true
		})
		if selfCall {
			return "fork bomb detected — function " + funcName + "() calls itself recursively"
		}
	}
	return ""
}

// extractInlineAssigns records both standalone and prefix assignments.
// Prefix assignments are absent from the runner's final symbol table.
// The same walk checks whether an empty runner result needs AST fallback.
func extractInlineAssigns(file *syntax.File, info *CallIR) (hasSubst bool) {
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			hasSubst = true
		case *syntax.CallExpr:
			for _, assign := range n.Assigns {
				if assign.Name == nil {
					continue
				}
				val := ""
				if assign.Value != nil {
					val = wordToLiteral(assign.Value)
				}
				if info.EnvVars == nil {
					info.EnvVars = make(map[string]string)
				}
				info.EnvVars[assign.Name.Value] = val
			}
		}
		return true
	})
	return hasSubst
}

// dynamicCommands identifies commands whose arguments may disappear in a
// dry run. Collect calls and assignments in one walk, then check arguments
// against all assignments in this runner input, including later ones.
func dynamicCommands(file *syntax.File) (names map[string]bool, ok bool) {
	ok = true
	vars := make(map[string]bool)
	calls := make([]*syntax.CallExpr, 0, 8)
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Value != nil && wordHasCmdSubst(n.Value) {
				// A declaration like export "$(echo X=demo)" has no static
				// variable name. Preserve the full AST fallback explicitly.
				if n.Name == nil {
					ok = false
					return false
				}
				vars[n.Name.Value] = true
			}
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 1 {
				calls = append(calls, call)
			}
		}
		return ok
	})
	if !ok {
		return nil, false
	}

	for _, call := range calls {
		for _, arg := range call.Args[1:] {
			if !wordHasDynContent(arg, vars) {
				continue
			}
			if name := normalizeParsedCmdName(wordToLiteral(call.Args[0])); name != "" {
				if names == nil {
					names = make(map[string]bool)
				}
				names[name] = true
			}
			break
		}
	}
	return names, true
}

// wordParts exposes direct and double-quoted word parts. Keep substitutions
// intact so their nested commands are analyzed in their own context.
func wordParts(w *syntax.Word) iter.Seq[syntax.WordPart] {
	return func(yield func(syntax.WordPart) bool) {
		for _, part := range w.Parts {
			if quoted, ok := part.(*syntax.DblQuoted); ok {
				for _, inner := range quoted.Parts {
					if !yield(inner) {
						return
					}
				}
			} else if !yield(part) {
				return
			}
		}
	}
}

func wordHasCmdSubst(w *syntax.Word) bool {
	for part := range wordParts(w) {
		if _, ok := part.(*syntax.CmdSubst); ok {
			return true
		}
	}
	return false
}

func wordHasDynContent(w *syntax.Word, vars map[string]bool) bool {
	for part := range wordParts(w) {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return true
		case *syntax.ParamExp:
			if vars[p.Param.Value] {
				return true
			}
		}
	}
	return false
}

// wordHasExpansion returns true if a Word contains any substitution or expansion
// (command substitution, process substitution, parameter expansion, arithmetic).
func wordHasExpansion(w *syntax.Word) bool {
	for part := range wordParts(w) {
		switch p := part.(type) {
		case *syntax.CmdSubst:
			// Empty command substitution ($() or ``) can't hide targets.
			if len(p.Stmts) > 0 {
				return true
			}
		case *syntax.ProcSubst:
			// Empty process substitution (<() or >()) can't hide targets.
			if len(p.Stmts) > 0 {
				return true
			}
		case *syntax.ParamExp, *syntax.ArithmExp:
			return true
		}
	}
	return false
}

// nodeHasUnsafe selects statements that need hybrid extraction. The dry
// runner cannot model asynchronous jobs or process substitution, and an
// unsupported redirect prevents the interpreter from running the command.
// Some conditions also require static extraction to cover both branches.
func nodeHasUnsafe(root syntax.Node) bool {
	found := false
	syntax.Walk(root, func(node syntax.Node) bool {
		if found {
			return false
		}
		switch n := node.(type) {
		case *syntax.Stmt:
			found = n.Background
		case *syntax.CoprocClause, *syntax.ProcSubst:
			found = true
		case *syntax.CallExpr:
			found = callNeedsStaticAnalysis(n)
		case *syntax.UnaryTest:
			// [[ -N file ]] depends on file timestamps unavailable in dry runs.
			found = n.Op == syntax.TsModif
		case *syntax.Redirect:
			found = !interpSupportsRedirect(n)
		}
		return !found
	})
	return found
}

// callNeedsStaticAnalysis recognizes conditions whose exit status in the
// dry runner can differ from Bash. In mvdan.cc/sh v3.15.0, shopt -p is
// unsupported, shopt -q queries runner-local options, and test -N needs
// file metadata. Keep conditional commands visible to the AST extractor.
func callNeedsStaticAnalysis(call *syntax.CallExpr) bool {
	if len(call.Args) < 2 {
		return false
	}

	// Resolve command name past "command" / "builtin" prefixes.
	var cmd string
	cmdIdx := 0
	for cmdIdx < len(call.Args) {
		cmd = wordToLiteral(call.Args[cmdIdx])
		if cmd != "command" && cmd != "builtin" {
			break
		}
		cmdIdx++
	}
	if cmdIdx >= len(call.Args) {
		return false
	}
	args := call.Args[cmdIdx+1:]

	switch cmd {
	case "shopt":
		for _, arg := range args {
			v := wordToLiteral(arg)
			if strings.HasPrefix(v, "-") && strings.ContainsAny(v, "pq") {
				return true
			}
		}
	case "test", "[":
		for _, arg := range args {
			if wordToLiteral(arg) == "-N" {
				return true
			}
		}
	}
	return false
}

// interpSupportsRedirect returns true if the mvdan.cc/sh interpreter can
// execute a command with this redirect without erroring. Redirect panics were
// fixed in v3.13.1-0.20260321 (all converted to error returns), but the
// interpreter still doesn't support all redirect operations — unsupported ops
// cause the command to not execute at all.
func interpSupportsRedirect(r *syntax.Redirect) bool {
	// fd >= 3 not supported
	if r.N != nil && r.N.Value != "" && r.N.Value != "0" && r.N.Value != "1" && r.N.Value != "2" {
		return false
	}
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrIn, syntax.WordHdoc,
		syntax.RdrAll, syntax.AppAll, syntax.Hdoc, syntax.DashHdoc:
		return true
	case syntax.DplOut:
		// >&1, >&2, >&- work. >&0 and other targets cause error return.
		if r.Word == nil {
			return false
		}
		w := wordToLiteral(r.Word)
		return w == "1" || w == "2" || w == "-"
	case syntax.DplIn:
		// Only <&- works. <&0, <&1, <&2, etc. all cause error return.
		return r.Word != nil && wordToLiteral(r.Word) == "-"
	case syntax.RdrInOut, syntax.RdrClob, syntax.AppClob, syntax.RdrAllClob, syntax.AppAllClob:
		// Interpreter returns error — command not executed.
		return false
	}
	return false // unknown op — conservative
}

// defuseStmt prepares a foreground copy for the dry runner. Keep the
// original AST intact for fallback and return any redirects removed from
// the copy so their paths can be attached to the interpreted command.
func defuseStmt(stmt *syntax.Stmt) (*syntax.Stmt, []*syntax.Redirect) {
	defused := *stmt
	defused.Background = false
	defused.Coprocess = false
	defused.Redirs = nil
	var stripped []*syntax.Redirect
	for _, r := range stmt.Redirs {
		if interpSupportsRedirect(r) {
			defused.Redirs = append(defused.Redirs, r)
		} else {
			stripped = append(stripped, r)
		}
	}
	if nodeHasUnsafe(&defused) {
		return nil, nil
	}
	return &defused, stripped
}

// isBareFileDescriptor returns true if s is a single digit (0-9),
// indicating a file descriptor number rather than a file path.
// Shell redirects like >&2 or >0 target fds, not files.
func isBareFileDescriptor(s string) bool {
	return len(s) == 1 && s[0] >= '0' && s[0] <= '9'
}

// addRedirects records literal targets in source order. The full AST path
// also retains numeric inputs and here-strings. When supplementing a runner
// result, only restore file paths from stripped redirects.
func (pc *parsedCommand) addRedirects(redirs []*syntax.Redirect, stripped bool) {
	for _, r := range redirs {
		if r.Word == nil {
			continue
		}
		p := wordToLiteral(r.Word)
		if p == "" {
			continue
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll,
			syntax.RdrClob, syntax.AppClob, syntax.RdrAllClob, syntax.AppAllClob:
			if !isBareFileDescriptor(p) {
				pc.RedirPaths = append(pc.RedirPaths, p)
			}
		case syntax.RdrIn, syntax.RdrInOut, syntax.WordHdoc:
			if !stripped || (r.Op != syntax.WordHdoc && !isBareFileDescriptor(p)) {
				pc.RedirInPaths = append(pc.RedirInPaths, p)
			}
		case syntax.DplIn, syntax.DplOut, syntax.Hdoc, syntax.DashHdoc:
			// Descriptor duplication and heredoc delimiters have no file path.
		}
	}
}

// extractFromAST reads literal commands and redirects in source order.
// In hybrid mode, return process substitutions and coprocesses separately
// so the runner can expand their variables without counting them twice.
func extractFromAST(root syntax.Node, separateInner bool) (commands []parsedCommand, inner []*syntax.Stmt) {
	syntax.Walk(root, func(node syntax.Node) bool {
		if separateInner {
			switch n := node.(type) {
			case *syntax.ProcSubst:
				inner = append(inner, n.Stmts...)
				return false
			case *syntax.CoprocClause:
				if n.Stmt != nil {
					inner = append(inner, n.Stmt)
				}
				return false
			}
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}

		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true // continue into nested structures (BinaryCmd, IfClause, etc.)
		}

		name := normalizeParsedCmdName(wordToLiteral(call.Args[0]))
		if name == "" {
			return true
		}

		pc := parsedCommand{Name: name}
		pc.addRedirects(stmt.Redirs, false)
		for _, w := range call.Args[1:] {
			if s := wordToLiteral(w); s != "" {
				pc.Args = append(pc.Args, s)
			}
			if wordHasExpansion(w) {
				pc.HasSubst = true
			}
		}
		commands = append(commands, pc)
		return true // continue walking for nested commands
	})
	return commands, inner
}

// wordToLiteral extracts the literal text content from a syntax.Word,
// concatenating Lit, SglQuoted, and literal parts of DblQuoted nodes.
// Returns "" if the word contains only non-literal parts (substitutions, etc.).
func wordToLiteral(w *syntax.Word) string {
	if len(w.Parts) == 1 {
		if lit, ok := w.Parts[0].(*syntax.Lit); ok {
			return unescapeShellLit(lit.Value)
		}
	}
	var buf strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			buf.WriteString(unescapeShellLit(p.Value))
		case *syntax.SglQuoted:
			value := p.Value
			if p.Dollar && strings.Contains(value, `\`) {
				// Decode only this ANSI-C literal. Other parts of w may be dynamic.
				if decoded, err := expand.Literal(nil, &syntax.Word{Parts: []syntax.WordPart{p}}); err == nil {
					value = decoded
				}
			}
			buf.WriteString(value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					buf.WriteString(unescapeDblQuotedLit(lit.Value))
				}
			}
		}
	}
	return buf.String()
}

// unescapeShellLit processes backslash escapes in shell literal values.
// In bash, \X produces X (the backslash is consumed as an escape character).
// A trailing backslash with nothing after it is a line continuation and is dropped.
// This matches what the shell interpreter does when expanding unquoted/double-quoted words.
func unescapeShellLit(s string) string {
	if !strings.Contains(s, `\`) {
		return s // fast path: no escapes
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			// trailing backslash: line continuation, drop it
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// unescapeDblQuotedLit processes backslash escapes inside double-quoted strings.
// In bash double quotes, only \$, \`, \", \\, and \newline are escape sequences.
// All other \X sequences keep both the backslash and X (e.g., \0 stays as \0).
func unescapeDblQuotedLit(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			switch next {
			case '$', '`', '"', '\\', '\n':
				i++
				if next != '\n' { // \newline is line continuation (dropped)
					b.WriteByte(next)
				}
			default:
				b.WriteByte('\\')
			}
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
