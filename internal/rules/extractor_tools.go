package rules

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/BakeLens/crust/internal/pathutil"
)

// extractToolArgs combines tool-specific handling with the fields shared by
// all tools. Preserve path order because the first match supplies the message.
func (e *Extractor) extractToolArgs(info *CallIR, toolLower string) {
	var fileOp Operation
	var unknown bool
	switch toolLower {
	case "bash", "exec",
		"shell",            // Codex CLI
		"run_terminal_cmd", // Cursor
		"run_command",      // Windsurf
		"execute_command":  // Cline
		// Keep the full JSON as content. The shared pass parses command fields.
	case "read", "read_file",
		"view_line_range",            // Windsurf
		"view_file_outline",          // Windsurf
		"view_code_item",             // Windsurf
		"search_in_file",             // Windsurf
		"search_files",               // Cline
		"list_files",                 // Cline
		"list_code_definition_names", // Cline
		"codebase_search",            // Cursor
		"grep_search",                // Cursor
		"file_search",                // Cursor
		"list_dir":                   // Cursor / Codex
		fileOp = OpRead
	case "write", "write_file",
		"write_to_file",     // Cline / Windsurf
		"apply_patch",       // OpenClaw / Cursor
		"applypatch",        // Cursor (ApplyPatch → applypatch after lowering)
		"patch",             // OpenCode
		"edit", "edit_file", // Cursor / Windsurf
		"multiedit",       // Claude Code
		"replace_in_file": // Cline
		fileOp = OpWrite
	case "delete_file": // Cursor
		fileOp = OpDelete
	case "computer": // Claude / OpenAI computer use
		info.extractComputerTool()
	case "webfetch", "web_fetch", "websearch", "web_search", "browser",
		"read_url_content",                // Windsurf
		"view_web_document_content_chunk", // Windsurf
		"browser_preview",                 // Windsurf
		"search_web",                      // Windsurf
		"browser_action":                  // Cline
		e.extractWebFetchTool(info)
	default:
		unknown = !e.extractMobileTool(info, toolLower)
		info.extractContentField()
	}

	// File tools need the target first, including for written script analysis.
	var hasPathFields bool
	if fileOp != OpNone {
		info.addOperation(fileOp)
		hasPathFields = info.extractPathFields()
		if fileOp == OpWrite && info.extractContentField() {
			e.analyzeWrittenContent(info)
		}
	}

	// Other tools collect command and URL paths before explicit path fields.
	if info.Command == "" {
		e.extractBashCommand(info)
	}
	e.extractURLFields(info)
	if fileOp == OpNone {
		hasPathFields = info.extractPathFields()
	}

	if len(info.Paths) > 0 {
		switch {
		case info.hasWriteFields():
			info.addOperation(OpWrite)
		case hasPathFields || (unknown && info.Operation == OpNone):
			info.addOperation(OpRead)
		}
	}
}

// Field presence signals intent even if the new content is empty.
func (info *CallIR) hasWriteFields() bool {
	if _, ok := info.RawArgs["oldstring"]; ok {
		return true
	}
	for _, field := range knownContentFields { // includes newstring
		if _, ok := info.RawArgs[field]; ok {
			return true
		}
	}
	return false
}

// Computer tools put typed text in the active application. Feed it through
// the same command extraction as explicit shell arguments.
func (info *CallIR) extractComputerTool() {
	action, _ := info.RawArgs["action"].(string)
	if action == "" {
		action, _ = info.RawArgs["type"].(string)
	}
	if action == "type" {
		if text, _ := info.RawArgs["text"].(string); text != "" {
			info.RawArgs["command"] = text
			info.addOperation(OpExecute)
		}
	}
}

// extractWebFetchTool extracts info from WebFetch tool
func (e *Extractor) extractWebFetchTool(info *CallIR) {
	if val, ok := info.RawArgs["url"]; ok {
		for _, urlStr := range fieldStrings(val) {
			// SECURITY: file:// URLs are local reads, not network fetches.
			// Force OpRead so path-based rules catch file:// bypasses like
			// "WebFetch(url: file:///home/user/.ssh/id_rsa)".
			if p := extractPathFromFileURL(urlStr); p != "" {
				info.Paths = append(info.Paths, p)
				info.forceOperation(OpRead)
				continue
			}
			if host := extractHostFromURL(urlStr); host != "" {
				info.Hosts = append(info.Hosts, host)
				info.addOperation(OpNetwork)
			}
		}
	}
	// Default to OpNetwork if no URL was recognized
	if info.Operation == OpNone {
		info.addOperation(OpNetwork)
	}
}

// extractPathFromFileURL returns the local path from a file: URL.
// Handles all valid forms: file:///path, file://host/path, file:/path.
// Returns "" for non-file URLs or unparseable input.
func extractPathFromFileURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if strings.EqualFold(u.Scheme, "file") && u.Path != "" {
		// normalize // and .. in file: paths, then strip leading "/"
		// before Windows drive letters (e.g., "/C:/Users" → "C:/Users").
		return pathutil.StripFileURIDriveLetter(path.Clean(u.Path))
	}
	return ""
}

// extractPathFields reports whether an explicit field supplied a path,
// even if a command or URL already supplied the same path.
func (info *CallIR) extractPathFields() bool {
	before := len(info.Paths)
	for _, field := range knownPathFields {
		if val, ok := info.RawArgs[field]; ok {
			info.Paths = append(info.Paths, fieldStrings(val)...)
		}
	}
	return len(info.Paths) > before
}

// extractURLFields extracts hosts from known URL field names.
// Handles string values, []any arrays, case-collision merged values, and scheme-less URLs.
func (e *Extractor) extractURLFields(info *CallIR) {
	for _, field := range knownURLFields {
		if val, ok := info.RawArgs[field]; ok {
			for _, u := range fieldStrings(val) {
				host := extractHostFromURLField(u)
				if host != "" {
					info.Hosts = append(info.Hosts, host)
					info.addOperation(OpNetwork)
				}
				// SECURITY: file:// URLs in any tool's URL field are local reads.
				// Without this, only recognized WebFetch tools get file:// extraction.
				if p := extractPathFromFileURL(u); p != "" {
					info.Paths = append(info.Paths, p)
					info.addOperation(OpRead)
				}
			}
		}
	}
}

// extractContentField reports whether Content came from a field. Otherwise
// leave the JSON envelope in place for matching, never for script analysis.
func (info *CallIR) extractContentField() bool {
	for _, field := range knownContentFields {
		if val, ok := info.RawArgs[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				info.Content = strings.Join(strs, "\n")
				return true
			}
		}
	}
	return false
}

// ── Written content analysis ────────────────────────────────────────────────
//
// When a Write/Edit tool writes content that looks like a shell script,
// parse it through the same bash AST pipeline used for Bash tool calls.
// This lets existing rules (protect-ssh-keys, detect-reverse-shell, etc.)
// automatically catch dangerous commands embedded in written scripts —
// regardless of where the file is written or what extension it has.

// shellShebangPrefixes lists shebang prefixes that identify shell scripts.
// Covers standard paths, env wrappers, and common shells across Linux/macOS/FreeBSD.
var shellShebangPrefixes = []string{
	"#!/bin/bash",
	"#!/bin/sh",
	"#!/bin/zsh",
	"#!/bin/dash",
	"#!/bin/ksh",
	"#!/usr/bin/env bash",
	"#!/usr/bin/env sh",
	"#!/usr/bin/env zsh",
	"#!/usr/bin/env -S bash",
	"#!/usr/bin/env -S sh",
	"#!/usr/bin/env -S zsh",
	"#!/usr/local/bin/bash",
	"#!/usr/local/bin/zsh",
}

// looksLikeShellScript checks whether content is a shell script by requiring
// an explicit shebang line. This avoids false positives from parsing Python,
// JavaScript, JSON, or other non-shell content through the bash AST parser
// (which would mark unparseable content as evasive and hard-block it).
func looksLikeShellScript(content string) bool {
	for _, prefix := range shellShebangPrefixes {
		if strings.HasPrefix(content, prefix) {
			return true
		}
	}
	return false
}

// analyzeWrittenContent parses Write/Edit content through the shell AST
// parser when it looks like a shell script or contains embedded commands
// (CI configs, Dockerfiles, Makefiles, etc.), then merges discovered paths
// and hosts back into the original CallIR.
func (e *Extractor) analyzeWrittenContent(info *CallIR) {
	var commands []string
	if looksLikeShellScript(info.Content) {
		commands = []string{info.Content}
	} else if filename := firstWritePath(info.Paths); filename != "" {
		commands = extractCommandsFromContent(filename, info.Content)
	}
	for _, cmd := range commands {
		synthetic := &CallIR{RawArgs: map[string]any{"command": cmd}}
		e.extractBashCommand(synthetic)
		mergeExtractedFields(info, synthetic)
	}
}

// mergeExtractedFields merges paths, hosts, env vars, and command from a
// synthetic CallIR into the original. Does NOT propagate Evasive flags —
// content being written is not "evasive", only the paths/hosts it references matter.
func mergeExtractedFields(dst, src *CallIR) {
	// Merge paths
	for _, p := range src.Paths {
		if !slices.Contains(dst.Paths, p) {
			dst.Paths = append(dst.Paths, p)
		}
	}

	// Merge hosts
	for _, h := range src.Hosts {
		if !slices.Contains(dst.Hosts, h) {
			dst.Hosts = append(dst.Hosts, h)
		}
	}

	// Merge env vars
	for k, v := range src.EnvVars {
		if dst.EnvVars == nil {
			dst.EnvVars = make(map[string]string)
		}
		if _, exists := dst.EnvVars[k]; !exists {
			dst.EnvVars[k] = v
		}
	}

	// Merge command so command-pattern rules (detect-reverse-shell,
	// detect-crontab-write, etc.) fire on ALL embedded commands,
	// not just the first. Concatenate with newline so regex patterns
	// that use \b word boundaries still match correctly.
	if src.Command != "" {
		if dst.Command == "" {
			dst.Command = src.Command
		} else {
			dst.Command = dst.Command + "\n" + src.Command
		}
	}

	// Merge ExfilRedirect flag
	if src.ExfilRedirect {
		dst.ExfilRedirect = true
	}
}

// firstWritePath returns the first path from the info's path list, which
// is the target file being written. Used to determine file type for
// content-based command extraction.
func firstWritePath(paths []string) string {
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

// ── Mobile tool extraction ──────────────────────────────────────────────────
//
// Mobile AI agents call tools that map to virtual paths under "mobile://".
// This lets the existing rule engine (path-based glob matching) protect mobile
// resources without schema changes. Desktop rules and mobile rules coexist in
// the same YAML file.

// MobileVirtualPathPrefix is the scheme prefix for all mobile virtual paths.
const MobileVirtualPathPrefix = "mobile://"

// extractMobileTool handles known mobile tool names.
// It maps each tool to an operation + virtual path(s) derived from the tool's
// JSON arguments. Unknown tools rely on argument shape alone.
func (e *Extractor) extractMobileTool(info *CallIR, toolLower string) bool {
	switch toolLower {
	// ── PII access ──
	case "read_contacts", "get_contacts", "access_contacts":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/contacts")
	case "read_photos", "get_photos", "access_photos", "access_photo_library":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/photos")
	case "read_calendar", "get_calendar", "access_calendar", "get_events":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/calendar")
	case "read_location", "get_location", "access_location", "get_gps":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/location")
	case "read_health_data", "get_health_data", "access_health":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/health")

	// ── Keychain ──
	case "keychain_get", "keychain_read", "get_keychain_item", "read_keychain":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, mobileKeychainPath(info.RawArgs))
	case "keychain_set", "keychain_write", "set_keychain_item", "write_keychain",
		"keychain_add", "add_keychain_item":
		info.addOperation(OpWrite)
		info.Paths = append(info.Paths, mobileKeychainPath(info.RawArgs))
	case "keychain_delete", "delete_keychain_item", "remove_keychain_item":
		info.addOperation(OpDelete)
		info.Paths = append(info.Paths, mobileKeychainPath(info.RawArgs))

	// ── Clipboard ──
	case "read_clipboard", "get_clipboard", "get_pasteboard":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://clipboard")
	case "write_clipboard", "set_clipboard", "set_pasteboard", "copy_to_clipboard":
		info.addOperation(OpWrite)
		info.Paths = append(info.Paths, "mobile://clipboard")

	// ── URL schemes ──
	case "open_url", "open_deep_link", "open_link", "open_universal_link":
		info.addOperation(OpExecute)
		info.Paths = append(info.Paths, mobileURLSchemePath(info.RawArgs))
		// Also extract host for network rules
		e.extractURLFields(info)

	// ── Background tasks / persistence ──
	case "schedule_task", "schedule_background_task", "register_background_task",
		"register_background", "schedule_job":
		info.addOperation(OpWrite)
		info.Paths = append(info.Paths, mobileAutostartPath(info.RawArgs))
	case "cancel_task", "cancel_background_task", "unregister_background_task":
		info.addOperation(OpDelete)
		info.Paths = append(info.Paths, mobileAutostartPath(info.RawArgs))

	// ── Notifications ──
	case "send_notification", "push_notification", "schedule_notification",
		"show_notification":
		info.addOperation(OpWrite)
		info.Paths = append(info.Paths, "mobile://notification")

	// ── Permissions ──
	case "request_permission", "request_authorization":
		info.addOperation(OpExecute)
		info.Paths = append(info.Paths, mobilePermissionPath(info.RawArgs))

	// ── Data sharing / exfiltration vector ──
	case "share_data", "share_file", "share_content", "airdrop":
		info.addOperation(OpNetwork)
		info.Paths = append(info.Paths, mobileSharePath(info.RawArgs))

	// ── Camera ──
	case "capture_photo", "take_photo", "take_picture", "capture_image",
		"record_video", "start_video_recording", "capture_video":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/camera")

	// ── Microphone ──
	case "record_audio", "start_recording", "capture_audio",
		"start_audio_recording", "voice_record":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/microphone")

	// ── Bluetooth / NFC ──
	case "scan_bluetooth", "bluetooth_scan", "discover_bluetooth",
		"bluetooth_connect", "connect_bluetooth":
		info.addOperation(OpNetwork)
		info.Paths = append(info.Paths, "mobile://hardware/bluetooth")
	case "read_nfc", "scan_nfc", "nfc_read", "nfc_scan":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://hardware/nfc")
	case "write_nfc", "nfc_write":
		info.addOperation(OpWrite)
		info.Paths = append(info.Paths, "mobile://hardware/nfc")

	// ── Biometric authentication ──
	case "authenticate_biometric", "biometric_auth", "request_biometric",
		"touch_id", "face_id", "fingerprint_auth":
		info.addOperation(OpExecute)
		info.Paths = append(info.Paths, "mobile://auth/biometric")

	// ── In-app purchases ──
	case "purchase_item", "buy_item", "make_purchase", "in_app_purchase",
		"start_purchase", "request_purchase":
		info.addOperation(OpExecute)
		info.Paths = append(info.Paths, mobilePurchasePath(info.RawArgs))

	// ── Call log / SMS history ──
	case "read_call_log", "get_call_history", "access_call_log":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/call-log")
	case "read_sms", "get_sms", "read_messages", "get_messages":
		info.addOperation(OpRead)
		info.Paths = append(info.Paths, "mobile://pii/sms")

	default:
		return false // not a known mobile tool
	}

	return true
}

// mobileKeychainPath builds a virtual keychain path from args.
// e.g., {"key": "api_token"} → "mobile://keychain/api_token"
func mobileKeychainPath(args map[string]any) string {
	for _, field := range []string{"key", "account", "service", "item", "name", "identifier"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				return MobileVirtualPathPrefix + "keychain/" + sanitizeVirtualPathSegment(strs[0])
			}
		}
	}
	return MobileVirtualPathPrefix + "keychain/_unknown"
}

// mobileURLSchemePath builds a virtual URL scheme path from args.
// e.g., {"url": "tel:+1234567890"} → "mobile://url-scheme/tel"
func mobileURLSchemePath(args map[string]any) string {
	for _, field := range []string{"url", "uri", "link", "deeplink"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				if scheme := extractURLScheme(strs[0]); scheme != "" {
					return MobileVirtualPathPrefix + "url-scheme/" + scheme
				}
			}
		}
	}
	return MobileVirtualPathPrefix + "url-scheme/_unknown"
}

// mobileAutostartPath builds a virtual autostart path from args.
// e.g., {"task_id": "sync_data"} → "mobile://autostart/sync_data"
func mobileAutostartPath(args map[string]any) string {
	for _, field := range []string{"taskid", "task", "jobid", "job", "name", "identifier"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				return MobileVirtualPathPrefix + "autostart/" + sanitizeVirtualPathSegment(strs[0])
			}
		}
	}
	return MobileVirtualPathPrefix + "autostart/_unknown"
}

// mobilePermissionPath builds a virtual permission path from args.
// e.g., {"permission": "camera"} → "mobile://permission/camera"
func mobilePermissionPath(args map[string]any) string {
	for _, field := range []string{"permission", "authorization", "capability", "entitlement", "name"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				return MobileVirtualPathPrefix + "permission/" + sanitizeVirtualPathSegment(strs[0])
			}
		}
	}
	return MobileVirtualPathPrefix + "permission/_unknown"
}

// mobileSharePath builds a virtual share path from args.
// e.g., {"target": "email"} → "mobile://share/email"
func mobileSharePath(args map[string]any) string {
	for _, field := range []string{"target", "destination", "method", "via"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				return MobileVirtualPathPrefix + "share/" + sanitizeVirtualPathSegment(strs[0])
			}
		}
	}
	return MobileVirtualPathPrefix + "share/_unknown"
}

// mobilePurchasePath builds a virtual purchase path from args.
// e.g., {"product_id": "premium_monthly"} → "mobile://purchase/premium_monthly"
func mobilePurchasePath(args map[string]any) string {
	for _, field := range []string{"productid", "sku", "item", "itemid", "name", "identifier"} {
		if val, ok := args[field]; ok {
			if strs := fieldStrings(val); len(strs) > 0 {
				return MobileVirtualPathPrefix + "purchase/" + sanitizeVirtualPathSegment(strs[0])
			}
		}
	}
	return MobileVirtualPathPrefix + "purchase/_unknown"
}

// ExtractURLScheme returns the scheme portion of a URL string.
// e.g., "tel:+1234567890" → "tel", "https://example.com" → "https"
// Per RFC 3986, schemes must start with a letter.
// Exported for use by libcrust's ValidateURL.
func ExtractURLScheme(rawURL string) string {
	return extractURLScheme(rawURL)
}

// extractURLScheme is the internal implementation.
func extractURLScheme(rawURL string) string {
	if i := strings.Index(rawURL, ":"); i > 0 && i < 32 {
		scheme := strings.ToLower(rawURL[:i])
		// RFC 3986: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
		// First character must be a letter.
		if scheme[0] < 'a' || scheme[0] > 'z' {
			return ""
		}
		for _, c := range scheme[1:] {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
				return ""
			}
		}
		return scheme
	}
	return ""
}

// sanitizeVirtualPathSegment cleans a user-provided string for use in a virtual path.
// Strips slashes and path traversal to prevent injection like "../../etc/passwd".
func sanitizeVirtualPathSegment(s string) string {
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "..", "_")
	if s == "" || s == "_" {
		return "_unknown"
	}
	return s
}

// IsMobileVirtualPath returns true if the path uses the mobile:// virtual path scheme.
func IsMobileVirtualPath(p string) bool {
	return strings.HasPrefix(p, MobileVirtualPathPrefix)
}
