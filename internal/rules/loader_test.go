package rules

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/BakeLens/crust/internal/pathutil"
)

func TestIsYAMLFile(t *testing.T) {
	tests := []struct {
		name string
		file string
		want bool
	}{
		{"lowercase .yaml", "rules.yaml", true},
		{"uppercase .YAML", "rules.YAML", true},
		{"mixed .Yaml", "rules.Yaml", true},
		{"yml extension", "rules.yml", false},
		{"no extension", "Makefile", false},
		{"empty", "", false},
		{"nested path", "rules.d/custom.YAML", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isYAMLFile(tt.file); got != tt.want {
				t.Errorf("isYAMLFile(%q) = %v, want %v", tt.file, got, tt.want)
			}
		})
	}
}

func TestLoader_RejectsUnknownYAMLFields(t *testing.T) {
	content := `rules:
  - block: "**/.env"
    bloock: "typo"
`
	loader := NewLoader(t.TempDir())
	// Test parseRuleSet directly — LoadUser logs+skips bad files by design.
	_, err := loader.parseRuleSet([]byte(content), "test.yaml", SourceUser)
	if err == nil {
		t.Fatal("expected error for unknown YAML field 'bloock', got nil")
	}
	if !strings.Contains(err.Error(), "unknown fields") {
		t.Errorf("expected 'unknown fields' error, got: %v", err)
	}
}

func TestValidatePathInDirectory_CaseInsensitive(t *testing.T) {
	if pathutil.DefaultFS().CaseSensitive {
		t.Skip("case-insensitive path validation not applicable on case-sensitive filesystem")
	}

	// Create a temp rules directory with mixed-case parent
	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "Rules.D")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a rule file
	ruleFile := filepath.Join(rulesDir, "test.yaml")
	if err := os.WriteFile(ruleFile, []byte("name: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Loader uses the mixed-case dir
	loader := NewLoader(rulesDir)

	// Validate should succeed — the file is inside the directory
	path, err := loader.ValidatePathInDirectory("test.yaml")
	if err != nil {
		t.Fatalf("ValidatePathInDirectory failed for valid file: %v", err)
	}
	if path == "" {
		t.Fatal("ValidatePathInDirectory returned empty path")
	}
}

func TestValidatePathInDirectory_TraversalBlocked(t *testing.T) {
	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(rulesDir)

	// Path traversal must be blocked regardless of case sensitivity
	_, err := loader.ValidatePathInDirectory("../../../etc/passwd")
	if err == nil {
		t.Fatal("ValidatePathInDirectory should reject path traversal")
	}
}

func TestAddRuleFile_NoOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a source rule file
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ruleContent := []byte("rules:\n  - block: \"**/secret\"\n")
	srcPath := filepath.Join(srcDir, "test.yaml")
	if err := os.WriteFile(srcPath, ruleContent, 0o644); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(rulesDir)

	// First add should use the original filename.
	dest1, err := loader.AddRuleFile(srcPath)
	if err != nil {
		t.Fatalf("first AddRuleFile: %v", err)
	}
	if filepath.Base(dest1) != "test.yaml" {
		t.Fatalf("expected test.yaml, got %s", filepath.Base(dest1))
	}

	// Second add should get a timestamped name (not overwrite the first).
	dest2, err := loader.AddRuleFile(srcPath)
	if err != nil {
		t.Fatalf("second AddRuleFile: %v", err)
	}
	if dest2 == dest1 {
		t.Fatal("second AddRuleFile should have a different destination")
	}
	if !strings.Contains(filepath.Base(dest2), "test_") {
		t.Fatalf("expected timestamped name, got %s", filepath.Base(dest2))
	}

	// Both files should exist with correct content.
	for _, p := range []string{dest1, dest2} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", p, err)
		}
		if string(data) != string(ruleContent) {
			t.Fatalf("%s: got %q, want %q", p, data, ruleContent)
		}
	}
}

func TestValidatePathInDirectory_SymlinkTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test not reliable on Windows CI")
	}

	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a symlink pointing outside the rules directory
	outsideFile := filepath.Join(tmpDir, "outside.yaml")
	if err := os.WriteFile(outsideFile, []byte("name: evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(rulesDir, "evil.yaml")
	if err := os.Symlink(outsideFile, symlink); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(rulesDir)

	_, err := loader.ValidatePathInDirectory("evil.yaml")
	if err == nil {
		t.Fatal("ValidatePathInDirectory should reject symlink pointing outside directory")
	}
}

func TestValidatePathInDirectory_DanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test not reliable on Windows CI")
	}

	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a dangling symlink pointing to a non-existent file outside rulesDir.
	outsideTarget := filepath.Join(tmpDir, "does-not-exist-yet.yaml")
	dangling := filepath.Join(rulesDir, "dangling.yaml")
	if err := os.Symlink(outsideTarget, dangling); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(rulesDir)
	if _, err := loader.ValidatePathInDirectory("dangling.yaml"); err == nil {
		t.Fatal("ValidatePathInDirectory should reject dangling symlink pointing outside directory")
	}
}

func TestAddRuleFile_RejectsInvalidFilenameAndExtension(t *testing.T) {
	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "rules.d")
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ruleContent := []byte("rules:\n  - block: \"**/secret\"\n")
	loader := NewLoader(rulesDir)

	// Non-.yaml extension would be silently ignored by LoadUserRules.
	txtSrc := filepath.Join(srcDir, "custom.txt")
	if err := os.WriteFile(txtSrc, ruleContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.AddRuleFile(txtSrc); err == nil {
		t.Fatal("AddRuleFile should reject non-.yaml extension")
	}

	// Filename with spaces would be undeletable by RemoveRuleFile.
	spaceSrc := filepath.Join(srcDir, "my rules.yaml")
	if err := os.WriteFile(spaceSrc, ruleContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.AddRuleFile(spaceSrc); err == nil {
		t.Fatal("AddRuleFile should reject filename with spaces")
	}
}

func TestLoader_WriteAndRemoveRuleFile_ReloadAndRaceSafe(t *testing.T) {
	rulesDir := filepath.Join(t.TempDir(), "rules.d")
	loader := NewLoader(rulesDir)

	// Initial write via API path and load.
	v1 := []byte("rules:\n  - name: r1\n    block: \"**/secret1\"\n")
	if _, err := loader.WriteRuleFile("custom.yaml", v1); err != nil {
		t.Fatalf("WriteRuleFile v1: %v", err)
	}
	loaded, err := loader.LoadUser()
	if err != nil {
		t.Fatalf("LoadUser after v1: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Name != "r1" {
		t.Fatalf("got %d rules after v1, want 1 (r1)", len(loaded))
	}

	// Overwrite existing file via WriteRuleFile — must NOT trigger tampering error on reload.
	v2 := []byte("rules:\n  - name: r2\n    block: \"**/secret2\"\n")
	if _, err := loader.WriteRuleFile("custom.yaml", v2); err != nil {
		t.Fatalf("WriteRuleFile v2: %v", err)
	}
	loaded, err = loader.LoadUser()
	if err != nil {
		t.Fatalf("LoadUser after overwrite should succeed, got: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Name != "r2" {
		t.Fatalf("got %d rules after v2, want 1 (r2)", len(loaded))
	}

	// Concurrent LoadUser + VerifyIntegrity must be race-free.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				_, _ = loader.LoadUser()
				_ = loader.VerifyIntegrity()
			}
		})
	}
	wg.Wait()

	// Remove via RemoveRuleFile — must NOT trigger tampering error on subsequent reload.
	if err := loader.RemoveRuleFile("custom.yaml"); err != nil {
		t.Fatalf("RemoveRuleFile: %v", err)
	}
	loaded, err = loader.LoadUser()
	if err != nil {
		t.Fatalf("LoadUser after RemoveRuleFile should succeed, got: %v", err)
	}
	if len(loaded) != 0 {
		t.Fatalf("got %d rules after delete, want 0", len(loaded))
	}
}
