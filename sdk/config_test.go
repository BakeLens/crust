package sdk_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BakeLens/crust/sdk"
)

func TestScanConfig(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".env")
	if err := os.WriteFile(file, []byte("TEST_BASE_URL=https://example.invalid/private-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := sdk.ScanConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].File != file || got[0].Variable != "TEST_BASE_URL" || got[0].Risk == "" {
		t.Fatalf("unexpected findings: %+v", got)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "private-value") || strings.Contains(string(b), `"value"`) {
		t.Fatal("scan exposed a configuration value")
	}
	child := filepath.Join(dir, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := sdk.ScanConfig(child); err != nil || len(got) != 0 {
		t.Fatalf("child scan returned %v, %v", got, err)
	}
	for _, path := range []string{"", file, filepath.Join(dir, "missing")} {
		if _, err := sdk.ScanConfig(path); err == nil {
			t.Errorf("expected error for %q", path)
		}
	}
}
