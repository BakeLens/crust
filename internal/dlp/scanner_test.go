package dlp

import "testing"

func TestScannerPanicRecovery(t *testing.T) {
	s := NewScanner(func(content string) []Finding {
		if content == "first" {
			panic("detector error")
		}
		return []Finding{{RuleID: "test"}}
	})
	if got := s.Scan("first"); got != nil {
		t.Errorf("unexpected findings after panic: %v", got)
	}
	if got := s.Scan("second"); len(got) != 1 {
		t.Errorf("scanner did not recover: %v", got)
	}
	if scans, blocks := s.Stats(); scans != 2 || blocks != 1 {
		t.Errorf("got %d scans and %d blocks", scans, blocks)
	}
}
