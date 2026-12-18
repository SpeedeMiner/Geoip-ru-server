package policy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestOperatorSnapshotColumns(t *testing.T) {
	for _, tc := range []struct {
		header, row string
		want        int
		invalid     bool
	}{
		{"country\tprefix\torigin_asn", "RU\t8.8.8.0/24\tAS123", 3, false},
		{"country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url", "RU\t8.8.8.0/24\tAS123\t\t\t", 6, false},
		{"country\tprefix\torigin_asn\tchecked_on", "RU\t8.8.8.0/24\tAS123\t", 0, true},
	} {
		p := filepath.Join(t.TempDir(), "operators.tsv")
		if err := os.WriteFile(p, []byte(tc.header+"\n"+tc.row+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		s := policySnapshot{Files: map[string]policyInputFile{"operators": {Path: p, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(tc.header+"\n"+tc.row+"\n")))}}}
		err := s.table("operators", '\t', []string{"country", "prefix", "origin_asn"}, func(row []string) error {
			if len(row) != tc.want {
				t.Fatalf("got %d", len(row))
			}
			return nil
		})
		if (err != nil) != tc.invalid {
			t.Fatalf("%s: %v", tc.header, err)
		}
	}
}
