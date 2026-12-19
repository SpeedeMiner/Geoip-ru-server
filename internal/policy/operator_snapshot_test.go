package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewedOperatorRegistryOnDisk(t *testing.T) {
	dataDir := filepath.Join("..", "..", ".github", "data")
	snapshot := policySnapshot{AsOf: "2026-12-19", Files: make(map[string]policyInputFile)}
	for _, name := range []string{"operators", "byoip", "cdn", "regional-exclusions", "ipv6-exclusions"} {
		path := filepath.Join(dataDir, registryFileBindings[name])
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Files[name] = policyInputFile{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	}
	if err := readPolicyRegistries(snapshot, make(policyInputs)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(snapshot.Files["operators"].Path)
	if err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || strings.Join(header, "\t") != "country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url" {
		t.Fatalf("invalid header %v: %v", header, err)
	}
	count := 0
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		count++
		checked, err := time.Parse(time.DateOnly, row[3])
		if err != nil || checked.After(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)) || checked.AddDate(0, 0, 90).Format(time.DateOnly) != row[4] || row[4] <= "2026-12-19" {
			t.Fatalf("invalid review dates at row %d: %v", count, row[3:5])
		}
		prefix, err := netip.ParsePrefix(row[1])
		ref, urlErr := url.Parse(row[5])
		if err != nil || urlErr != nil || !policyEvidenceURL(row[5]) || ref.User != nil || ref.Fragment != "" {
			t.Fatalf("invalid evidence at row %d: %v", count, row[5])
		}
		if addr, err := netip.ParseAddr(strings.TrimPrefix(ref.Path, "/ip/")); err != nil || !prefix.Contains(addr) {
			t.Fatalf("evidence address outside prefix at row %d: %s", count, row[5])
		}
	}
	if count != 369 {
		t.Fatalf("got %d operator rows, want 369", count)
	}
}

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
