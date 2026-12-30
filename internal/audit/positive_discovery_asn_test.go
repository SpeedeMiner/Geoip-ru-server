package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadDelegatedRegionalASNs(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"delegated-a": "ripencc|RU|asn|10|3|20260101|allocated\n" +
			"ripencc|RU|asn|11|1|20260101|assigned\n" +
			"ripencc|BY|asn|12|2|20260101|legacy\n" +
			"ripencc|US|asn|0|0|20260101|allocated\n" +
			"ripencc|RU|asn|0|0|20260101|reserved\n",
		"delegated-b": "ripencc|KZ|asn|4294967294|2|20260101|assigned\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readDelegatedRegionalASNs(root)
	want := map[uint32]map[string]bool{
		10: {"RU": true}, 11: {"RU": true}, 12: {"RU": true, "BY": true}, 13: {"BY": true},
		4294967294: {"KZ": true}, 4294967295: {"KZ": true},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
}

func TestReadDelegatedRegionalASNsRejectsInvalid(t *testing.T) {
	const valid = "ripencc|RU|asn|10|1|20260101|assigned\n"
	for _, tc := range []struct {
		name, body string
	}{
		{"overflow", "ripencc|RU|asn|4294967295|2|20260101|assigned\n"},
		{"zero first", "ripencc|RU|asn|0|1|20260101|assigned\n"},
		{"zero count", "ripencc|RU|asn|1|0|20260101|assigned\n"},
		{"invalid count", "ripencc|RU|asn|1|bad|20260101|assigned\n"},
		{"oversize", "ripencc|RU|asn|1|100001|20260101|assigned\n"},
		{"scanner error", strings.Repeat("x", 70*1024) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "delegated-a"), []byte(valid+tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := readDelegatedRegionalASNs(root); err == nil || got != nil {
				t.Fatalf("expected error and no partial result; err=%v, entries=%d", err, len(got))
			}
		})
	}
}

func TestReadDelegatedRegionalASNsWorkLimit(t *testing.T) {
	root := t.TempDir()
	// Repeated ranges keep the map small but count toward total expansion work.
	row := "ripencc|RU|asn|1|1000|20260101|assigned\n"
	for _, name := range []string{"delegated-a", "delegated-b"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(strings.Repeat(row, 50)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := readDelegatedRegionalASNs(root); err != nil || len(got) != 1000 {
		t.Fatalf("limit boundary: err=%v, entries=%d", err, len(got))
	}
	if err := os.WriteFile(filepath.Join(root, "delegated-c"), []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readDelegatedRegionalASNs(root); err == nil || got != nil {
		t.Fatalf("expected cumulative limit error; err=%v, entries=%d", err, len(got))
	}
}

func testSHA256(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}
