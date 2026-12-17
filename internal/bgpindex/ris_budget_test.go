package bgpindex

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRISStreamBudgets(t *testing.T) {
	const row = "13238\t77.88.8.0/24\t10\n"
	const second = "12389\t77.88.8.0/24\t2\n"
	const dump = "% header\r\n\n" + row + second + "# trailer\n"
	for _, tc := range []struct {
		name       string
		data       string
		maxBytes   int64
		maxRecords int
		corrupt    bool
		wantErr    string
	}{
		{"valid", dump, 100, 3, false, ""},
		{"exact boundaries", dump, int64(len(dump)), 2, false, ""},
		{"expanded overflow in comment", dump, int64(len(dump) - 1), 3, false, "expanded size"},
		{"expanded overflow within row", dump, int64(len("% header\r\n\n") + len(row) + 4), 3, false, "expanded size"},
		{"record overflow", dump, 100, 1, false, "record limit"},
		{"checksum at byte boundary", dump, int64(len(dump)), 2, true, "checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			if _, err := gz.Write([]byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			raw := buf.Bytes()
			if tc.corrupt {
				raw[len(raw)-8] ^= 1
			}
			path := filepath.Join(t.TempDir(), "ris.gz")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			var rows []risRow
			stats, err := parseRISStreamBounded(path, 4, 5, tc.maxBytes, tc.maxRecords, func(row risRow) { rows = append(rows, row) })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || stats.Present || stats.SHA256 != "" || len(rows) > tc.maxRecords {
					t.Fatalf("want %q and no successful stats, got %+v, %v, rows=%d", tc.wantErr, stats, err, len(rows))
				}
				return
			}
			if err != nil || !stats.Present || stats.Bytes != int64(len(raw)) || stats.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || stats.Counts != (bgpIndexRISCounts{Rows: 2, LowVisibility: 1}) || len(rows) != 2 {
				t.Fatalf("unexpected stats: %+v, %v, rows=%v", stats, err, rows)
			}
			p := netip.MustParsePrefix("77.88.8.0/24")
			if rows[0].prefix != p || rows[0].asn != 13238 || rows[0].peers.small != 10 || rows[1].prefix != p || rows[1].asn != 12389 || rows[1].peers.small != 2 {
				t.Fatalf("unexpected origins: %v", rows)
			}
		})
	}
}
