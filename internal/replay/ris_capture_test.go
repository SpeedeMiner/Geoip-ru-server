package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadSnapshotTagFile(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{"manual", "v41.3\n", "v41.3", false},
		{"auto", "geoip-v41-snapshot-12345.2\n", "geoip-v41-snapshot-12345.2", false},
		{"no_newline", "v41.3", "", true},
		{"leading_zero", "v41.03\n", "", true},
		{"bad_prefix", "v42.1\n", "", true},
		{"extra_line", "v41.3\nextra\n", "", true},
	} {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ReadSnapshotTagFile(p)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s: expected error, got %q", tc.name, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got (%q, %v), want (%q, nil)", tc.name, got, err, tc.want)
		}
	}
}

func writeGzipFile(t *testing.T, path, content string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseRISDumpAndCorporateReport(t *testing.T) {
	dir := t.TempDir()
	v4Path := filepath.Join(dir, "riswhoisdump.IPv4.gz")
	writeGzipFile(t, v4Path, ""+
		"% header\n"+
		"13238\t77.88.8.0/24\t10\n"+
		"13238\t77.88.9.0/24\t3\n"+
		"AS{13238,200}\t1.2.3.0/24\t8\n"+
		"13238\t0.0.0.0/0\t50\n"+
		"64500\t5.5.5.0/24\t12\n")
	routes, counts, err := ParseRISDump(v4Path, 4, 1, map[uint32]bool{13238: true})
	if err != nil {
		t.Fatalf("ParseRISDump: %v", err)
	}
	if counts.Rows != 5 || counts.Excluded != 1 || counts.LowVisibility != 1 || counts.ASSet != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	if got := routes[netip.MustParsePrefix("77.88.8.0/24")][13238]; got != 10 {
		t.Fatalf("unexpected peer count: %d", got)
	}
	if _, ok := routes[netip.MustParsePrefix("5.5.5.0/24")]; ok {
		t.Fatal("unselected ASN should not be retained")
	}

	// Build a minimal ipverse archive with AS13238 having 77.88.8.0/24.
	archPath := filepath.Join(dir, "as-ip-blocks.tar.gz")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload, _ := json.Marshal(map[string]any{
		"asn":      13238,
		"metadata": map[string]any{},
		"prefixes": map[string]any{"ipv4": []string{"77.88.8.0/24"}, "ipv6": []string{}},
	})
	_ = tw.WriteHeader(&tar.Header{Name: "as-ip-blocks-master/as/13238/aggregated.json", Size: int64(len(payload)), Mode: 0o644, Typeflag: tar.TypeReg})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	if err := os.WriteFile(archPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	obs, err := ReadIPverseOrigins(archPath, map[uint32]bool{13238: true})
	if err != nil {
		t.Fatalf("ReadIPverseOrigins: %v", err)
	}
	rep := CorporateRISReport([]uint32{13238, 99999}, obs, map[int]RISRoutes{4: routes})
	a13238 := rep["AS13238"].(map[string]any)["families"].(map[string]any)
	if a13238["ipv4"].(map[string]any)["status"] != "MATCH" {
		t.Fatalf("expected AS13238 ipv4 MATCH, got %+v", a13238["ipv4"])
	}
	if a13238["ipv6"].(map[string]any)["status"] != "UNKNOWN" {
		t.Fatalf("expected AS13238 ipv6 UNKNOWN, got %+v", a13238["ipv6"])
	}
}

func TestCoreASNsProductionHeader(t *testing.T) {
	header := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n"
	core := "AS200\tCORE_CORPORATE\tfixture\tnote\n"
	shared := "AS100\tSHARED_INFRA\tfixture\tnote\n"
	for _, tc := range []struct {
		name    string
		content string
		want    []uint32
	}{
		{"production header", header + core + shared + "AS10\tCORE_CORPORATE\tfixture\tnote\n", []uint32{10, 200}},
		{"literal group quote", header + "AS10\tCORE_CORPORATE\tgroup \"quoted text\tnote\n", []uint32{10}},
		{"wrong header", "ASN\tPOLICY_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n" + core, nil},
		{"duplicate", header + core + core, nil},
		{"empty selection", header + shared, nil},
		{"missing AS prefix", header + "200\tCORE_CORPORATE\tfixture\tnote\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.tsv")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := CoreASNs(path)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("expected rejection, got %v", got)
				}
			} else if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("CoreASNs = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestParseRISDumpBudgets(t *testing.T) {
	const row = "13238\t77.88.8.0/24\t10\n"
	const dump = "% header\n\n" + row + "# trailer\n"
	for _, tc := range []struct {
		name       string
		data       string
		maxBytes   int64
		maxRecords int
		corrupt    bool
		wantErr    string
		wantRows   int
	}{
		{"valid", dump, 100, 2, false, "", 1},
		{"exact bytes and records", dump, int64(len(dump)), 1, false, "", 1},
		{"expanded overflow in comment", dump, int64(len(dump) - 1), 2, false, "expanded size", 0},
		{"record boundary", row + row, 100, 2, false, "", 2},
		{"record overflow", row + row, 100, 1, false, "record limit", 0},
		{"checksum at byte boundary", dump, int64(len(dump)), 1, true, "checksum", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ris.gz")
			writeGzipFile(t, path, tc.data)
			if tc.corrupt {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				raw[len(raw)-8] ^= 1
				if err := os.WriteFile(path, raw, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			routes, counts, err := parseRISDump(path, 4, 1, nil, tc.maxBytes, tc.maxRecords)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || routes != nil || counts != (RISCounts{}) {
					t.Fatalf("want %q and no partial result; got %v, %+v, %v", tc.wantErr, routes, counts, err)
				}
				return
			}
			if err != nil || counts.Rows != tc.wantRows || routes[netip.MustParsePrefix("77.88.8.0/24")][13238] != 10 {
				t.Fatalf("unexpected result: %v, %+v, %v", routes, counts, err)
			}
		})
	}
}
