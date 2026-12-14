package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func readNorm(t *testing.T, path string) []netip.Prefix {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	var rows []netip.Prefix
	for _, line := range strings.Fields(string(raw)) {
		rows = append(rows, netip.MustParsePrefix(line))
	}
	return rows
}

func TestNormalized(t *testing.T) {
	in := t.TempDir()
	p := netip.MustParsePrefix
	for id, name := range normalizedFiles {
		path := filepath.Join(in, name)
		if strings.HasSuffix(name, ".dat") {
			ru := p("10.1.0.0/16")
			if id == "hydra" {
				ru = p("192.0.2.0/24")
			}
			if _, err := writeOutput([]netip.Prefix{p("11.0.0.0/8")}, []netip.Prefix{ru}, path); err != nil {
				t.Fatal(err)
			}
		} else {
			line := "12.0.0.0/8"
			if id == "iana-global-exceptions" {
				line = "12.0.0.0/9"
			}
			if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(in, "geoip_RU_blocked_ip_exclusions.txt"), []byte("192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(in, "a"), filepath.Join(in, "b")
	for _, dir := range []string{a, b} {
		if err := extractNormalized(in, dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := filepath.Walk(a, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(a, path)
		x, e1 := os.ReadFile(path)
		y, e2 := os.ReadFile(filepath.Join(b, rel))
		if e1 != nil || e2 != nil || !bytes.Equal(x, y) {
			t.Fatal(rel)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"hydra": "192.0.2.0/24", "v2fly": "10.1.0.0/16"} {
		name := fmt.Sprintf("c-%x.cidr.gz", sha256.Sum256([]byte("RU")))
		if !slices.Equal(readNorm(t, filepath.Join(a, id, name)), []netip.Prefix{p(want)}) {
			t.Fatal(id)
		}
	}
	want := newIPTrie()
	insertBuiltInPrivate(want)
	want.insert(p("11.0.0.0/8"))
	want.insert(p("12.128.0.0/9"))
	want.compress()
	expected := want.toPrefixes()
	sortPrefixes(expected)
	if !slices.Equal(expected, readNorm(t, filepath.Join(a, "private.cidr.gz"))) {
		t.Fatal("PRIVATE mismatch")
	}
}

func TestFrozenNormalized(t *testing.T) {
	in := os.Getenv("V42_FROZEN_DIR")
	if in == "" {
		t.Skip("requires frozen snapshot")
	}
	out := filepath.Join(t.TempDir(), "normalized")
	start := time.Now()
	if err := extractNormalized(in, out); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	var size int64
	if err := filepath.Walk(out, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			size += info.Size()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	list, err := loadGeoIP(filepath.Join(in, "geoip_RU.dat"))
	if err != nil {
		t.Fatal(err)
	}
	var want []netip.Prefix
	for _, entry := range list.Entry {
		if normalizeName(entry.CountryCode) == "private" {
			for _, c := range entry.Cidr {
				n, ok := cidrPrefix(c)
				if !ok {
					t.Fatal(c)
				}
				want = append(want, n)
			}
		}
	}
	sortPrefixes(want)
	got := readNorm(t, filepath.Join(out, "private.cidr.gz"))
	if len(got) != 151 || !slices.Equal(got, want) {
		t.Fatalf("PRIVATE mismatch: %d vs %d", len(got), len(want))
	}
	categories := 0
	for id, name := range normalizedFiles {
		if !strings.HasSuffix(name, ".dat") {
			continue
		}
		list, err := loadGeoIP(filepath.Join(in, name))
		if err != nil {
			t.Fatal(err)
		}
		byCat := map[string]*ipTrie{}
		for _, e := range list.Entry {
			if byCat[e.CountryCode] == nil {
				byCat[e.CountryCode] = newIPTrie()
			}
			for _, c := range e.Cidr {
				if n, ok := cidrPrefix(c); ok {
					byCat[e.CountryCode].insert(n)
				}
			}
		}
		for cat, trie := range byCat {
			trie.compress()
			rows := trie.toPrefixes()
			sortPrefixes(rows)
			file := fmt.Sprintf("c-%x.cidr.gz", sha256.Sum256([]byte(cat)))
			if !slices.Equal(rows, readNorm(t, filepath.Join(out, id, file))) {
				t.Fatal(id, cat)
			}
			categories++
		}
	}
	t.Logf("PRIVATE %v, DAT categories %d, elapsed %s, bytes %d", normStats(got), categories, elapsed, size)
}

func TestCoreNormalized(t *testing.T) {
	t.Setenv("V42_EXTRACT_PROFILE", "core-v42")
	in := t.TempDir()
	p := netip.MustParsePrefix
	private := filepath.Join(in, normalizedFiles["loyalsoldier-private"])
	if _, err := writeOutput([]netip.Prefix{p("11.0.0.0/8"), p("2001:db9::/32")}, nil, private); err != nil {
		t.Fatal(err)
	}
	for id, data := range map[string]string{
		"iana-non-global":        "12.0.0.0/8\n2001:db9::/32\n",
		"iana-global-exceptions": "12.0.0.0/9\n2001:db9::/33\n",
	} {
		if err := os.WriteFile(filepath.Join(in, normalizedFiles[id]), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "core")
	if err := extractNormalized(in, out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Schema  string    `json:"schema_version"`
		Profile string    `json:"source_profile"`
		Inputs  []normRow `json:"inputs"`
		Sets    []normRow `json:"sets"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != "v42-core-v1" || manifest.Profile != "core-v42" ||
		len(manifest.Inputs) != 3 || len(manifest.Sets) != 4 {
		t.Fatal("wrong Core inventory")
	}
	for i, row := range manifest.Inputs {
		id := coreNormalizedIDs[i]
		raw, err := os.ReadFile(filepath.Join(in, normalizedFiles[id]))
		if err != nil {
			t.Fatal(err)
		}
		if row["source_id"] != id || row["raw_path"] != normalizedFiles[id] ||
			row["input_sha256"] != fmt.Sprintf("%x", sha256.Sum256(raw)) || row["input_bytes"] != float64(len(raw)) {
			t.Fatal("wrong raw identity", id)
		}
	}
	for _, row := range manifest.Sets {
		raw, err := os.ReadFile(filepath.Join(out, row["path"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		if row["normalized_sha256"] != fmt.Sprintf("%x", sha256.Sum256(raw)) || row["normalized_bytes"] != float64(len(raw)) {
			t.Fatal("wrong normalized identity")
		}
	}
	want := newIPTrie()
	insertBuiltInPrivate(want)
	want.insert(p("11.0.0.0/8"))
	want.insert(p("12.128.0.0/9"))
	want.insert(p("2001:db9:8000::/33"))
	want.compress()
	expected := want.toPrefixes()
	sortPrefixes(expected)
	got := readNorm(t, filepath.Join(out, "private.cidr.gz"))
	if !slices.Equal(expected, got) {
		t.Fatal("Core PRIVATE mismatch")
	}
	// Physical absence of every advisory file (including both v2fly files) did
	// not prevent Core extraction. Add legacy inputs and compare PRIVATE bytes.
	for id, name := range normalizedFiles {
		if slices.Contains(coreNormalizedIDs, id) {
			continue
		}
		path := filepath.Join(in, name)
		if strings.HasSuffix(name, ".dat") {
			if _, err := writeOutput(nil, []netip.Prefix{p("13.0.0.0/8")}, path); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte("13.0.0.0/8\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("V42_EXTRACT_PROFILE", "")
	t.Setenv("V42_PIPELINE_MODE", "v42")
	historical := filepath.Join(t.TempDir(), "historical")
	if err := extractNormalized(in, historical); err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(filepath.Join(out, "private.cidr.gz"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(historical, "private.cidr.gz"))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("historical PRIVATE byte mismatch", err)
	}
	t.Setenv("V42_EXTRACT_PROFILE", "core-v42")
	for _, id := range coreNormalizedIDs {
		path := filepath.Join(in, normalizedFiles[id])
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := extractNormalized(in, filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Fatal("accepted missing Core source", id)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		priv []netip.Prefix
		ru   []netip.Prefix
	}{
		{"missing PRIVATE", nil, []netip.Prefix{p("13.0.0.0/8")}},
		{"single family", []netip.Prefix{p("11.0.0.0/8")}, nil},
		{"unexpected category", []netip.Prefix{p("11.0.0.0/8"), p("2001:db9::/32")}, []netip.Prefix{p("13.0.0.0/8")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := writeOutput(tc.priv, tc.ru, private); err != nil {
				t.Fatal(err)
			}
			if err := extractNormalized(in, filepath.Join(t.TempDir(), "invalid")); err == nil {
				t.Fatal("accepted invalid Core PRIVATE")
			}
		})
	}
}
