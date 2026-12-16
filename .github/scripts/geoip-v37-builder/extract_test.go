package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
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
