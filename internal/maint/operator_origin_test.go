package maint

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func TestReviewedOperatorRegistryOnDisk(t *testing.T) {
	path := filepath.Join("..", "..", ".github", "data", "v41-reviewed-operator-prefixes.tsv")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := readOperatorEntries(f)
	if err != nil || len(entries) != 369 {
		t.Fatalf("operator entries %d: %v", len(entries), err)
	}
	for _, spec := range reviewSpecs {
		if spec.file != filepath.Base(path) {
			continue
		}
		items, count, err := readReviewRegistry(path, spec, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), nil)
		if err != nil || count != 369 {
			t.Fatalf("review registry rows %d: %v", count, err)
		}
		for _, item := range items {
			if item.Status == "UNDATED" || item.Status == "OVERDUE" {
				t.Fatalf("invalid review schedule: %+v", item)
			}
		}
		return
	}
	t.Fatal("missing operator review specification")
}

func TestOperatorRegistryFormats(t *testing.T) {
	for _, suffix := range []string{"", "\tchecked_on\treview_after\tevidence_url"} {
		rowSuffix := ""
		if suffix != "" {
			rowSuffix = "\t2026-12-01\t2027-03-01\thttps://example.org/evidence"
		}
		entries, err := readOperatorEntries(strings.NewReader("country\tprefix\torigin_asn" + suffix + "\nRU\t8.8.8.0/24\tAS123" + rowSuffix + "\n"))
		if err != nil || len(entries) != 1 || entries[0].ASN != 123 {
			t.Fatalf("%v %v", entries, err)
		}
	}
	if _, err := readOperatorEntries(strings.NewReader("country\tprefix\torigin_asn\nRU\t8.8.8.0/24\tAS123\nRU\t8.8.8.0/24\tAS124\n")); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestOperatorOriginDrift(t *testing.T) {
	a, b, c := netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("9.9.9.0/24"), netip.MustParsePrefix("1.1.1.0/24")
	idx := bgpindex.OperatorOrigins{IPverse: map[netip.Prefix][]uint32{a: {123}, b: {124}}, RIS: map[netip.Prefix][]uint32{a: {123}, c: {123, 125}}}
	findings := operatorDrift([]operatorEntry{{a, 123}, {b, 123}, {c, 123}}, idx)
	if len(findings) != 4 {
		t.Fatalf("%v", findings)
	}
	for _, f := range findings {
		if f["advisory_only"] != true {
			t.Fatal(f)
		}
	}
}

func TestOperatorReviewSpec(t *testing.T) {
	for _, spec := range reviewSpecs {
		if spec.file == "v41-reviewed-operator-prefixes.tsv" {
			if !spec.advisory || spec.dateCol != "review_after" {
				t.Fatal(spec)
			}
			return
		}
	}
	t.Fatal("operator registry not registered")
}

func TestOperatorDriftVisibilityClassification(t *testing.T) {
	p := netip.MustParsePrefix("8.8.8.0/24")
	entries := []operatorEntry{{Prefix: p, ASN: 123}}
	for _, tc := range []struct {
		origins []uint32
		want    string
	}{
		{[]uint32{123}, ""},
		{[]uint32{123, 124}, "MULTIPLE_ORIGINS"},
	} {
		findings := operatorDrift(entries, bgpindex.OperatorOrigins{IPverse: map[netip.Prefix][]uint32{p: {123}}, RIS: map[netip.Prefix][]uint32{p: tc.origins}})
		if tc.want == "" {
			if len(findings) != 0 {
				t.Fatal(findings)
			}
		} else if len(findings) != 1 || findings[0]["kind"] != tc.want {
			t.Fatal(findings)
		}
	}
}
