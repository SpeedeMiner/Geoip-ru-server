package maint

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKnownOperatorSeedFormats(t *testing.T) {
	for _, data := range []string{
		"country\tprefix\torigin_asn\nRU\t192.0.2.0/24\tAS64500\n",
		"country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\nRU\t192.0.2.0/24\tAS64500\t2026-12-01\t2027-01-01\thttps://example.org/\n",
	} {
		path := filepath.Join(t.TempDir(), "operators.tsv")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		seeds := map[uint32]bool{}
		if err := readKnownOperatorSeeds(path, seeds); err != nil || !seeds[64500] {
			t.Fatalf("seed parsing failed: %v, %v", seeds, err)
		}
	}
}

func TestUnreachableReviewRegistryFormats(t *testing.T) {
	spec := reviewSpec{"v41-reviewed-unreachable.tsv", "review_after", "cidr kind", "cidr kind evidence verified_on review_after", false, false}
	for _, extra := range []string{"", "\tlevel\tscope"} {
		rowExtra := ""
		if extra != "" {
			rowExtra = "\tVERIFIED_IP_LAYER\tHOST"
		}
		data := "cidr\tkind\tevidence\tverified_on\treview_after" + extra + "\n192.0.2.1/32\tIP_LAYER_BLOCK\thttps://example.org/\t2026-12-01\t2027-01-01" + rowExtra + "\n"
		path := filepath.Join(t.TempDir(), spec.file)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		_, count, err := readReviewRegistry(path, spec, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), nil)
		if err != nil || count != 1 {
			t.Fatalf("registry count %d: %v", count, err)
		}
	}
}
