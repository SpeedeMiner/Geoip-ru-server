package replay

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayRequiresCoreBlocks(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if _, err := Run(Options{InputsDir: t.TempDir(), OutDir: out}); err == nil {
		t.Fatal("accepted replay without the Core blocked profile")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("unsupported replay created output: %v", err)
	}
}

func TestNormalizedReplayRequiresNativeUpstream(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if _, err := Run(Options{InputsDir: t.TempDir(), OutDir: out, CoreBlocks: true, ExtractNorm: true, CoreUpstream: true}); err == nil {
		t.Fatal("accepted a non-native normalized replay")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("unsupported replay created output: %v", err)
	}
}

func TestCoreBlockedPrep(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := BlockedConfig{
		SubnetPath:             write("subnet.lst", "203.0.113.0/24\n2001:db8:1::/112\n10.0.0.0/8\n2001:db8:2::/111\n"),
		ConfirmedIPRecordsPath: write("confirmed.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n192.0.2.99/32\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.com/rkn\n"),
		ApprovedOut:            filepath.Join(dir, "approved.txt"),
		ExactApprovedOut:       filepath.Join(dir, "exact.txt"),
		ResolvedApprovedOut:    filepath.Join(dir, "resolved.txt"),
		ReviewOut:              filepath.Join(dir, "review.tsv"),
		StatsOut:               filepath.Join(dir, "stats.tsv"),
		ChecksumsOut:           filepath.Join(dir, "sums.txt"),
		MinAccepted:            1,
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	cfg.MinAccepted = 0
	core, err := PrepareBlockedSources(cfg)
	if err != nil {
		t.Fatal(err)
	}
	coreExact := read(cfg.ExactApprovedOut)
	added, removed := core.ApprovedSpace.Diff(core.ExactSpace)
	if !added.IsEmpty() || !removed.IsEmpty() {
		t.Fatal("Core approved union differs from exact mandatory/subnet inputs")
	}
	for _, label := range []string{"antifilter-subnet.lst", "reviewed-rkn-ip-record", "runetfreedom-static-telegram"} {
		if !strings.Contains(coreExact, "sources="+label) {
			t.Fatalf("missing exact provenance %s", label)
		}
	}
	if !core.ResolvedSpace.V4.IsEmpty() || !core.ResolvedSpace.V6.IsEmpty() ||
		core.ApprovedSpace.V4.ContainsAddr(netip.MustParseAddr("198.51.100.2")) ||
		core.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("10.0.0.1")) ||
		core.ExactSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:2::1")) {
		t.Fatal("advisory or overly broad coverage leaked into Core")
	}
	if !strings.Contains(read(cfg.ResolvedApprovedOut), "unavailable") {
		t.Fatal("missing explicit advisory unavailability")
	}
	if _, ok := core.FeedStatus["antifilter-ip.lst"]; ok {
		t.Fatal("Core reported advisory availability")
	}
	// Dropping a bounded subnet must change the exact set even if no RU overlaps it.
	write("subnet.lst", "203.0.113.128/25\n2001:db8:1::8000/113\n")
	narrow, err := PrepareBlockedSources(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !core.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("203.0.113.1")) ||
		!core.ExactSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:1::1")) ||
		narrow.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("203.0.113.1")) ||
		narrow.ExactSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:1::1")) {
		t.Fatal("bounded subnet disappearance did not affect exact coverage in both AF")
	}
	added, removed = narrow.ExactSpace.Diff(core.ExactSpace)
	if !added.IsEmpty() || removed.V4.Count() != "128" || removed.V6.Count() != "32768" {
		t.Fatalf("unexpected bounded subnet delta: added=%v removed IPv4=%s IPv6=%s", added.IsEmpty(), removed.V4.Count(), removed.V6.Count())
	}
	write("subnet.lst", "10.0.0.0/8\n2001:db8:2::/111\n")
	if _, err := PrepareBlockedSources(cfg); err == nil {
		t.Fatal("Core accepted subnet feed without bounded entries")
	}
	for _, path := range []string{cfg.SubnetPath, cfg.ConfirmedIPRecordsPath} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, err := PrepareBlockedSources(cfg); err == nil {
			t.Fatalf("Core accepted missing critical file %s", path)
		}
		if path == cfg.SubnetPath {
			write("subnet.lst", "203.0.113.0/24\n")
		}
	}
}
