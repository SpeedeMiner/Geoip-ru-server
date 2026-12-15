package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func makeLiveHostList(count int, baseOctet byte) []byte {
	var sb strings.Builder
	for i := 0; i < count; i++ {
		b2 := byte((i >> 8) & 0xff)
		b3 := byte(i & 0xff)
		fmt.Fprintf(&sb, "%d.%d.%d.%d\n", baseOctet, 1, b2, b3)
	}
	return []byte(sb.String())
}

type bfdFixtureOpts struct {
	ipFeed         []byte
	resolverFeed   []byte
	subnetFeed     []byte
	pinnedApproved []byte
	pinnedResolver []byte // nil => omit from bundle
	resolverStatus string // "AVAILABLE" or bfdFallback
	provStatus     string // "downloaded" or "unavailable"
	directCIDRs    []string
	hardLayer      []byte
	resolverLayer  []byte
	effectiveLayer []byte
	snapshotTag    string
}

func buildBFDFixtureDir(t *testing.T, dir string, opts bfdFixtureOpts) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if opts.snapshotTag == "" {
		opts.snapshotTag = "geoip-v41-snapshot-100.1\n"
	}
	if opts.provStatus == "" {
		opts.provStatus = "downloaded"
	}
	if opts.resolverStatus == "" {
		opts.resolverStatus = "AVAILABLE"
	}
	if opts.pinnedApproved == nil {
		opts.pinnedApproved = []byte("198.51.100.1/32\n")
	}
	if opts.pinnedResolver == nil {
		opts.pinnedResolver = []byte("198.51.100.2/32\n")
	}
	if opts.directCIDRs == nil {
		opts.directCIDRs = []string{"203.0.113.0/24", "2001:db8:1::/48"}
	}
	if opts.hardLayer == nil {
		opts.hardLayer = []byte("203.0.113.10/32\n")
	}
	if opts.resolverLayer == nil {
		opts.resolverLayer = []byte("203.0.113.20/32\n")
	}
	if opts.effectiveLayer == nil {
		opts.effectiveLayer = []byte("203.0.113.10/32\n203.0.113.20/32\n")
	}

	// Stage raw block inputs for bundle creation
	rawDir := t.TempDir()
	if opts.provStatus == "unavailable" {
		opts.resolverFeed = []byte("# Optional source unavailable during this build: " + bfdLiveURL + "\n")
	}
	rawFiles := map[string][]byte{
		"antifilter-ip.lst":                         opts.ipFeed,
		"antifilter-ipresolve.lst":                  opts.resolverFeed,
		"antifilter-subnet.lst":                     opts.subnetFeed,
		"antifilter-ipsum.lst":                      []byte("192.0.2.1/32\n"),
		"antifilter-community.lst":                  []byte("192.0.2.1/32\n"),
		"refilter-ipsum.lst":                        []byte("192.0.2.1/32\n"),
		bfdPinnedApproved:                           opts.pinnedApproved,
		"geoip_RU_v38_pinned_antifilter-ip.lst":     []byte("192.0.2.1/32\n"),
		"geoip_RU_v38_pinned_antifilter-subnet.lst": []byte("198.51.100.0/24\n"),
	}
	if opts.pinnedResolver != nil {
		rawFiles[bfdPinnedResolver] = opts.pinnedResolver
	}
	for name, data := range rawFiles {
		if err := os.WriteFile(filepath.Join(rawDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Build provenance TSV
	var prov strings.Builder
	prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	writeProvRow := func(source, file, url, status string, data []byte) {
		digest := bfdSHA256Hex(data)
		size := len(data)
		if status == "unavailable" {
			digest = "-"
			size = 0
		}
		fmt.Fprintf(&prov, "%s\t%s\t%s\t%s\t%d\t%s\n", source, file, url, digest, size, status)
	}
	writeProvRow("antifilter-ip", "antifilter-ip.lst", "https://antifilter.download/list/ip.lst", "downloaded", opts.ipFeed)
	writeProvRow("antifilter-ipresolve", "antifilter-ipresolve.lst", bfdLiveURL, opts.provStatus, opts.resolverFeed)
	writeProvRow("antifilter-subnet", "antifilter-subnet.lst", "https://antifilter.download/list/subnet.lst", "downloaded", opts.subnetFeed)
	writeProvRow("antifilter-ipsum", "antifilter-ipsum.lst", "https://antifilter.download/list/ipsum.lst", "downloaded", rawFiles["antifilter-ipsum.lst"])
	writeProvRow("antifilter-community", "antifilter-community.lst", "https://community.antifilter.download/list/community.lst", "downloaded", rawFiles["antifilter-community.lst"])
	writeProvRow("refilter-ipsum", "refilter-ipsum.lst", "https://example.invalid/refilter-ipsum.lst", "downloaded", rawFiles["refilter-ipsum.lst"])
	writeProvRow("v38-baseline", bfdPinnedApproved, "https://example.invalid/pinned-approved", "downloaded", opts.pinnedApproved)
	writeProvRow("v38-ip", "geoip_RU_v38_pinned_antifilter-ip.lst", "https://example.invalid/pinned-ip", "downloaded", rawFiles["geoip_RU_v38_pinned_antifilter-ip.lst"])
	writeProvRow("v38-subnet", "geoip_RU_v38_pinned_antifilter-subnet.lst", "https://example.invalid/pinned-subnet", "downloaded", rawFiles["geoip_RU_v38_pinned_antifilter-subnet.lst"])
	if opts.pinnedResolver != nil {
		writeProvRow("v38-resolver", bfdPinnedResolver, "https://example.invalid/pinned-resolver", "downloaded", opts.pinnedResolver)
	}
	provBytes := []byte(prov.String())
	provPath := filepath.Join(dir, bfdProvenance)
	if err := os.WriteFile(provPath, provBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Create verified v41-block-inputs.tar.gz
	archivePath := filepath.Join(dir, bfdArchive)
	if _, err := replay.CreateBundle(provPath, rawDir, archivePath, replay.BundleScopeBlock, ""); err != nil {
		t.Fatalf("CreateBundle: %v", err)
	}

	// Count approved hosts for resolver stats
	resCount := 0
	if opts.resolverStatus != bfdFallback {
		nets, _, _, err := replay.ReadBlockedFeed(filepath.Join(rawDir, "antifilter-ipresolve.lst"))
		if err != nil {
			t.Fatal(err)
		}
		uniq := map[netip.Prefix]struct{}{}
		for _, p := range nets {
			if bfdIsHost(p) {
				uniq[p] = struct{}{}
			}
		}
		resCount = len(uniq)
	}
	statsContent := fmt.Sprintf(
		"SOURCE\tSTATUS\tDATA_LINES\tVALID_UNIQUE_PREFIXES\tAPPROVED_PREFIXES\tREVIEW_PREFIXES\tINVALID_LINES\n"+
			"antifilter-ip.lst\tAVAILABLE\t1\t1\t1\t0\t0\n"+
			"antifilter-ipresolve.lst\t%s\t%d\t%d\t%d\t0\t0\n"+
			"antifilter-subnet.lst\tAVAILABLE\t1\t1\t1\t0\t0\n"+
			"TOTAL_APPROVED_UNIQUE\t-\t-\t%d\t%d\t-\t-\n"+
			"TOTAL_REVIEW_ROWS\t-\t-\t-\t0\t0\t-\n",
		opts.resolverStatus, resCount, resCount, resCount, resCount+2, resCount+2,
	)
	if err := os.WriteFile(filepath.Join(dir, bfdStats), []byte(statsContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bfdTag), []byte(opts.snapshotTag), 0o644); err != nil {
		t.Fatal(err)
	}

	// Emit strict geoip_RU.dat
	var directPrefixes []netip.Prefix
	for _, s := range opts.directCIDRs {
		directPrefixes = append(directPrefixes, netip.MustParsePrefix(s))
	}
	directSp, err := ipset.FromPrefixes(directPrefixes)
	if err != nil {
		t.Fatal(err)
	}
	privSp, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	datBytes, err := emit.EncodeDAT(privSp, directSp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bfdDAT), datBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Write layers + checksum
	if err := os.WriteFile(filepath.Join(dir, bfdLayerFiles["hard"]), opts.hardLayer, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bfdLayerFiles["resolver"]), opts.resolverLayer, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bfdLayerFiles["effective"]), opts.effectiveLayer, 0o644); err != nil {
		t.Fatal(err)
	}
	chkLine := fmt.Sprintf("%s  %s\n", bfdSHA256Hex(opts.effectiveLayer), bfdLayerFiles["effective"])
	if err := os.WriteFile(filepath.Join(dir, bfdEffectiveChecksum), []byte(chkLine), 0o644); err != nil {
		t.Fatal(err)
	}

	// Write policy manifest
	policyDoc := map[string]any{
		"output_sha256":           bfdSHA256Hex(datBytes),
		"input_provenance_sha256": bfdSHA256Hex(provBytes),
		"input_sha256": map[string]string{
			"blocked_exact_and_legacy": bfdSHA256Hex(opts.hardLayer),
			"blocked_resolver_only":    bfdSHA256Hex(opts.resolverLayer),
		},
	}
	policyBytes, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, bfdPolicy), policyBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Write legacy v1 release manifest covering all required assets
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string]replay.ReleaseAsset{}
	for _, name := range replay.SnapshotAssets {
		assets[name] = replay.ReleaseAsset{
			SHA256: strings.Repeat("0", 64),
			Bytes:  1,
		}
	}
	assets[bfdProvenance] = replay.ReleaseAsset{SHA256: bfdSHA256Hex(provBytes), Bytes: int64(len(provBytes))}
	assets[bfdArchive] = replay.ReleaseAsset{SHA256: bfdSHA256Hex(archiveBytes), Bytes: int64(len(archiveBytes))}
	assets[bfdPolicy] = replay.ReleaseAsset{SHA256: bfdSHA256Hex(policyBytes), Bytes: int64(len(policyBytes))}
	assets[bfdDAT] = replay.ReleaseAsset{SHA256: bfdSHA256Hex(datBytes), Bytes: int64(len(datBytes))}
	relManifest := replay.ReleaseManifest{
		Schema:       replay.SchemaV2,
		SourceCommit: strings.Repeat("a", 40),
		WorkflowRun:  "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/100",
		Assets:       assets,
	}
	relBytes, err := json.Marshal(relManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_v41_release_manifest.json"), relBytes, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBlockFeedDifferenceIPv4IPv6AndEquivalence(t *testing.T) {
	oldSp, err := blockFeedSpace([]byte("192.0.2.0/24\n2001:db8:1::/48\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	// Equal-count total replacement in both families
	newSp, err := blockFeedSpace([]byte("198.51.100.0/24\n2001:db8:2::/48\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	delta := blockFeedDifference(oldSp, newSp)
	v4 := delta["ipv4"].(map[string]any)
	v6 := delta["ipv6"].(map[string]any)
	if v4["added"].(map[string]any)["addresses"] != "256" || v4["removed"].(map[string]any)["addresses"] != "256" {
		t.Fatalf("unexpected ipv4 delta: %+v", v4)
	}
	if v6["added"].(map[string]any)["addresses"] == "0" || v6["removed"].(map[string]any)["addresses"] == "0" {
		t.Fatalf("expected non-zero ipv6 delta: %+v", v6)
	}

	// Split-prefix + duplicate + reorder equivalence
	eqSp, err := blockFeedSpace([]byte("192.0.2.128/25\n192.0.2.0/25\n192.0.2.0/25\n2001:db8:1::/48\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	eqDelta := blockFeedDifference(oldSp, eqSp)
	if deltaHasCIDRs(eqDelta) {
		t.Fatalf("expected zero delta for equivalent split prefixes: %+v", eqDelta)
	}

	// Exact Python A/B parity check (c72405f44d9ba51d07d08d574e3274c882edc03e)
	abOld, err := blockFeedSpace([]byte("192.0.2.0/24\n2001:db8:1::/48\n198.51.100.10/32\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	abNew, err := blockFeedSpace([]byte("192.0.2.0/25\n198.51.100.0/24\n2001:db8:2::/48\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	abDelta := blockFeedDifference(abOld, abNew)
	gotJSON, err := json.Marshal(abDelta)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON := `{"ipv4":{"added":{"addresses":"255","cidrs":["198.51.100.0/29","198.51.100.8/31","198.51.100.11/32","198.51.100.12/30","198.51.100.16/28","198.51.100.32/27","198.51.100.64/26","198.51.100.128/25"]},"removed":{"addresses":"128","cidrs":["192.0.2.128/25"]}},"ipv6":{"added":{"addresses":"1208925819614629174706176","cidrs":["2001:db8:2::/48"]},"removed":{"addresses":"1208925819614629174706176","cidrs":["2001:db8:1::/48"]}}}`
	if string(gotJSON) != wantJSON {
		t.Fatalf("Python A/B delta mismatch:\ngot:  %s\nwant: %s", gotJSON, wantJSON)
	}
	abZero := blockFeedDifference(abOld, abOld)
	abSummary := FormatBlockFeedDeltaSummary(map[string]any{
		"last_verified_live_release": strings.Repeat("a", 40),
		"resolver_candidate_status":  "DEGRADED_V38_FALLBACK",
		"newer_history_gaps":         false,
		"feeds": map[string]any{
			"antifilter-ip.lst":        map[string]any{"verdict": "ADDRESS_SPACE_CHANGED", "address_delta": abDelta},
			"antifilter-ipresolve.lst": map[string]any{"verdict": "DEGRADED_NO_LIVE_CANDIDATE", "address_delta": nil, "historical_resolver_vs_last_live": abDelta},
			"antifilter-subnet.lst":    map[string]any{"verdict": "IDENTICAL", "address_delta": abZero},
		},
	})
	if gotSHA := bfdSHA256Hex([]byte(abSummary)); gotSHA != "47f236e8b34933f4a904855b10effe3b4546174638a8e025ce26727649c0464b" {
		t.Fatalf("Python A/B summary SHA mismatch: got %s\nsummary:\n%s", gotSHA, abSummary)
	}
}

func TestBlockFeedDeltaHistoryLiveFallbackAndLayers(t *testing.T) {
	workDir := t.TempDir()
	remoteDir := filepath.Join(workDir, "remote.git")
	cacheDir := filepath.Join(workDir, "cache")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Init git repo to serve as release history
	if _, err := bfdGit(remoteDir, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	if _, err := bfdGit(remoteDir, "config", "user.email", "test@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := bfdGit(remoteDir, "config", "user.name", "Test"); err != nil {
		t.Fatal(err)
	}

	commitSnapshot := func(opts bfdFixtureOpts) string {
		snapDir := t.TempDir()
		buildBFDFixtureDir(t, snapDir, opts)
		for _, name := range []string{
			bfdProvenance, bfdManifest, bfdStats, bfdTag,
			bfdPolicy, bfdDAT, bfdEffectiveChecksum,
			bfdLayerFiles["hard"], bfdLayerFiles["resolver"], bfdLayerFiles["effective"],
		} {
			data, err := os.ReadFile(filepath.Join(snapDir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(remoteDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := bfdGit(remoteDir, "add", "."); err != nil {
			t.Fatal(err)
		}
		if _, err := bfdGit(remoteDir, "commit", "-q", "-m", "release"); err != nil {
			t.Fatal(err)
		}
		shaOut, err := bfdGit(remoteDir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		sha := strings.TrimSpace(string(shaOut))
		archBytes, err := os.ReadFile(filepath.Join(snapDir, bfdArchive))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cacheDir, sha+".tar.gz"), archBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		return sha
	}

	liveRes := makeLiveHostList(bfdMinHostFeedApproved, 10)
	// Commit 1: live release
	liveSHA := commitSnapshot(bfdFixtureOpts{
		ipFeed:         []byte("192.0.2.1/32\n2001:db8:a::1/128\n"),
		resolverFeed:   liveRes,
		subnetFeed:     []byte("198.51.100.0/24\n"),
		resolverStatus: "AVAILABLE",
		directCIDRs:    []string{"203.0.113.0/24", "2001:db8:1::/48"},
		hardLayer:      []byte("203.0.113.10/32\n"),
		resolverLayer:  []byte("203.0.113.20/32\n"),
		effectiveLayer: []byte("203.0.113.10/32\n203.0.113.20/32\n"),
		snapshotTag:    "geoip-v41-snapshot-100.1\n",
	})
	// Commit 2: fallback release (previous release)
	prevSHA := commitSnapshot(bfdFixtureOpts{
		ipFeed:         []byte("192.0.2.1/32\n2001:db8:a::1/128\n"),
		resolverFeed:   []byte(""),
		subnetFeed:     []byte("198.51.100.0/24\n"),
		resolverStatus: bfdFallback,
		provStatus:     "unavailable",
		directCIDRs:    []string{"203.0.113.0/24", "2001:db8:1::/48"},
		hardLayer:      []byte("203.0.113.10/32\n"),
		resolverLayer:  []byte("203.0.113.20/32\n"),
		effectiveLayer: []byte("203.0.113.10/32\n203.0.113.20/32\n"),
		snapshotTag:    "geoip-v41-snapshot-101.1\n",
	})

	// Candidate: degraded fallback with pinned resolver + changed subnet feed & hard layer
	candDir := filepath.Join(workDir, "candidate")
	buildBFDFixtureDir(t, candDir, bfdFixtureOpts{
		ipFeed:         []byte("192.0.2.1/32\n2001:db8:a::1/128\n"),
		resolverFeed:   []byte(""),
		subnetFeed:     []byte("198.51.100.0/24\n203.0.113.0/25\n"),
		pinnedResolver: []byte("10.1.0.0/32\n198.51.100.99/32\n"),
		resolverStatus: bfdFallback,
		provStatus:     "unavailable",
		directCIDRs:    []string{"203.0.113.0/24", "2001:db8:1::/48"},
		hardLayer:      []byte("203.0.113.10/32\n203.0.113.11/32\n"),
		resolverLayer:  []byte("203.0.113.20/32\n"),
		effectiveLayer: []byte("203.0.113.10/32\n203.0.113.11/32\n203.0.113.20/32\n"),
		snapshotTag:    "geoip-v41-snapshot-102.1\n",
	})

	outPath := filepath.Join(workDir, "delta.json")
	sumPath := filepath.Join(workDir, "summary.md")
	var stdout bytes.Buffer
	err := RunBlockFeedDeltaWithOptions(BlockFeedDeltaOptions{
		Repository:      "SpeedeMiner/Geoip-ru-server",
		CandidateDir:    candDir,
		PreviousRelease: prevSHA,
		OutputPath:      outPath,
		SummaryPath:     sumPath,
		ArchiveCache:    cacheDir,
		HistoryDepth:    6,
		Now:             time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		GitRemoteURL:    remoteDir,
		Stdout:          &stdout,
	})
	if err != nil {
		t.Fatalf("RunBlockFeedDeltaWithOptions: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["last_verified_live_release"] != liveSHA {
		t.Fatalf("last_verified_live_release = %v, want %s", doc["last_verified_live_release"], liveSHA)
	}
	if doc["previous_release"] != prevSHA {
		t.Fatalf("previous_release = %v, want %s", doc["previous_release"], prevSHA)
	}
	if doc["resolver_candidate_status"] != "DEGRADED_V38_FALLBACK" {
		t.Fatalf("resolver_candidate_status = %v", doc["resolver_candidate_status"])
	}
	feeds := doc["feeds"].(map[string]any)
	if feeds["antifilter-ip.lst"].(map[string]any)["verdict"] != "IDENTICAL" {
		t.Fatalf("ip feed verdict = %v", feeds["antifilter-ip.lst"])
	}
	if feeds["antifilter-subnet.lst"].(map[string]any)["verdict"] != "ADDRESS_SPACE_CHANGED" {
		t.Fatalf("subnet feed verdict = %v", feeds["antifilter-subnet.lst"])
	}
	resRow := feeds["antifilter-ipresolve.lst"].(map[string]any)
	if resRow["verdict"] != "DEGRADED_NO_LIVE_CANDIDATE" {
		t.Fatalf("resolver verdict = %v", resRow["verdict"])
	}
	if resRow["historical_resolver_vs_last_live"] == nil {
		t.Fatalf("expected historical_resolver_vs_last_live to be populated")
	}
	layers := doc["layers_vs_previous_release"].(map[string]any)
	hardInter := layers["hard"].(map[string]any)["intersection_with_DIRECT"].(map[string]any)
	if hardInter["ipv4"].(map[string]any)["added"].(map[string]any)["addresses"] != "1" {
		t.Fatalf("expected 1 added hard DIRECT intersection address, got %+v", hardInter)
	}

	sumBytes, err := os.ReadFile(sumPath)
	if err != nil {
		t.Fatal(err)
	}
	sumText := string(sumBytes)
	if !strings.Contains(sumText, liveSHA) || !strings.Contains(sumText, "Degraded candidate") {
		t.Fatalf("unexpected summary:\n%s", sumText)
	}
}

func TestBlockFeedDeltaUnavailableHistoryAndTamperFailClosed(t *testing.T) {
	workDir := t.TempDir()
	candDir := filepath.Join(workDir, "candidate")
	liveRes := makeLiveHostList(bfdMinHostFeedApproved, 10)
	buildBFDFixtureDir(t, candDir, bfdFixtureOpts{
		ipFeed:         []byte("192.0.2.1/32\n"),
		resolverFeed:   liveRes,
		subnetFeed:     []byte("198.51.100.0/24\n"),
		resolverStatus: "AVAILABLE",
	})

	// 1. Unavailable git history -> RELEASE_HISTORY_UNAVAILABLE & newer_history_gaps=true
	outPath := filepath.Join(workDir, "unavail.json")
	err := RunBlockFeedDeltaWithOptions(BlockFeedDeltaOptions{
		Repository:      "SpeedeMiner/Geoip-ru-server",
		CandidateDir:    candDir,
		PreviousRelease: strings.Repeat("b", 40),
		OutputPath:      outPath,
		HistoryDepth:    3,
		GitRemoteURL:    filepath.Join(workDir, "does-not-exist.git"),
	})
	if err != nil {
		t.Fatalf("unexpected error on unavailable history: %v", err)
	}
	raw, _ := os.ReadFile(outPath)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	if doc["newer_history_gaps"] != true {
		t.Fatalf("expected newer_history_gaps=true, got %v", doc["newer_history_gaps"])
	}
	feeds := doc["feeds"].(map[string]any)
	if feeds["antifilter-subnet.lst"].(map[string]any)["verdict"] != "NO_VERIFIED_BASELINE" {
		t.Fatalf("expected NO_VERIFIED_BASELINE, got %v", feeds["antifilter-subnet.lst"])
	}

	// 2. Tamper with archive bytes -> fail closed before parsing
	archPath := filepath.Join(candDir, bfdArchive)
	orig, _ := os.ReadFile(archPath)
	orig[len(orig)-1] ^= 0xff
	_ = os.WriteFile(archPath, orig, 0o644)
	if err := RunBlockFeedDeltaWithOptions(BlockFeedDeltaOptions{
		Repository:   "SpeedeMiner/Geoip-ru-server",
		CandidateDir: candDir,
		OutputPath:   filepath.Join(workDir, "tamper.json"),
		GitRemoteURL: filepath.Join(workDir, "does-not-exist.git"),
	}); err == nil {
		t.Fatal("expected tamper error, got nil")
	}
}
