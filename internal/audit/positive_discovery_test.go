package audit

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func positiveFixtureSpace(t *testing.T, raw ...string) ipset.Space {
	t.Helper()
	var prefixes []netip.Prefix
	for _, s := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	space, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return space
}

func TestPositiveDiscoverySyntheticReviewOnly(t *testing.T) {
	obs := []DiscoveryObservation{
		{Source: "first", Status: "AVAILABLE", NeedsReview: true, space: positiveFixtureSpace(t, "198.18.0.0/24")},
		{Source: "second", Status: "AVAILABLE", NeedsReview: true, space: positiveFixtureSpace(t, "198.18.0.128/25")},
		{Source: "unavailable", Status: "UNKNOWN"},
	}
	ru := positiveFixtureSpace(t, "198.18.0.0/26")
	private := positiveFixtureSpace(t, "198.18.0.64/27")
	hard := positiveFixtureSpace(t, "198.18.0.96/27")
	rep := analyzePositiveDiscovery(obs, ru, private, hard, nil, false, false)
	if rep.Complete || rep.AutomaticAdmission || rep.Sources["first"].Eligible.IPv4 != "128" || rep.CombinedMissing.IPv4 != "128" || rep.ExcludedMissing.IPv4 != "64" || rep.ConfirmedGain != "NOT_MEASURED" {
		t.Fatalf("unexpected report: %+v", rep.PositiveDiscoveryReport)
	}
	for _, row := range rep.Candidates {
		if !row.NeedsReview || row.Tier != "UNKNOWN" {
			t.Fatal("candidate promoted without evidence")
		}
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "198.18.") {
		t.Fatal("private prefix leaked into public report")
	}
}
func TestPositiveDiscoveryReleaseBinding(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return testSHA256(data)
	}
	dat, _, err := emit.WriteDAT(dir, positiveFixtureSpace(t, "10.0.0.0/8", "fc00::/7"), positiveFixtureSpace(t, "198.18.0.0/26", "2001:db8:1::/48"))
	if err != nil {
		t.Fatal(err)
	}
	hard := write("geoip_RU_blocked_ip_exact_and_legacy_hard.txt", []byte("198.18.0.64/26 # sources=reviewed-rkn-ip-record\n"))
	tg := write("v41-telegram-official-cidrs.txt", []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"))
	reg := write("v41-regional-admission-exclusions.tsv", []byte("prefix\treason\n"))
	v6 := write("v41-reviewed-ipv6-admission-exclusions.tsv", []byte("prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n"))
	section := map[string]any{"role": gate.DirectAdmissionRole, "records": []any{}}
	dataManifest := map[string]any{}
	dataManifest["schema"] = 2
	dataManifest["output_sha256"] = dat.SHA256
	dataManifest["input_sha256"] = map[string]string{
		"blocked_exact_and_legacy":           hard,
		"regional_admission_exclusions":      reg,
		"reviewed_ipv6_admission_exclusions": v6,
	}
	dataManifest["telegram_official"] = map[string]string{"input_sha256": tg}
	dataManifest["regional_admission_exclusions"] = section
	dataManifest["reviewed_ipv6_admission_exclusions"] = section
	dm, err := json.Marshal(dataManifest)
	if err != nil {
		t.Fatal(err)
	}
	write("geoip_RU_v41_manifest.json", dm)
	inv, err := replay.ExpectedInventory(replay.SchemaRIS, false)
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string]replay.ReleaseAsset{}
	for _, name := range inv {
		// Unused assets are synthetic inventory entries; this read-only command
		// authenticates the actual DAT/data manifest and their mask bindings.
		assets[name] = replay.ReleaseAsset{Bytes: 1, SHA256: strings.Repeat("a", 64)}
	}
	for _, name := range []string{"geoip_RU.dat", "geoip_RU_v41_manifest.json"} {
		assets[name], err = replay.DescribeAsset(filepath.Join(dir, name), replay.MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
	}
	man, err := json.Marshal(replay.ReleaseManifest{Schema: replay.SchemaRIS, SourceCommit: strings.Repeat("a", 40), RunAttempt: 1, WorkflowRun: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/1", Assets: assets})
	if err != nil {
		t.Fatal(err)
	}
	manSHA := write(replay.ReleaseManifestName, man)
	prov := []byte("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	provSHA := write("provenance.tsv", prov)
	opts := PositiveDiscoveryOptions{ReleaseDir: dir, DataDir: dir, RawDir: dir, ReleaseManifestSHA256: manSHA, Provenance: filepath.Join(dir, "provenance.tsv"), ProvenanceSHA256: provSHA, ObservedAt: "2026-12-17T00:00:00Z"}
	rep, err := BuildPositiveDiscovery(opts)
	if err != nil || rep.Complete || rep.AvailableSources != 0 || rep.CombinedMissing != nil {
		t.Fatalf("unexpected empty discovery: %+v, %v", rep, err)
	}
	now := time.Now().UTC()
	var db bytes.Buffer
	gz := gzip.NewWriter(&db)
	if _, err := gz.Write([]byte("198.19.0.0,198.19.0.255,RU\n2001:db8:2::,2001:db8:2::ff,RU\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	entry, err := zw.Create("ip-to-country.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("network,country_code,asn\n198.19.1.0/24,RU,AS64500\n2001:db8:3::/120,RU,AS64500\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dbSHA := write("dbip-country-lite.csv.gz", db.Bytes())
	ipSHA := write("ip-to-country.csv.zip", archive.Bytes())
	pins, err := json.Marshal(map[string]geoIPPin{
		"dbip":     {AsOf: now.Format("2006-01") + "-01", ObservedAt: now.Format(time.RFC3339), Files: map[string]string{"dbip-country-lite.csv.gz": dbSHA}},
		"iplocate": {AsOf: now.Format(time.DateOnly), ObservedAt: now.Format(time.RFC3339), Revision: strings.Repeat("a", 40), Files: map[string]string{"ip-to-country.csv.zip": ipSHA}},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts.GeoIPInputDir = dir
	opts.GeoIPInputSHA256 = write("geoip-inputs.json", pins)
	if _, ok := discoveryPinnedBytes(filepath.Join(dir, "geoip-inputs.json"), opts.GeoIPInputSHA256, 64<<10); !ok {
		t.Fatal("country input manifest did not bind")
	}
	rep, err = BuildPositiveDiscovery(opts)
	if err != nil || !rep.Complete || rep.AutomaticAdmission || rep.AvailableSources != 2 || rep.CombinedMissing == nil || rep.CombinedMissing.IPv4 != "512" {
		t.Fatalf("unexpected country discovery: %+v, %v", rep, err)
	}
	opts.ReleaseManifestSHA256 = strings.Repeat("0", 64)
	if _, err := BuildPositiveDiscovery(opts); err == nil {
		t.Fatal("unbound release accepted")
	}
	opts.ReleaseManifestSHA256 = manSHA
	opts.ProvenanceSHA256 = strings.Repeat("0", 64)
	if _, err := BuildPositiveDiscovery(opts); err == nil {
		t.Fatal("unbound provenance accepted")
	}
}
func TestPositiveDiscoveryAllUnavailable(t *testing.T) {
	var obs []DiscoveryObservation
	rep := analyzePositiveDiscovery(obs, ipset.Space{}, ipset.Space{}, ipset.Space{}, nil, false, false)
	if rep.Complete || rep.AvailableSources != 0 || rep.CombinedMissing != nil || rep.Unknown != nil || len(rep.Candidates) != 0 {
		t.Fatal("no available inputs must not report measured zero coverage")
	}
}

func discoveryReviewFixture(prefix, route, country, stamp string, origin uint32) maint.DiscoveryPrefixEvidence {
	p, r := netip.MustParsePrefix(prefix), netip.MustParsePrefix(route)
	digest := strings.Repeat("a", 64)
	claims := []maint.DiscoveryPrefixClaim{}
	for _, row := range []struct{ kind, source, lineage string }{
		{"RIR_ASSIGNMENT", "rir:delegated", "RIR_REGISTRATION"},
		{"RIR_REGISTRATION", "ripestat:prefix-whois:" + prefix, "RIR_REGISTRATION"},
		{"OPERATOR_LOCALITY", "operator:geofeed", "OPERATOR_PRIMARY"},
	} {
		claimDigest := digest
		if row.lineage == "OPERATOR_PRIMARY" {
			claimDigest = strings.Repeat("b", 64)
		}
		claims = append(claims, maint.DiscoveryPrefixClaim{
			Kind: row.kind, Source: row.source, Lineage: row.lineage, Export: "PUBLIC", Digest: claimDigest,
			ObservedAt: stamp, Status: "CONFIRMED", Prefix: p, Origin: origin, Country: country,
		})
	}
	if country == "US" {
		nonTarget := claims[2]
		nonTarget.Kind, nonTarget.Source = "OPERATOR_NON_TARGET", "operator:service-inventory"
		claims = append(claims, nonTarget)
	}
	return maint.DiscoveryPrefixEvidence{
		Prefix: p, Route: r, Origin: origin, Claims: claims,
		ROV: maint.DiscoveryPrefixROV{
			Status: "AVAILABLE", ObservedAt: stamp, Digest: digest, Export: "PUBLIC", Complete: true, Route: r, Origin: origin,
			VRPs: []maint.DiscoveryVRP{{Prefix: r, ASN: origin, MaxLength: r.Bits()}},
		},
	}
}

func TestPositiveDiscoveryExactReviewEvidence(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	stamp := now.Format(time.RFC3339)
	for _, route := range []string{"198.18.0.0/24", "2001:db8:1::/48"} {
		base := func() maint.DiscoveryPrefixEvidence {
			return discoveryReviewFixture(route, route, "RU", stamp, 64501)
		}
		for _, tc := range []struct {
			name      string
			edit      func(*maint.DiscoveryPrefixEvidence)
			clear     bool
			tier, rov string
		}{
			{"confirmed", func(e *maint.DiscoveryPrefixEvidence) {}, true, "TIER_1", "VALID"},
			{"masked", func(e *maint.DiscoveryPrefixEvidence) {}, false, "TIER_2", "VALID"},
			{"no independent locality", func(e *maint.DiscoveryPrefixEvidence) { e.Claims = e.Claims[:2] }, true, "TIER_2", "VALID"},
			{"correlated digest", func(e *maint.DiscoveryPrefixEvidence) { e.Claims[2].Digest = e.Claims[0].Digest }, true, "TIER_2", "VALID"},
			{"mixed lineage", func(e *maint.DiscoveryPrefixEvidence) { e.Claims[2].Lineage = "MIXED" }, true, "TIER_2", "VALID"},
			{"restricted", func(e *maint.DiscoveryPrefixEvidence) { e.Claims[2].Export = "RESTRICTED" }, true, "TIER_2", "VALID"},
			{"stale locality", func(e *maint.DiscoveryPrefixEvidence) {
				e.Claims[2].ObservedAt = now.Add(-15 * 24 * time.Hour).Format(time.RFC3339)
			}, true, "TIER_2", "VALID"},
			{"foreign conflict", func(e *maint.DiscoveryPrefixEvidence) { e.Claims[2].Country = "US" }, true, "UNKNOWN", "VALID"},
			{"not found", func(e *maint.DiscoveryPrefixEvidence) { e.ROV.VRPs = []maint.DiscoveryVRP{} }, true, "TIER_2", "NOT_FOUND"},
			{"wrong origin", func(e *maint.DiscoveryPrefixEvidence) { e.ROV.VRPs[0].ASN = 64502 }, true, "TIER_2", "INVALID_ASN"},
			{"incomplete VRPs", func(e *maint.DiscoveryPrefixEvidence) { e.ROV.Complete = false }, true, "TIER_2", "UNKNOWN"},
			{"stale VRPs", func(e *maint.DiscoveryPrefixEvidence) {
				e.ROV.ObservedAt = now.Add(-25 * time.Hour).Format(time.RFC3339)
			}, true, "TIER_2", "UNKNOWN"},
			{"max length", func(e *maint.DiscoveryPrefixEvidence) {
				e.ROV.VRPs[0].Prefix = netip.PrefixFrom(e.Route.Addr(), e.Route.Bits()-1).Masked()
				e.ROV.VRPs[0].MaxLength = e.Route.Bits() - 1
			}, true, "TIER_2", "INVALID_LENGTH"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := base()
				tc.edit(&e)
				d := maint.EvaluateDiscoveryPrefixReview(e.Prefix, e.Route, e.Origin, e, now, tc.clear)
				if d.Tier != tc.tier || d.ROV != tc.rov || d.NextReview.After(now.Add(24*time.Hour)) {
					t.Fatalf("unexpected review decision: %+v", d)
				}
			})
		}
	}
}
