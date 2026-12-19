package audit

import (
	"encoding/json"
	"fmt"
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

func TestPositiveDiscoveryPinnedFixture(t *testing.T) {
	dir := t.TempDir()
	dat := makeTestDAT(t, map[string][]string{
		"DIRECT":    {"198.18.0.0/24", "198.18.0.128/25", "2000::/3"},
		"WHITELIST": {"198.18.0.128/25"},
		"PRIVATE":   {"192.0.2.0/24"},
	})
	name := "hydra-geoip.dat"
	if err := os.WriteFile(filepath.Join(dir, name), dat, 0600); err != nil {
		t.Fatal(err)
	}
	prov := []byte(fmt.Sprintf("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\nROLLING %s\t%s\thttps://github.com/hydraponique/roscomvpn-geoip/releases/download/test/geoip.dat\t%s\t%d\tdownloaded\n",
		name, name, testSHA256(dat), len(dat)))
	pins, ok := positiveProvenance(prov)
	if !ok {
		t.Fatal("fixture provenance rejected")
	}
	obs := loadPositiveDiscovery(dir, pins, time.Unix(100, 0).UTC())
	ru := positiveFixtureSpace(t, "198.18.0.0/26")
	private := positiveFixtureSpace(t, "198.18.0.64/27")
	hard := positiveFixtureSpace(t, "198.18.0.96/27")
	routesRaw := []byte("cidr\tasn\tpeers\n198.18.0.0/24\t64501\t20\n198.18.0.192/26\t64502\t20\n198.18.0.192/26\t64503\t20\n198.18.0.192/26\t64503\t20\n")
	routePath := filepath.Join(dir, "ris_routes_v4.tsv")
	if err := os.WriteFile(routePath, routesRaw, 0600); err != nil {
		t.Fatal(err)
	}
	routes, available := readDiscoveryRoutes(routePath, testSHA256(routesRaw), 32)
	if !available || len(routes) != 2 {
		t.Fatal("route fixture not deduplicated")
	}
	result := analyzePositiveDiscovery(obs, ru, private, hard, routes, available, false)
	d, w := result.Sources["hydra-direct"], result.Sources["hydra-whitelist"]
	if result.Complete || result.Sources["v2fly-ru"].Availability != "UNKNOWN" || result.Sources["v2fly-ru"].Full != nil {
		t.Fatal("missing source was treated as complete/empty")
	}
	if d.Full.IPv4 != "256" || d.Existing.IPv4 != "64" || d.Missing.IPv4 != "192" || d.Private.IPv4 != "32" || d.Hard.IPv4 != "32" || d.Eligible.IPv4 != "128" || d.Unique.IPv4 != "0" || w.Unique.IPv4 != "0" {
		t.Fatalf("unexpected exact IPv4 metrics: %+v", result.PositiveDiscoveryReport)
	}
	if result.CombinedMissing.IPv4 != "128" || result.ExcludedMissing.IPv4 != "64" || result.CombinedMissing.IPv6 != "42535295865117307932921825928971026432" || result.Tier2.IPv4 != "64" || result.Unknown.IPv4 != "64" || result.Unknown.IPv6 != result.CombinedMissing.IPv6 {
		t.Fatalf("unexpected aggregate: %+v", result.PositiveDiscoveryReport)
	}
	if len(result.Candidates) != 3 {
		t.Fatalf("expected 3 exact candidates, got %d", len(result.Candidates))
	}
	for _, c := range result.Candidates {
		if !c.NeedsReview || (c.Tier != "TIER_2" && c.Tier != "UNKNOWN") {
			t.Fatal("lead promoted without independent evidence")
		}
		if c.Prefix.String() == "198.18.0.128/26" && (c.Route.String() != "198.18.0.0/24" || c.Production != "PARTIAL" || len(c.Attribution) != 2 || c.Tier != "TIER_2") {
			t.Fatal("parent/partial source attribution lost")
		}
		if c.Prefix.String() == "198.18.0.192/26" && (len(c.Origins) != 2 || c.Tier != "UNKNOWN") {
			t.Fatal("MOAS was resolved without proof")
		}
	}
	// JSON is the public boundary, even if the result contains transient rows.
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"198.18.", "2000::", "64501", "64502", "geoip.dat", "Attribution", "Observations", "Candidates", testSHA256(dat)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("review data leaked into public output: %s", secret)
		}
	}
	if result.ConfirmedGain != "NOT_MEASURED" {
		t.Fatal("fixture claimed production gain")
	}

	// Digest mismatch and URL credentials do not produce data or leak the URL.
	bad := pins[name]
	bad.url = "https://github.com/hydraponique/roscomvpn-geoip/releases/download/token?secret=credential/geoip.dat"
	pins[name] = bad
	obs = loadPositiveDiscovery(dir, pins, time.Unix(100, 0).UTC())
	for _, o := range obs {
		if o.Status != "UNKNOWN" {
			t.Fatal("untrusted source URL accepted")
		}
	}
}

func TestPositiveDiscoveryV2flyPairAndCorruption(t *testing.T) {
	dir := t.TempDir()
	dat := makeTestDAT(t, map[string][]string{"RU": {"198.18.0.0/25"}, "BY": {"198.18.0.0/24"}, "KZ": {"2001:db8::/32"}, "PRIVATE": {"10.0.0.0/8"}})
	sum := []byte(testSHA256(dat) + "  geoip.dat\n")
	url := "https://github.com/v2fly/geoip/releases/download/test/geoip.dat"
	pins := map[string]discoveryPin{}
	for name, data := range map[string][]byte{"v2fly-geoip.dat": dat, "v2fly-geoip.dat.sha256sum": sum} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		fetch := url
		if strings.HasSuffix(name, ".sha256sum") {
			fetch += ".sha256sum"
		}
		pins[name] = discoveryPin{fetch, testSHA256(data), int64(len(data))}
	}
	obs := loadPositiveDiscovery(dir, pins, time.Unix(100, 0))
	result := analyzePositiveDiscovery(obs, ipset.Space{}, ipset.Space{}, ipset.Space{}, nil, false, false)
	if result.Sources["v2fly-ru"].Eligible.IPv4 != "128" || result.Sources["v2fly-by"].Unique.IPv4 != "128" || result.CombinedMissing.IPv4 != "256" || result.Sources["v2fly-kz"].Eligible.IPv6 != "79228162514264337593543950336" {
		t.Fatal("v2fly categories/unique coverage not preserved")
	}
	if err := os.WriteFile(filepath.Join(dir, "v2fly-geoip.dat.sha256sum"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	obs = loadPositiveDiscovery(dir, pins, time.Unix(100, 0))
	for _, o := range obs {
		if o.Status != "UNKNOWN" {
			t.Fatal("corrupted pair accepted")
		}
	}
}

func TestPositiveDiscoveryReleaseBoundAllSources(t *testing.T) {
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
	v2fly := makeTestDAT(t, map[string][]string{"RU": {"198.18.0.0/24"}, "BY": {"198.19.0.0/24"}, "KZ": {"2001:db8:2::/48"}})
	feeds := map[string][]byte{
		"v2fly-geoip.dat":           v2fly,
		"v2fly-geoip.dat.sha256sum": []byte(testSHA256(v2fly) + "  geoip.dat\n"),
		"loyalsoldier-ru.dat":       makeTestDAT(t, map[string][]string{"RU": {"198.18.0.0/24"}}),
		"loyalsoldier-by.dat":       makeTestDAT(t, map[string][]string{"BY": {"198.19.0.0/24"}}),
		"hydra-geoip.dat":           makeTestDAT(t, map[string][]string{"DIRECT": {"198.18.0.0/24"}, "WHITELIST": {"198.18.0.128/25"}}),
		"w1zardz-ru-ipv4.txt":       makeValidW1zardz(t),
	}
	var provenance strings.Builder
	provenance.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	seen := map[string]bool{}
	appendPin := func(name, url string) {
		data := feeds[name]
		digest := write(name, data)
		fmt.Fprintf(&provenance, "ROLLING %s\t%s\t%s\t%s\t%d\tdownloaded\n", name, name, url, digest, len(data))
	}
	for _, s := range positiveDiscoverySources {
		if seen[s.file] {
			continue
		}
		seen[s.file] = true
		url := "https://github.com/" + s.repo + "/releases/download/fixture/" + s.path
		if s.branch {
			url = "https://raw.githubusercontent.com/" + s.repo + "/" + strings.Repeat("b", 40) + "/" + s.path
		}
		appendPin(s.file, url)
		if s.file == "v2fly-geoip.dat" {
			appendPin(s.file+".sha256sum", url+".sha256sum")
		}
	}
	provSHA := write("provenance.tsv", []byte(provenance.String()))
	opts := PositiveDiscoveryOptions{ReleaseDir: dir, DataDir: dir, RawDir: dir, ReleaseManifestSHA256: manSHA, Provenance: filepath.Join(dir, "provenance.tsv"), ProvenanceSHA256: provSHA, ObservedAt: "2026-12-17T00:00:00Z"}
	rep, err := BuildPositiveDiscovery(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Complete || rep.AvailableSources != 8 || rep.Sources["hydra-direct"].Eligible.IPv4 != "128" || rep.Sources["v2fly-ru"].Hard.IPv4 != "64" || rep.Tier2.IPv4 != "0" || *rep.Unknown != *rep.CombinedMissing {
		t.Fatalf("unexpected bound fixture report: %+v", rep.PositiveDiscoveryReport)
	}
	for _, observation := range rep.Observations {
		if observation.Lineage != "UNRESOLVED_POSITIVE_FEED" || !observation.NeedsReview || observation.Revision == "" || observation.Digest == "" {
			t.Fatal("unproven lineage or missing source binding")
		}
	}
	if rep.CombinedMissing.IPv4 != "117632" || rep.CombinedMissing.IPv6 != "1208925819614629174706176" || rep.ExcludedMissing.IPv4 != "64" {
		t.Fatal("unexpected all-source exact union")
	}
	opts.RISDir = dir
	opts.RISObservedAt = opts.ObservedAt
	opts.RISIPv4SHA256 = write("ris_routes_v4.tsv", []byte("cidr\tasn\tpeers\n198.18.0.0/24\t64501\t20\n198.18.1.0/24\t64502\t20\n198.19.0.0/24\t64502\t20\n198.19.0.0/24\t64503\t20\n"))
	opts.RISIPv6SHA256 = write("ris_routes_v6.tsv", []byte("cidr\tasn\tpeers\n2001:db8:2::/48\t64501\t20\n"))
	opts.EffectivePath = filepath.Join(dir, "effective.txt")
	opts.EffectiveSHA256 = write("effective.txt", []byte("198.18.1.0/25\n"))
	opts.ReviewEvidence = filepath.Join(dir, "review.json")
	review := discoveryReviewDocument{
		Schema: "v42-discovery-prefix-review-v1", ReleaseManifestSHA256: manSHA,
		RISIPv4SHA256: opts.RISIPv4SHA256, RISIPv6SHA256: opts.RISIPv6SHA256,
		RISObservedAt: opts.RISObservedAt, EffectiveSHA256: opts.EffectiveSHA256,
		Rows: []maint.DiscoveryPrefixEvidence{
			discoveryReviewFixture("198.18.0.128/26", "198.18.0.0/24", "RU", opts.ObservedAt, 64501),
			discoveryReviewFixture("198.18.0.192/26", "198.18.0.0/24", "US", opts.ObservedAt, 64501),
			discoveryReviewFixture("2001:db8:2::/48", "2001:db8:2::/48", "KZ", opts.ObservedAt, 64501),
			discoveryReviewFixture("198.19.0.0/24", "198.19.0.0/24", "RU", opts.ObservedAt, 64502),
		},
	}
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	opts.ReviewEvidenceSHA256 = write("review.json", raw)
	rep, err = BuildPositiveDiscovery(opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.ReviewEvidenceStatus != "PARTIAL_REVIEW" || rep.Tier1 == nil || rep.Tier3 == nil ||
		*rep.Tier1 != (discoveryCounts{"64", "1208925819614629174706176"}) ||
		*rep.Tier3 != (discoveryCounts{"64", "0"}) || *rep.Tier2 != (discoveryCounts{"256", "0"}) ||
		*rep.Unknown != (discoveryCounts{"117248", "0"}) || *rep.PotentiallyAdmissible != (discoveryCounts{"117504", "1208925819614629174706176"}) ||
		rep.ConfirmedGain != "NOT_MEASURED" {
		t.Fatalf("unexpected reviewed fixture aggregates: %+v", rep.PositiveDiscoveryReport)
	}
	safe, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(safe), `"asn_summary":[{"asn":64501`) {
		t.Fatalf("missing ranked ASN summary: %s", safe)
	}
	for _, secret := range []string{"198.18.", "2001:db8:", "OPERATOR_PRIMARY", "review.json", opts.ReviewEvidenceSHA256} {
		if strings.Contains(string(safe), secret) {
			t.Fatal("review-only evidence leaked")
		}
	}
	t.Logf("fixture aggregate: sources=%d eligible=%+v excluded=%+v potential=%+v tier1=%+v tier2=%+v tier3=%+v unknown=%+v",
		rep.AvailableSources, *rep.CombinedMissing, *rep.ExcludedMissing, *rep.PotentiallyAdmissible, *rep.Tier1, *rep.Tier2, *rep.Tier3, *rep.Unknown)
	opts.RISObservedAt = "2026-12-15T00:00:00Z"
	rep, err = BuildPositiveDiscovery(opts)
	if err != nil || rep.OriginAvailable4 || rep.OriginAvailable6 || rep.Tier1 != nil || *rep.Unknown != *rep.CombinedMissing {
		t.Fatal("stale origin or unbound evidence promoted")
	}
	opts.RISObservedAt = opts.ObservedAt
	opts.ReviewEvidenceSHA256 = strings.Repeat("0", 64)
	rep, err = BuildPositiveDiscovery(opts)
	if err != nil || rep.ReviewEvidenceStatus != "UNKNOWN" || rep.Tier1 != nil || rep.Tier3 != nil {
		t.Fatal("corrupt evidence was treated as a measured review")
	}
	write("w1zardz-ru-ipv4.txt", []byte("corrupt"))
	rep, err = BuildPositiveDiscovery(opts)
	if err != nil || rep.Complete || rep.AvailableSources != 7 || rep.Sources["w1zardz"].Full != nil {
		t.Fatal("corrupted source did not become UNKNOWN")
	}
	opts.ReleaseManifestSHA256 = strings.Repeat("0", 64)
	if _, err := BuildPositiveDiscovery(opts); err == nil {
		t.Fatal("unbound release accepted")
	}
}

func TestPositiveDiscoveryAllUnavailable(t *testing.T) {
	obs := loadPositiveDiscovery(t.TempDir(), nil, time.Unix(100, 0))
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
