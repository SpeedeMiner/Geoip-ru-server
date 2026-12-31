package gate

import (
	"bytes"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func writeTestDAT(t *testing.T, path string, privCIDRs, ruCIDRs []string) {
	t.Helper()
	var privP, ruP []netip.Prefix
	for _, s := range privCIDRs {
		privP = append(privP, netip.MustParsePrefix(s))
	}
	for _, s := range ruCIDRs {
		ruP = append(ruP, netip.MustParsePrefix(s))
	}
	priv, err := ipset.FromPrefixes(privP)
	if err != nil {
		t.Fatal(err)
	}
	ru, err := ipset.FromPrefixes(ruP)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := emit.EncodeDAT(priv, ru)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadStrictDATAndPublicationBounds(t *testing.T) {
	dir := t.TempDir()
	ref := filepath.Join(dir, "ref.dat")
	cand := filepath.Join(dir, "cand.dat")
	writeTestDAT(t, ref, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
	writeTestDAT(t, cand, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})

	var out bytes.Buffer
	rep, err := ValidatePublicationBounds(cand, ref, "", true, &out)
	if err != nil || rep.NeedsReview || rep.PrivateChanged {
		t.Fatalf("unexpected bounds result: rep=%+v err=%v", rep, err)
	}

	// Changing PRIVATE must trigger review and fail without matching reviewed SHA.
	privCand := filepath.Join(dir, "priv_cand.dat")
	writeTestDAT(t, privCand, []string{"10.0.0.0/8", "192.168.0.0/16"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
	rep2, err := ValidatePublicationBounds(privCand, ref, "", true, nil)
	if err == nil || !rep2.PrivateChanged || !rep2.NeedsReview {
		t.Fatalf("expected failure on PRIVATE change: rep=%+v err=%v", rep2, err)
	}
	// Exact reviewed SHA permits it.
	if _, err := ValidatePublicationBounds(privCand, ref, rep2.CandidateSHA256, true, nil); err != nil {
		t.Fatalf("expected reviewed SHA to pass: %v", err)
	}
}

func TestValidateTelegram(t *testing.T) {
	dir := t.TempDir()
	feed := filepath.Join(dir, "tg.txt")
	_ = os.WriteFile(feed, []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"), 0o644)
	goodDAT := filepath.Join(dir, "good.dat")
	badDAT := filepath.Join(dir, "bad.dat")
	writeTestDAT(t, goodDAT, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
	writeTestDAT(t, badDAT, []string{"10.0.0.0/8"}, []string{"149.154.160.0/24", "2a02:6b8::/32"})

	n, err := ValidateTelegram(goodDAT, feed)
	if err != nil || n != 2 {
		t.Fatalf("expected PASS (2), got n=%d err=%v", n, err)
	}
	if _, err := ValidateTelegram(badDAT, feed); err == nil {
		t.Fatal("expected RU intersection with Telegram to fail")
	}
}

func TestValidateBlockFeedCounts(t *testing.T) {
	dir := t.TempDir()
	hdr := strings.Join(blockFeedHeader, "\t") + "\n"
	prev := filepath.Join(dir, "prev.tsv")
	cand := filepath.Join(dir, "cand.tsv")
	abrupt := filepath.Join(dir, "abrupt.tsv")
	_ = os.WriteFile(prev, []byte(hdr+
		"antifilter-ip.lst\tAVAILABLE\t100\t100\t100\t0\t0\n"+
		"antifilter-ipresolve.lst\tAVAILABLE\t50\t50\t50\t0\t0\n"+
		"antifilter-subnet.lst\tAVAILABLE\t40\t40\t40\t0\t0\n"), 0o644)
	_ = os.WriteFile(cand, []byte(hdr+
		"antifilter-ip.lst\tAVAILABLE\t110\t110\t110\t0\t0\n"+
		"antifilter-ipresolve.lst\tAVAILABLE\t50\t50\t50\t0\t0\n"+
		"antifilter-subnet.lst\tAVAILABLE\t42\t42\t42\t0\t0\n"), 0o644)
	_ = os.WriteFile(abrupt, []byte(hdr+
		"antifilter-ip.lst\tAVAILABLE\t10\t10\t10\t0\t0\n"+
		"antifilter-ipresolve.lst\tAVAILABLE\t50\t50\t50\t0\t0\n"+
		"antifilter-subnet.lst\tAVAILABLE\t10\t10\t10\t0\t0\n"), 0o644)
	f1, f2, f3 := filepath.Join(dir, "f1"), filepath.Join(dir, "f2"), filepath.Join(dir, "f3")
	for _, f := range []string{f1, f2, f3} {
		_ = os.WriteFile(f, []byte("x"), 0o644)
	}
	var out bytes.Buffer
	if err := ValidateCoreBlockFeedCounts(prev, cand, f3, "", "", "", &out); err != nil {
		t.Fatalf("expected valid block feed counts: %v", err)
	}
	if err := ValidateCoreBlockFeedCounts(prev, abrupt, f3, "", "", "", nil); err == nil {
		t.Fatal("expected abrupt change failure")
	}
	sha, err := CoreBlockFeedReviewDigest(abrupt, f3)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCoreBlockFeedCounts(prev, abrupt, f3, "", "", sha, nil); err != nil {
		t.Fatalf("expected reviewed SHA to pass: %v", err)
	}
}

func TestValidateCoreBlockFeedCounts(t *testing.T) {
	dir := t.TempDir()
	header := strings.Join(blockFeedHeader, "\t") + "\n"
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	prev := write("prev.tsv", header+
		"antifilter-ip.lst\tAVAILABLE\t100\t100\t100\t0\t0\n"+
		"antifilter-ipresolve.lst\tAVAILABLE\t50\t50\t50\t0\t0\n"+
		"antifilter-subnet.lst\tAVAILABLE\t40\t40\t40\t0\t0\n")
	subnet := write("subnet.lst", "203.0.113.0/24\n")
	cand := write("cand.tsv", header+"antifilter-subnet.lst\tAVAILABLE\t42\t42\t42\t0\t0\n")
	check := func(review string) error {
		return ValidateCoreBlockFeedCounts(prev, cand, subnet, "", "", review, nil)
	}
	if err := check(""); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBlockFeedStats(cand); err != nil {
		t.Fatalf("Core reader rejected subnet-only stats: %v", err)
	}
	write("cand.tsv", header)
	if err := check(""); err == nil {
		t.Fatal("missing subnet row accepted")
	}
	write("cand.tsv", header+"antifilter-subnet.lst\tAVAILABLE\t0\t0\t0\t0\t0\n")
	if err := check(""); err == nil {
		t.Fatal("empty subnet row accepted")
	}
	write("cand.tsv", header+"antifilter-subnet.lst\tAVAILABLE\t10\t10\t10\t0\t0\n")
	if err := check(""); err == nil {
		t.Fatal("unreviewed abrupt subnet change accepted")
	}
	digest, err := CoreBlockFeedReviewDigest(cand, subnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(digest); err != nil {
		t.Fatal(err)
	}
	write("subnet.lst", "203.0.114.0/24\n")
	if err := check(digest); err == nil {
		t.Fatal("stale review digest accepted")
	}
	if err := os.Remove(subnet); err != nil {
		t.Fatal(err)
	}
	if err := check(digest); err == nil {
		t.Fatal("missing critical feed accepted")
	}
}

func TestReadReviewedIPv6Admission(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v6.tsv")
	hdr := strings.Join(reviewedIPv6Header, "\t") + "\n"
	goodRow := "2001:470:1234::/48\tAS6939\tUS\tselected_origin_ASN\t2026-01-01\thttps://rdap.db.ripe.net/ip/2001:470:1234::/48\thttps://example.com/geofeed.csv\n"
	_ = os.WriteFile(p, []byte(hdr+goodRow), 0o644)
	pfxs, rows, err := ReadReviewedIPv6Admission(p)
	if err != nil || len(pfxs) != 1 || len(rows) != 1 {
		t.Fatalf("expected 1 valid /48, got pfxs=%v err=%v", pfxs, err)
	}
	// /32 must be rejected.
	badRow := "2001:470::/32\tAS6939\tUS\tselected_origin_ASN\t2026-01-01\thttps://rdap.db.ripe.net/ip/2001:470::/32\thttps://example.com/geofeed.csv\n"
	_ = os.WriteFile(p, []byte(hdr+badRow), 0o644)
	if _, _, err := ReadReviewedIPv6Admission(p); err == nil {
		t.Fatal("expected /32 to be rejected")
	}
}

func TestReadRoutingFixturesAndMatrix(t *testing.T) {
	dir := t.TempDir()
	dat := filepath.Join(dir, "geoip_RU.dat")
	ruSRS := filepath.Join(dir, "ru.json")
	privSRS := filepath.Join(dir, "priv.json")
	fix := filepath.Join(dir, "fixtures.tsv")
	tg := filepath.Join(dir, "tg.txt")
	_ = os.WriteFile(tg, []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"), 0o644)
	writeTestDAT(t, dat, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
	_ = os.WriteFile(ruSRS, []byte(`{"version":1,"rules":[{"ip_cidr":["77.88.8.0/24","2a02:6b8::/32"]}]}`), 0o644)
	_ = os.WriteFile(privSRS, []byte(`{"version":1,"rules":[{"ip_cidr":["10.0.0.0/8"]}]}`), 0o644)
	_ = os.WriteFile(fix, []byte(strings.Join(routingFixtureHeader, "\t")+"\n"+
		"yandex\t77.88.8.8\tDIRECT\tOFFICIAL_SERVICE_IP\thttps://yandex.ru\t2026-01-01\t2027-01-01\n"+
		"telegram\t149.154.167.50\tPROXY\tTELEGRAM_POLICY_EXCLUSION\thttps://core.telegram.org/resources/cidr.txt\t2026-01-01\t2027-01-01\n"), 0o644)
	if _, err := ReadRoutingFixtures(fix, tg, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatalf("ReadRoutingFixtures: %v", err)
	}
	var out bytes.Buffer
	if err := ValidateRoutingMatrix(dat, ruSRS, privSRS, "", fix, tg, "", &out); err != nil {
		t.Fatalf("ValidateRoutingMatrix: %v", err)
	}
	if !strings.Contains(out.String(), "Routing fixtures: PASS (2 addresses)") {
		t.Fatalf("unexpected matrix output: %s", out.String())
	}
}

func TestReleaseGateRejectsUnprotectedSubnetLeakAndDuplicateMarker(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeData := func(name, content string) string {
		p := filepath.Join(dataDir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Build minimal valid inputs
	datPath := filepath.Join(dir, "geoip_RU.dat")
	writeTestDAT(t, datPath, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "198.51.100.0/24", "2a02:6b8::/32"})
	tgPath := write("tg.txt", "149.154.160.0/20\n2001:67c:4e8::/48\n")
	// 198.51.100.0/24 is in antifilter-subnet.lst and leaked into RU without being in CORE/BYOIP/LOCAL_CLOUD
	subnetPath := write("subnet.lst", "198.51.100.0/24\n")
	confirmedPath := writeData("v41-reviewed-rkn-ip-records.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n")
	var hardBuf strings.Builder
	hardBuf.WriteString("198.51.100.0/24 # sources=antifilter-subnet.lst\n")
	for _, s := range staticTelegramHard {
		hardBuf.WriteString(s + " # sources=runetfreedom-static-telegram\n")
	}
	hardPath := write("hard.txt", hardBuf.String())
	corePath := write("core.txt", "77.88.8.0/24\n")
	sharedPath := write("shared.txt", "")
	rirPath := write("rir.tsv", "country\tprefix\nRU\t77.88.8.0/24\n")
	regOrigPath := write("reg_orig.txt", "")
	regAdmPath := writeData("v41-regional-admission-exclusions.tsv", "prefix\treason\n")
	v6AdmPath := writeData("v41-reviewed-ipv6-admission-exclusions.tsv", strings.Join(reviewedIPv6Header, "\t")+"\n")
	revOpPath := write("rev_op.txt", "")
	effPath := write("eff.txt", "")
	qualPath := write("quality.txt", "initial report\n")
	writeData("v41-reviewed-corporate-byoip.tsv", "prefix\tcompany\treview_after\n")
	writeData("geoip_RU_company_asns.tsv", "AS13238\tYandex\tExample Bank\thttps://example.com/core\nAS200350\tYandex\tExample Cloud\thttps://example.com/cloud\n")
	writeData("geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS13238\tCORE_CORPORATE\tYandex\tDedicated\nAS200350\tSHARED_INFRA\tYandex\tShared; LOCAL_CLOUD\n")
	writeData("v41-routing-fixtures.tsv", strings.Join(routingFixtureHeader, "\t")+"\n")
	ovPath := writeData("v42-verified-service-overlay.tsv", "prefix\n")
	cdnPath := writeData("v41-reviewed-reachable-cdn.tsv", "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n")
	normPath := write("manifest.json", `{"schema_version":"v42-core-v2","source_profile":"core-v42"}`)

	mustSHA := func(p string) string {
		s, err := replay.SHA256FileHex(p)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	normSHA := mustSHA(normPath)
	manPath := write("overlay.json", `{
		"schema": 2,
		"source_profile": "v42-authoritative-core", "pipeline_contract": "v42-core-v2",
		"core_blocks": true,
		"normalized_manifest_sha256": "`+normSHA+`", "review_as_of": "2026-12-19",
		"reviewed_reachable_cdn": {"records": []},
		"output_sha256": "`+mustSHA(datPath)+`",
		"telegram_official": {"input_sha256": "`+mustSHA(tgPath)+`"},
		"regional_admission_exclusions": {"role": "`+DirectAdmissionRole+`", "records": []},
		"reviewed_ipv6_admission_exclusions": {"role": "`+DirectAdmissionRole+`", "records": []},
		"input_sha256": {
			"blocked_exclusions": "`+mustSHA(hardPath)+`",
			"corporate_core_prefixes": "`+mustSHA(corePath)+`",
			"shared_infrastructure_prefixes": "`+mustSHA(sharedPath)+`",
			"regional_rir_inventory": "`+mustSHA(rirPath)+`",
			"regional_origin_prefixes": "`+mustSHA(regOrigPath)+`",
			"regional_admission_exclusions": "`+mustSHA(regAdmPath)+`",
			"reviewed_ipv6_admission_exclusions": "`+mustSHA(v6AdmPath)+`",
			"reviewed_reachable_cdn": "`+mustSHA(cdnPath)+`",
			"reviewed_operator_prefixes": "`+mustSHA(revOpPath)+`",
			"reviewed_corporate_byoip": "`+mustSHA(filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"))+`",
			"corporate_asn_policy": "`+mustSHA(filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"))+`",
			"routing_fixtures": "`+mustSHA(filepath.Join(dataDir, "v41-routing-fixtures.tsv"))+`",
			"verified_service_overlay": "`+mustSHA(ovPath)+`"
		}
	}`)

	mandatory, admission, maskErr := ReadASNResearchMasks(manPath, mustSHA(datPath), hardPath, tgPath, regAdmPath, v6AdmPath)
	subnet, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	if maskErr != nil || mandatory.IsEmpty() || !mandatory.Intersect(subnet).IsEmpty() || !admission.IsEmpty() {
		t.Fatalf("unexpected research masks: %v", maskErr)
	}
	original, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.Replace(string(original), `"blocked_exclusions"`, `"blocked_exact_and_legacy"`, 1)
	if err := os.WriteFile(manPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadASNResearchMasks(manPath, mustSHA(datPath), hardPath, tgPath, regAdmPath, v6AdmPath); err != nil {
		t.Fatalf("historical key rejected: %v", err)
	}
	conflict := strings.Replace(legacy, `"blocked_exact_and_legacy":`, `"blocked_exclusions": "invalid", "blocked_exact_and_legacy":`, 1)
	if err := os.WriteFile(manPath, []byte(conflict), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadASNResearchMasks(manPath, mustSHA(datPath), hardPath, tgPath, regAdmPath, v6AdmPath); err == nil {
		t.Fatal("invalid canonical key accepted via legacy fallback")
	}
	if err := os.WriteFile(manPath, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadASNResearchMasks(manPath, "wrong-digest", hardPath, tgPath, regAdmPath, v6AdmPath); err == nil {
		t.Fatal("unbound data manifest accepted")
	}

	opts := ReleaseGateOptions{
		NormalizedDir:                dir,
		GeoIPPath:                    datPath,
		ManifestPath:                 manPath,
		QualityPath:                  qualPath,
		HardPath:                     hardPath,
		TelegramFeedPath:             tgPath,
		CurrentSubnetFeedPath:        subnetPath,
		ConfirmedIPRecordsPath:       confirmedPath,
		RegionalAdmissionPath:        regAdmPath,
		ReviewedIPv6AdmissionPath:    v6AdmPath,
		ReviewedOperatorPrefixesPath: revOpPath,
		EffectiveBlockedPath:         effPath,
		CorePath:                     corePath,
		SharedPath:                   sharedPath,
		RegionalOriginPrefixesPath:   regOrigPath,
		RIRPath:                      rirPath,
		VerifiedServiceOverlayPath:   ovPath,
		DataDir:                      dataDir,
	}
	err := ValidateReleaseGate(opts, nil)
	if err == nil || !strings.Contains(err.Error(), "unprotected hard-block leak") {
		t.Fatalf("expected unprotected hard-block leak error, got: %v", err)
	}

	// The same append operation used after guard verification must reject duplicates.
	if err := appendReleaseGateReport(qualPath, "\n"+ReleaseGateReportMarker+"\nStatus: PASS\n", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := appendReleaseGateReport(qualPath, "\n"+ReleaseGateReportMarker+"\nStatus: PASS\n", false, nil); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate marker rejection, got: %v", err)
	}
}

func TestBaseCompanyManifestLiteralTSV(t *testing.T) {
	var lines []string
	lines = append(lines, strings.Join(baseCompanyHeader, "\t"))
	for i := 0; i < 19; i++ {
		asn := baseRequiredASNs[i%len(baseRequiredASNs)]
		group := baseRequiredGroups[i%len(baseRequiredGroups)]
		lines = append(lines, strings.Join([]string{asn, group, `LLC "Example"`, `"literal note"`, "yes", "RU", "1", "0", "yes", "no"}, "\t"))
	}
	valid := strings.Join(lines, "\r\n") + "\r\n\r\n"
	if count, err := validateBaseCompanyRows([]byte(valid)); err != nil || count != 19 {
		t.Fatalf("literal TSV: count=%d err=%v", count, err)
	}
	for _, bad := range []string{
		strings.Replace(valid, "ASN\t", "WRONG\t", 1),
		strings.Join(lines[:19], "\n"),
		strings.ReplaceAll(valid, "AS207304", "AS64512"),
		strings.Replace(valid, "AS208795", "AS208398", 1),
		strings.ReplaceAll(valid, "Selectel", "Unknown"),
	} {
		if _, err := validateBaseCompanyRows([]byte(bad)); err == nil {
			t.Fatal("invalid company manifest accepted")
		}
	}
}

func TestCompanyExactOriginPartition(t *testing.T) {
	core := netip.MustParsePrefix("192.0.2.0/24")
	shared := netip.MustParsePrefix("192.0.2.128/25")
	v6 := netip.MustParsePrefix("2001:db8::/48")
	all := []netip.Prefix{core, shared, v6}
	if !companyPrefixPartition(all, []netip.Prefix{core}, []netip.Prefix{shared, v6}) {
		t.Fatal("nested but distinct origin records must remain valid")
	}
	if companyPrefixPartition(all, []netip.Prefix{core, shared}, []netip.Prefix{shared, v6}) || companyPrefixPartition(all, []netip.Prefix{core}, []netip.Prefix{v6}) || companyPrefixPartition(all[:1], []netip.Prefix{core}, []netip.Prefix{shared}) {
		t.Fatal("accepted duplicate class, missing record or unexpected record")
	}
}

func TestDirectAdmissionRoleContract(t *testing.T) {
	if DirectAdmissionRole != "exact-foreign-admission-review" {
		t.Fatal("foreign admission manifest role differs from the pinned producer contract")
	}
}

func TestReviewedHardEvidenceLabel(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	reviewed := write("reviewed.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n192.0.2.7/32\tDIRECT_IP_OR_SUBNET\t2026-12-15\thttps://example.com/record\n2001:db8::7/128\tDIRECT_IP_OR_SUBNET\t2026-12-15\thttps://example.com/record\n")
	subnet := write("subnet.lst", "198.51.100.0/24\n")
	var hard strings.Builder
	hard.WriteString("192.0.2.7/32 # sources=reviewed-rkn-ip-record\n2001:db8::7/128 # sources=reviewed-rkn-ip-record\n198.51.100.0/24 # sources=antifilter-subnet.lst\n")
	for _, p := range staticTelegramHard {
		hard.WriteString(p + " # sources=runetfreedom-static-telegram\n")
	}
	_, byPrefix, err := readHardSources(write("hard.txt", hard.String()))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHardEvidence(byPrefix, subnet, reviewed); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"reviewed-rkn-ip-records", "antifilter-ip.lst", "antifilter-ipresolve.lst"} {
		if _, _, err := readHardSources(write("bad.txt", strings.ReplaceAll(hard.String(), "reviewed-rkn-ip-record", tag))); err == nil {
			t.Fatalf("accepted unknown or non-IP evidence %s", tag)
		}
	}
	_, byPrefix, err = readHardSources(write("wrong.txt", strings.ReplaceAll(hard.String(), "reviewed-rkn-ip-record", "antifilter-subnet.lst")))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHardEvidence(byPrefix, subnet, reviewed); err == nil {
		t.Fatal("accepted false provenance")
	}
}

func TestLocalCloudPolicyContract(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("geoip_RU_company_asns.tsv", "AS64512\tCloud\tCloud Co\thttps://example.com/a\nAS64513\tOther\tOther Co\thttps://example.com/b\nAS64514\tCore\tCore Co\thttps://example.com/c\n")
	policyPath := write("geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tSHARED_INFRA\tCloud\tShared; LOCAL_CLOUD\nAS64513\tSHARED_INFRA\tOther\tNot LOCAL_CLOUD\nAS64514\tCORE_CORPORATE\tCore\tLOCAL_CLOUD\n")
	origins := write("origins.txt", "192.0.2.0/25 # origins=AS64512,AS64513\n198.51.100.0/24 # AS64513\n203.0.113.0/24 # AS64514\n2001:db8::/48 # (AS64512)\n")
	space, err := readLocalCloudPrefixes(policyPath, origins)
	if err != nil || space.V4.Count() != "128" || space.V6.Count() != "1208925819614629174706176" {
		t.Fatalf("unexpected LOCAL_CLOUD coverage: %v, %v", space, err)
	}
	origins = write("origins.txt", "192.0.2.0/25 # no origin\n")
	if _, err := readLocalCloudPrefixes(policyPath, origins); err == nil {
		t.Fatal("missing origin provenance accepted")
	}
}

func TestPublicationBoundsCIDRCounts(t *testing.T) {
	dir := t.TempDir()
	ref, cand := filepath.Join(dir, "ref.dat"), filepath.Join(dir, "candidate.dat")
	prefixes := []string{"2001:db8::/32", "77.88.8.0/24"}
	for i := 0; i < 400; i++ {
		prefixes = append(prefixes, fmt.Sprintf("2001:db9:%x::/48", i*2))
	}
	private := []string{"10.0.0.0/8"}
	writeTestDAT(t, ref, private, prefixes)
	// Keep the large /32 and remove 40% of the isolated /48s.
	writeTestDAT(t, cand, private, prefixes[:242])
	rep, err := ValidatePublicationBounds(cand, ref, "", true, nil)
	if err == nil || !rep.NeedsReview {
		t.Fatalf("expected CIDR review failure, got %+v, %v", rep, err)
	}
	d := rep.Delta["6"]
	if d.CIDRsBefore != 401 || d.CIDRsAfter != 241 || d.CIDRsDelta != -160 || d.CIDRsLimit != 60 {
		t.Fatalf("unexpected IPv6 CIDR delta: %+v", d)
	}
	if d.Removed == "" {
		t.Fatal("missing address delta")
	}
	// The address removal is below the address limit.
	removed, ok := new(big.Int).SetString(d.Removed.String(), 10)
	limit, valid := new(big.Int).SetString(d.Limit.String(), 10)
	if !ok || !valid || removed.Cmp(limit) > 0 {
		t.Fatalf("expected address delta within limit: %+v", d)
	}
	if reviewed, err := ValidatePublicationBounds(cand, ref, rep.CandidateSHA256, true, nil); err != nil || !reviewed.NeedsReview {
		t.Fatalf("exact SHA override failed: %+v, %v", reviewed, err)
	}
	if _, err := ValidatePublicationBounds(cand, ref, "wrong", true, nil); err == nil {
		t.Fatal("stale SHA accepted")
	}
	if _, err := ValidatePublicationBounds(cand, ref, "", false, nil); err != nil {
		t.Fatalf("disabled enforcement failed: %v", err)
	}
	writeTestDAT(t, cand, private, prefixes[:372])
	if normal, err := ValidatePublicationBounds(cand, ref, "", true, nil); err != nil || normal.NeedsReview {
		t.Fatalf("within-threshold change failed: %+v, %v", normal, err)
	}
}

func TestPublicationBoundsIPv4CIDRCounts(t *testing.T) {
	dir := t.TempDir()
	ref, cand := filepath.Join(dir, "ref.dat"), filepath.Join(dir, "candidate.dat")
	prefixes := []string{"11.0.0.0/8", "13.0.0.0/8", "14.0.0.0/8", "2001:db8::/32"}
	for i := 0; i < 1000; i++ {
		prefixes = append(prefixes, fmt.Sprintf("12.%d.%d.0/24", i/128, (i%128)*2))
	}
	private := []string{"10.0.0.0/8"}
	writeTestDAT(t, ref, private, prefixes)
	writeTestDAT(t, cand, private, prefixes[:604])
	rep, err := ValidatePublicationBounds(cand, ref, "", true, nil)
	if err == nil || rep == nil || !rep.NeedsReview {
		t.Fatalf("expected IPv4 CIDR review, got %+v, %v", rep, err)
	}
	d := rep.Delta["4"]
	if d.CIDRsBefore != 1003 || d.CIDRsAfter != 603 || d.CIDRsDelta != -400 || d.CIDRsLimit != 250 {
		t.Fatalf("unexpected IPv4 CIDR delta: %+v", d)
	}
	removed, ok := new(big.Int).SetString(d.Removed.String(), 10)
	limit, valid := new(big.Int).SetString(d.Limit.String(), 10)
	if !ok || !valid || removed.Cmp(limit) > 0 {
		t.Fatalf("expected address delta within limit: %+v", d)
	}
}
