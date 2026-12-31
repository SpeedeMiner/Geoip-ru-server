package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type prePublishFixture struct {
	opts     PrePublishOptions
	manifest map[string]any
	inputs   map[string]string
	write    func(string, string) string
}

func fixtureSHA(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (f *prePublishFixture) saveManifest(t *testing.T) {
	t.Helper()
	hashes := map[string]string{}
	for key, path := range f.inputs {
		hashes[key] = fixtureSHA(t, path)
	}
	f.manifest["input_sha256"] = hashes
	f.manifest["output_sha256"] = fixtureSHA(t, f.opts.Overlay.GeoIPPath)
	f.manifest["telegram_official"] = map[string]any{"cidrs": 2, "input_sha256": fixtureSHA(t, f.opts.Overlay.TelegramFeedPath)}
	raw, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.opts.Overlay.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newPrePublishFixture(t *testing.T) *prePublishFixture {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dat := filepath.Join(dir, "geoip_RU.dat")
	writeTestDAT(t, dat, []string{"10.0.0.0/8"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
	tg := write("telegram.txt", "149.154.160.0/20\n2001:67c:4e8::/48\n")
	core := write("core.txt", "77.88.8.0/24\n")
	shared := write("shared.txt", "")
	var hardText strings.Builder
	for _, p := range staticTelegramHard {
		hardText.WriteString(p + " # sources=runetfreedom-static-telegram\n")
	}
	hard := write("hard.txt", hardText.String())
	effective := write("effective.txt", "")
	reg := write("regional.tsv", "prefix\treason\n")
	v6 := write("ipv6.tsv", strings.Join(reviewedIPv6Header, "\t")+"\n")
	orig := write("origins.txt", "")
	rir := write("rir.tsv", "country\tprefix\nRU\t77.88.8.0/24\nBY\t1.0.0.0/24\nKZ\t2.0.0.0/24\n")
	operators := write("operators.tsv", "")
	normalized := filepath.Join(dir, "normalized")
	if err := os.Mkdir(normalized, 0o755); err != nil {
		t.Fatal(err)
	}
	normMan := filepath.Join(normalized, "manifest.json")
	if err := os.WriteFile(normMan, []byte(`{"schema_version":"v42-core-v2","source_profile":"core-v42"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	quality := write("quality.txt", strings.Join(overlayQualityMarkers, "\n")+"\n")
	manifestPath := write("manifest.json", "{}")
	byoip := write("v41-reviewed-corporate-byoip.tsv", "prefix\tcompany\treview_after\n")
	policy := write("geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS13238\tCORE_CORPORATE\tYandex\tDedicated\nAS200350\tSHARED_INFRA\tYandex\tShared; LOCAL_CLOUD\n")
	write("geoip_RU_company_asns.tsv", "AS13238\tYandex\tCore\thttps://example.com/core\nAS200350\tYandex\tCloud\thttps://example.com/cloud\n")
	fixtures := write("v41-routing-fixtures.tsv", strings.Join(routingFixtureHeader, "\t")+"\n")
	cdn := write("v41-reviewed-reachable-cdn.tsv", "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n")
	service := write("v42-verified-service-overlay.tsv", "prefix\n")
	subnet := write("subnet.txt", "")
	confirmed := write("confirmed.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n")
	empty := write("empty.txt", "")
	o := OverlayOptions{
		NormalizedDir: normalized, GeoIPPath: dat, TelegramFeedPath: tg,
		BlockedUnionPath: hard, BlockedExactPath: hard, BlockedResolvedPath: empty,
		CompanyAllPath: core, CompanyCorePath: core, CompanySharedPath: shared,
		RegionalOriginPrefixesPath: orig, RegionalAdmissionPath: reg,
		ReviewedIPv6AdmissionPath: v6, ReviewedOperatorPrefixesPath: operators,
		EffectiveBlockedPath: effective, ManifestPath: manifestPath, QualityPath: quality,
		RIRPath: rir, VerifiedServiceOverlayPath: service, DataDir: dir,
	}
	r := ReleaseGateOptions{
		NormalizedDir: normalized, GeoIPPath: dat, ManifestPath: manifestPath, QualityPath: quality,
		HardPath: hard, TelegramFeedPath: tg, CurrentSubnetFeedPath: subnet, ConfirmedIPRecordsPath: confirmed,
		RegionalAdmissionPath: reg, ReviewedIPv6AdmissionPath: v6, ReviewedOperatorPrefixesPath: operators,
		EffectiveBlockedPath: effective, CorePath: core, SharedPath: shared,
		RegionalOriginPrefixesPath: orig, RIRPath: rir, VerifiedServiceOverlayPath: service, DataDir: dir,
	}
	safety := map[string]bool{}
	for key, value := range requiredSafetyFlags {
		safety[key] = value
	}
	safety["legacy_v38_reclassification_preserves_approved_union"] = false
	f := &prePublishFixture{
		opts:  PrePublishOptions{Overlay: o, ReleaseGate: r, ReferencePath: dat},
		write: write,
		manifest: map[string]any{
			"schema": 2, "source_profile": "v42-authoritative-core", "pipeline_contract": "v42-core-v2",
			"core_blocks":                true,
			"normalized_manifest_sha256": fixtureSHA(t, normMan), "review_as_of": "2026-12-19",
			"safety": safety, "blocked": map[string]any{"ipsum_auto_carved": false},
			"regional_admission_exclusions": map[string]any{"role": DirectAdmissionRole, "records": []any{}},
			ReviewedIPv6RecordKey:           map[string]any{"role": DirectAdmissionRole, "records": []any{}},
			"reviewed_reachable_cdn":        map[string]any{"records": []any{}},
		},
		inputs: map[string]string{
			"corporate_company_asn_origin_prefixes": core, "corporate_core_prefixes": core,
			"shared_infrastructure_prefixes": shared, "blocked_exact_and_legacy": hard,
			"blocked_resolver_only": empty, "regional_origin_prefixes": orig,
			"regional_admission_exclusions": reg, ReviewedIPv6RecordKey: v6,
			"reviewed_operator_prefixes": operators, "reviewed_corporate_byoip": byoip,
			"corporate_asn_policy": policy, "routing_fixtures": fixtures,
			"reviewed_reachable_cdn": cdn, "verified_service_overlay": service,
			"regional_rir_inventory": rir,
		},
	}
	f.saveManifest(t)
	return f
}

// The independent replay is covered by its own tests and the workflow. This
// fixture isolates the surrounding validators from the external replay inputs.
func fixtureGuard(string, string, string, string, string, string, *PrePublishContext) error {
	return nil
}

func TestPrePublishSectionAndIdempotence(t *testing.T) {
	f := newPrePublishFixture(t)
	ctx, err := LoadPrePublishContext(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	var section string
	if err := validateReleaseGate(ctx, f.opts.ReleaseGate, nil, fixtureGuard, func(s string) error {
		section = s
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(f.opts.Overlay.QualityPath)
	if err != nil {
		t.Fatal(err)
	}
	expected = append([]byte(strings.TrimRight(string(expected), "\n")+"\n"), []byte(section)...)
	var out bytes.Buffer
	if err := runPrePublish(f.opts, &out, fixtureGuard); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.opts.Overlay.QualityPath)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatalf("quality output differs: %v\n%s", err, got)
	}
	if !strings.Contains(out.String(), "Telegram check: PASS (2 CIDRs)") || !strings.Contains(out.String(), `"status":"VALID"`) {
		t.Fatalf("missing check output: %s", out.String())
	}
	if err := runPrePublish(f.opts, nil, fixtureGuard); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	again, err := os.ReadFile(f.opts.Overlay.QualityPath)
	if err != nil || !bytes.Equal(got, again) || bytes.Count(again, []byte(ReleaseGateReportMarker)) != 1 {
		t.Fatalf("repeat changed report: %v", err)
	}
	withLaterSection := append(again, []byte("\nLater section\n")...)
	if err := os.WriteFile(f.opts.Overlay.QualityPath, withLaterSection, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runPrePublish(f.opts, nil, fixtureGuard); err != nil {
		t.Fatalf("repeat with later section: %v", err)
	}
	again, err = os.ReadFile(f.opts.Overlay.QualityPath)
	if err != nil || !bytes.Equal(withLaterSection, again) {
		t.Fatalf("repeat changed later section: %v", err)
	}
}

func TestPrePublishUsesLoadedSnapshots(t *testing.T) {
	f := newPrePublishFixture(t)
	ctx, err := LoadPrePublishContext(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	for path := range ctx.files {
		if path == "" || path == snapshotKey(f.opts.Overlay.QualityPath) {
			continue
		}
		if err := os.WriteFile(path, []byte("changed after snapshot"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateOverlay(ctx, f.opts.Overlay, nil); err != nil {
		t.Fatalf("overlay reread inputs: %v", err)
	}
	if err := validateReleaseGate(ctx, f.opts.ReleaseGate, nil, fixtureGuard, func(string) error { return nil }); err != nil {
		t.Fatalf("release gate reread inputs: %v", err)
	}
	if _, err := validateTelegram(ctx, f.opts.Overlay.GeoIPPath, f.opts.Overlay.TelegramFeedPath); err != nil {
		t.Fatalf("telegram reread inputs: %v", err)
	}
	if _, err := validatePublicationBounds(ctx, f.opts.Overlay.GeoIPPath, f.opts.ReferencePath, "", true, nil); err != nil {
		t.Fatalf("bounds reread inputs: %v", err)
	}
}

func TestPrePublishRejectsChangedQuality(t *testing.T) {
	f := newPrePublishFixture(t)
	ctx, err := LoadPrePublishContext(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	path := f.opts.Overlay.QualityPath
	if err := os.WriteFile(path, []byte("changed report\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	section := "\n" + ReleaseGateReportMarker + "\nStatus: PASS\n"
	if err := updateQualityReport(path, ctx.file(path), section, false, true); err == nil {
		t.Fatal("changed quality accepted")
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "changed report\n" {
		t.Fatalf("changed quality overwritten: %q, %v", raw, err)
	}
}

func TestPrePublishFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *prePublishFixture)
		want   string
	}{
		{"telegram", func(t *testing.T, f *prePublishFixture) {
			f.write("telegram.txt", "77.88.8.0/24\n2001:67c:4e8::/48\n")
			f.saveManifest(t)
		}, "telegram"},
		{"release-gate", func(t *testing.T, f *prePublishFixture) {
			f.write("hard.txt", "149.154.160.0/20 # sources=runetfreedom-static-telegram\n")
			f.saveManifest(t)
		}, "release-gate"},
		{"corrupt DAT", func(t *testing.T, f *prePublishFixture) {
			f.write("geoip_RU.dat", "broken protobuf")
		}, "truncated protobuf"},
		{"publication bounds", func(t *testing.T, f *prePublishFixture) {
			ref := filepath.Join(filepath.Dir(f.opts.ReferencePath), "reference.dat")
			writeTestDAT(t, ref, []string{"192.168.0.0/16"}, []string{"77.88.8.0/24", "2a02:6b8::/32"})
			f.opts.ReferencePath = ref
		}, "publication-bounds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrePublishFixture(t)
			tc.change(t, f)
			before, err := os.ReadFile(f.opts.Overlay.QualityPath)
			if err != nil {
				t.Fatal(err)
			}
			err = runPrePublish(f.opts, nil, fixtureGuard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q failure, got %v", tc.want, err)
			}
			after, err := os.ReadFile(f.opts.Overlay.QualityPath)
			if err != nil || !bytes.Equal(before, after) || bytes.Contains(after, []byte(ReleaseGateReportMarker)) {
				t.Fatalf("quality changed on failure: %v", err)
			}
		})
	}
}

func TestPrePublishProductionGuardCannotBeSkipped(t *testing.T) {
	f := newPrePublishFixture(t)
	before, _ := os.ReadFile(f.opts.Overlay.QualityPath)
	if err := RunPrePublish(f.opts, nil); err == nil {
		t.Fatal("missing global guard inputs accepted")
	}
	after, err := os.ReadFile(f.opts.Overlay.QualityPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("quality changed on failure: %v", err)
	}
}
