package sourcehealth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWriteBindingBindAndCheck(t *testing.T) {
	ref := strings.Repeat("a", 40)
	report := json.RawMessage(`{"contract":"F-043-v2","publication_allowed":true,"integrity_status":"PASS","routing_critical_status":"PASS","advisory_status":"DEGRADED","degraded_sources":[{"source":"antifilter-ip.lst","family":4,"reasons":["EXCESSIVE_LOSS"]}],"predecessor_release_sha":"` + ref + `"}`)

	manifestPath := filepath.Join(t.TempDir(), "policy.json")
	unbound := map[string]json.RawMessage{
		"output_sha256": json.RawMessage(`"` + strings.Repeat("b", 64) + `"`),
	}
	if err := writeBinding(manifestPath, "bind", ref, unbound, report); err != nil {
		t.Fatalf("positive bind failed: %v", err)
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read bound manifest: %v", err)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("bound manifest must end with newline")
	}

	var bound map[string]json.RawMessage
	if err := json.Unmarshal(raw, &bound); err != nil {
		t.Fatalf("unmarshal bound manifest: %v", err)
	}
	if string(bound["predecessor_release_sha"]) != `"`+ref+`"` {
		t.Fatalf("unexpected predecessor_release_sha: %s", bound["predecessor_release_sha"])
	}
	if !json.Valid(bound["source_health"]) {
		t.Fatalf("missing or invalid source_health in bound manifest")
	}

	// Negative bind: already finalized documents must be rejected.
	for _, tc := range []struct {
		name string
		doc  map[string]json.RawMessage
	}{
		{"has source_health", map[string]json.RawMessage{"source_health": report}},
		{"has predecessor_release_sha", map[string]json.RawMessage{"predecessor_release_sha": json.RawMessage(`"` + ref + `"`)}},
	} {
		t.Run("reject_rebind/"+tc.name, func(t *testing.T) {
			err := writeBinding(manifestPath, "bind", ref, tc.doc, report)
			if err == nil || !strings.Contains(err.Error(), "already finalized") {
				t.Fatalf("expected already finalized error, got %v", err)
			}
		})
	}

	// Positive check on the freshly bound document.
	if err := writeBinding(manifestPath, "check", ref, bound, report); err != nil {
		t.Fatalf("positive check failed: %v", err)
	}

	// Negative check (T17/T28/T30 tamper matrix).
	cloneDoc := func(src map[string]json.RawMessage) map[string]json.RawMessage {
		dst := make(map[string]json.RawMessage, len(src))
		for k, v := range src {
			dst[k] = slices.Clone(v)
		}
		return dst
	}
	withReport := func(mut func(map[string]any)) map[string]json.RawMessage {
		var r map[string]any
		if err := json.Unmarshal(report, &r); err != nil {
			t.Fatal(err)
		}
		mut(r)
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		d := cloneDoc(bound)
		d["source_health"] = b
		return d
	}
	missingSH := cloneDoc(bound)
	delete(missingSH, "source_health")
	wrongPred := cloneDoc(bound)
	wrongPred["predecessor_release_sha"] = json.RawMessage(`"` + strings.Repeat("0", 40) + `"`)

	for _, tc := range []struct {
		name string
		doc  map[string]json.RawMessage
	}{
		{"missing source_health", missingSH},
		{"mismatched predecessor_release_sha", wrongPred},
		{"tampered degraded_sources", withReport(func(r map[string]any) { r["degraded_sources"] = []any{} })},
		{"publication_allowed wrong type", withReport(func(r map[string]any) { r["publication_allowed"] = 1 })},
		{"tampered advisory_status", withReport(func(r map[string]any) { r["advisory_status"] = "PASS" })},
	} {
		t.Run("reject_check/"+tc.name, func(t *testing.T) {
			err := writeBinding(manifestPath, "check", ref, tc.doc, report)
			var be *boundError
			if !errors.As(err, &be) || be.Code != "SOURCE_HEALTH_MISMATCH" || be.Source != "policy" {
				t.Fatalf("expected SOURCE_HEALTH_MISMATCH/policy, got %v", err)
			}
		})
	}
}

func TestHealthyTag(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	passPath := write("pass.json", `{"source_health":{"advisory_status":"PASS"}}`)
	tag, err := HealthyTag(passPath)
	if err != nil || tag != "" {
		t.Fatalf("PASS expected empty tag and nil err, got %q, %v", tag, err)
	}

	degradedPath := write("degraded.json", `{"source_health":{"advisory_status":"DEGRADED","advisory_baselines":{"antifilter-ip.lst":{"last_healthy_snapshot":"geoip-v41-snapshot-48969993891.1"}}}}`)
	tag, err = HealthyTag(degradedPath)
	if err != nil || tag != "geoip-v41-snapshot-48969993891.1" {
		t.Fatalf("DEGRADED expected baseline tag, got %q, %v", tag, err)
	}

	missingTagPath := write("degraded-empty.json", `{"source_health":{"advisory_status":"DEGRADED","advisory_baselines":{"antifilter-ip.lst":{}}}}`)
	if _, err := HealthyTag(missingTagPath); err == nil {
		t.Fatalf("expected error for degraded policy with missing last_healthy_snapshot")
	}

	if _, err := HealthyTag(filepath.Join(dir, "absent.json")); err == nil {
		t.Fatalf("expected error for missing manifest file")
	}

	invalidPath := write("invalid.json", `{not-json`)
	if _, err := HealthyTag(invalidPath); err == nil {
		t.Fatalf("expected error for invalid JSON manifest")
	}
}

func TestWriteFailureEnvelope(t *testing.T) {
	var buf bytes.Buffer
	WriteFailure(&buf, failure("SOURCE_HEALTH_MISMATCH", "policy"))
	var got struct {
		SourceHealth map[string]any `json:"source_health"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal failure envelope: %v", err)
	}
	sh := got.SourceHealth
	if sh["contract"] != "F-043-v2" || sh["publication_allowed"] != false || sh["semantic_status"] != "FAIL" ||
		sh["needs_review"] != true || sh["required"] != true ||
		sh["reason_code"] != "SOURCE_HEALTH_MISMATCH" || sh["source"] != "policy" {
		t.Fatalf("unexpected bound failure envelope: %+v", sh)
	}

	buf.Reset()
	WriteFailure(&buf, errors.New("raw sensitive detail"))
	if strings.Contains(buf.String(), "sensitive") {
		t.Fatalf("generic error leaked raw text: %s", buf.String())
	}
	got.SourceHealth = nil
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal generic failure envelope: %v", err)
	}
	if got.SourceHealth["reason_code"] != "MANDATORY_SOURCE_INVALID" || got.SourceHealth["source"] != "input" {
		t.Fatalf("unexpected generic failure envelope: %+v", got.SourceHealth)
	}
}

func TestCompareOriginsReplacedVsChanged(t *testing.T) {
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	v6 := netip.MustParsePrefix("2001:db8::/32")

	// Non-disjoint ASN addition: changed=1, replaced=0, needs_review=false.
	oldAdd := originRecords{v4: {64496}, v6: {64500}}
	newAdd := originRecords{v4: {64496, 64497}, v6: {64500, 64501}}
	rows, err := compareOrigins(oldAdd, newAdd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 origin rows, got %d", len(rows))
	}
	for _, raw := range rows {
		row := raw.(map[string]any)
		if row["changed_records"] != 1 || row["replaced_records"] != 0 || row["needs_review"] != false {
			t.Fatalf("unexpected non-disjoint row: %+v", row)
		}
	}

	// Disjoint ASN replacement: replaced=1, needs_review=true, ORIGIN_LABEL_REPLACED.
	newRep := originRecords{v4: {64499}, v6: {64509}}
	rows, err = compareOrigins(oldAdd, newRep, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range rows {
		row := raw.(map[string]any)
		reasons, _ := row["reasons"].([]string)
		if row["replaced_records"] != 1 || row["needs_review"] != true || !slices.Equal(reasons, []string{"ORIGIN_LABEL_REPLACED"}) {
			t.Fatalf("unexpected replacement row: %+v", row)
		}
	}
}

func TestCompareOriginsAdmission(t *testing.T) {
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	v6 := netip.MustParsePrefix("2001:db8::/48")
	old := originRecords{v4: {13238}, v6: {13238}}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"geoip_RU_company_asns.tsv":          "ASN\tname\nAS200350\tcompany\n",
		"v42-verified-service-overlay.tsv":   "asn\tservice\nAS202614\tservice\n",
		"v41-reviewed-operator-prefixes.tsv": "country\tprefix\nRU\t192.0.2.128/25\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	context, err := loadOriginAdmission(dir, [][2]uint64{{64500, 64510}}, map[uint32]bool{16276: true}, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")})
	if err != nil {
		t.Fatal(err)
	}
	emptyDigest := fmt.Sprintf("%x", sha256.Sum256([]byte("A\nR\n")))
	for _, tc := range []struct {
		name string
		v4   []uint32
		v6   []uint32
		fail bool
	}{
		{"curated and regional", []uint32{200350}, []uint32{64500}, false},
		{"overlay and upper boundary", []uint32{202614}, []uint32{64510}, false},
		{"fallback and foreign", []uint32{999999}, []uint32{999999}, true},
		{"fallback and guard MOAS", []uint32{16276}, []uint32{16276, 64501}, true},
		{"fallback and outside range", []uint32{999999}, []uint32{64511}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := compareOrigins(old, originRecords{v4: tc.v4, v6: tc.v6}, context)
			if err != nil {
				t.Fatal(err)
			}
			for i, raw := range rows {
				row := raw.(map[string]any)
				failed := i == 1 && tc.fail
				reason, confirmed, unconfirmed := "ORIGIN_LABEL_REPLACED", 1, 0
				digest := emptyDigest
				if failed {
					reason, confirmed, unconfirmed = "ORIGIN_ADMISSION_LOST", 0, 1
					digest = fmt.Sprintf("%x", sha256.Sum256([]byte("A\n20010db8000000000000000000000000-20010db80000ffffffffffffffffffff\nR\n")))
				}
				if row["needs_review"] != failed || row["admissible_replaced_records"] != confirmed ||
					row["unconfirmed_replaced_records"] != unconfirmed || row["affected_intervals_digest"] != digest ||
					!slices.Equal(row["reasons"].([]string), []string{reason}) {
					t.Fatalf("unexpected admission row: %+v", row)
				}
				blocking := row["blocking_reasons"].([]string)
				warnings := row["warnings"].([]map[string]any)
				if failed && (!slices.Equal(blocking, []string{reason}) || len(warnings) != 0) ||
					!failed && (len(blocking) != 0 || len(warnings) != 1 || warnings[0]["records"] != 1 || warnings[0]["reason_code"] != reason) {
					t.Fatalf("unexpected reasons/warnings: %+v", row)
				}
			}
		})
	}
	// A partial fallback must not confirm the whole prefix. Adjacent affected
	// prefixes hash as one canonical interval, not as individual CIDRs.
	context, err = loadOriginAdmission(t.TempDir(), nil, nil, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/26")})
	if err != nil {
		t.Fatal(err)
	}
	a, b := netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25")
	rows, err := compareOrigins(originRecords{a: {1}, b: {1}}, originRecords{a: {2}, b: {2}}, context)
	if err != nil {
		t.Fatal(err)
	}
	row := rows[0].(map[string]any)
	want := fmt.Sprintf("%x", sha256.Sum256([]byte("A\n000000000000000000000000c0000200-000000000000000000000000c00002ff\nR\n")))
	if row["unconfirmed_replaced_records"] != 2 || row["affected_intervals_digest"] != want {
		t.Fatalf("unexpected partial fallback row: %+v", row)
	}
}

func TestVerifyPreviousReleaseDAT(t *testing.T) {
	dir := t.TempDir()
	manifest, dat, release := filepath.Join(dir, "policy.json"), filepath.Join(dir, "geoip.dat"), filepath.Join(dir, "release.json")
	policyBytes, datBytes := []byte("{}"), []byte("fixture DAT")
	for path, data := range map[string][]byte{
		manifest: policyBytes,
		dat:      datBytes,
		release: []byte(fmt.Sprintf(`{"assets":{"geoip_RU_v41_manifest.json":{"bytes":%d,"sha256":"%x"},"geoip_RU.dat":{"bytes":%d,"sha256":"%x"}}}`,
			len(policyBytes), sha256.Sum256(policyBytes), len(datBytes), sha256.Sum256(datBytes))),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := verifyPreviousRelease(manifest, release, dat); err != nil {
		t.Fatalf("valid predecessor rejected: %v", err)
	}
	if err := os.WriteFile(dat, []byte("fixture BAD"), 0o600); err != nil {
		t.Fatal(err)
	}
	var bound *boundError
	if err := verifyPreviousRelease(manifest, release, dat); !errors.As(err, &bound) || bound.Code != "INPUT_BINDING_MISMATCH" || bound.Source != "previous-dat" {
		t.Fatalf("tampered predecessor DAT was not rejected: %v", err)
	}
	if err := verifyPreviousRelease(manifest, release, filepath.Join(dir, "missing.dat")); err == nil {
		t.Fatal("missing predecessor DAT was not rejected")
	}
}

func TestPreviousLegacyManifestLoadsBesideCleanCandidate(t *testing.T) {
	dir := t.TempDir()
	previousManifest := filepath.Join(dir, "previous.json")
	candidateManifest := filepath.Join(dir, "candidate.json")
	previousProvenance := filepath.Join(dir, "previous.tsv")
	candidateProvenance := filepath.Join(dir, "candidate.tsv")
	previousDAT := filepath.Join(dir, "previous.dat")
	release := filepath.Join(dir, "release.json")
	for path, data := range map[string][]byte{
		previousProvenance:  []byte("legacy previous provenance\n"),
		candidateProvenance: []byte("candidate provenance\n"),
		previousDAT:         []byte("previous DAT"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	previousBytes := []byte(fmt.Sprintf(`{"output_sha256":%q,"input_provenance_sha256":%q,"source_profile":"v42-authoritative-core","core_blocks":true,"pipeline_contract":"v42-core-v2","reduced":true,"pre_overlay_sha256":%q,"normalized_manifest_sha256":%q,"input_sha256":{},"diagnostic_sources":{"hxehex-mobile-hosts":{"status":"RETIRED"}},"safety":{"legacy_v38_reclassification_preserves_approved_union":false,"ipsum_24_auto_carved":false},"blocked":{"ipsum_auto_carved":false,"ipsum_sha256":"legacy"}}`, strings.Repeat("a", 64), testManifestFileSHA(t, previousProvenance), strings.Repeat("b", 64), strings.Repeat("c", 64)))
	candidateBytes := []byte(fmt.Sprintf(`{"output_sha256":%q,"input_provenance_sha256":%q,"source_profile":"v42-authoritative-core","core_blocks":true,"pipeline_contract":"v42-core-v2","reduced":true,"pre_overlay_sha256":%q,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("d", 64), testManifestFileSHA(t, candidateProvenance), strings.Repeat("e", 64), strings.Repeat("f", 64)))
	if err := os.WriteFile(previousManifest, previousBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidateManifest, candidateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	prev, prevDoc, err := loadPolicy(previousManifest, previousProvenance)
	if err != nil {
		t.Fatalf("legacy previous policy rejected: %v", err)
	}
	candidate, _, err := loadPolicy(candidateManifest, candidateProvenance)
	if err != nil {
		t.Fatalf("clean candidate rejected: %v", err)
	}
	if !prev.CoreBlocks || prev.Pipeline != candidate.Pipeline || prev.OutputSHA != strings.Repeat("a", 64) {
		t.Fatalf("previous policy fields were not retained: %+v", prev)
	}
	if prevDoc["diagnostic_sources"] == nil || prevDoc["safety"] == nil || prevDoc["blocked"] == nil {
		t.Fatal("legacy previous manifest fields were not retained in comparison document")
	}
	if candidate.OutputSHA == prev.OutputSHA {
		t.Fatal("test candidate should represent a new release")
	}
	releaseBytes := []byte(fmt.Sprintf(`{"assets":{"geoip_RU_v41_manifest.json":{"bytes":%d,"sha256":"%x"},"geoip_RU.dat":{"bytes":%d,"sha256":"%x"}}}`, len(previousBytes), sha256.Sum256(previousBytes), len([]byte("previous DAT")), sha256.Sum256([]byte("previous DAT"))))
	if err := os.WriteFile(release, releaseBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyPreviousRelease(previousManifest, release, previousDAT); err != nil {
		t.Fatalf("legacy previous release binding rejected: %v", err)
	}
}

func testManifestFileSHA(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum)
}

func TestReviewedRecoveryPublicationBinding(t *testing.T) {
	ref := strings.Repeat("a", 40)
	recovery := map[string]any{
		"status":                  "REVIEWED_SEMANTIC_DRIFT",
		"review_digest":           strings.Repeat("b", 64),
		"predecessor_release_sha": ref,
		"input_provenance_sha256": strings.Repeat("c", 64),
		"candidate_sha256":        strings.Repeat("d", 64),
		"blocking_rows_digest":    strings.Repeat("e", 64),
		"blocking_sources":        []string{"selected-origin-labels"},
		"blocking_row_count":      1,
	}
	report := map[string]any{
		"contract":                "F-043-v2",
		"publication_allowed":     true,
		"integrity_status":        "PASS",
		"routing_critical_status": "REVIEWED_RECOVERY",
		"predecessor_release_sha": ref,
		"reviewed_recovery":       recovery,
	}
	encode := func() json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	doc := map[string]json.RawMessage{}
	if err := writeBinding(path, "bind", ref, doc, encode()); err != nil {
		t.Fatal(err)
	}
	var bound map[string]json.RawMessage
	if err := readJSON(path, &bound); err != nil {
		t.Fatal(err)
	}
	if err := writeBinding(path, "check", ref, bound, encode()); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"review_digest", "predecessor_release_sha", "input_provenance_sha256", "candidate_sha256", "blocking_rows_digest"} {
		t.Run(field, func(t *testing.T) {
			original := recovery[field]
			recovery[field] = strings.Repeat("0", len(original.(string)))
			defer func() { recovery[field] = original }()
			if err := writeBinding(path, "check", ref, bound, encode()); err == nil {
				t.Fatal("changed reviewed identity accepted")
			}
		})
	}
	delete(report, "reviewed_recovery")
	report["routing_critical_status"] = "PASS"
	if err := writeBinding(path, "check", ref, bound, encode()); err == nil {
		t.Fatal("missing reviewed recovery accepted")
	}
}

func TestCoreHealthInventory(t *testing.T) {
	input := Snapshot{Upstream: "/upstream", Registry: "/registry", Block: "/block", IPverse: "/ipverse"}
	spec, core := snapshotSpec(input)
	for _, name := range []string{telegramSource, "antifilter-subnet.lst", "as-ip-blocks.tar.gz", "delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest", "delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv"} {
		if core[name] == "" {
			t.Fatalf("missing Core required source: %s", name)
		}
	}
	if len(core) != 10 {
		t.Fatalf("unexpected Core source count: %d (%v)", len(core), core)
	}
	for _, name := range []string{"third-party.dat", "antifilter-ip.lst"} {
		if core[name] != "" {
			t.Fatalf("unexpected retired source: %s", name)
		}
	}
	dat := spec["dat"].([]map[string]any)
	block := spec["block"].([]map[string]any)
	if len(dat) != 0 || len(block) != 1 || block[0]["name"] != "antifilter-subnet.lst" {
		t.Fatalf("unexpected inventory: %v", spec)
	}
	if err := verifyPins(); err != nil {
		t.Fatal(err)
	}
}
