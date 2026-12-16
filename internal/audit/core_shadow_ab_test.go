package audit

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func mustSpace(t *testing.T, cidrs ...string) ipset.Space {
	t.Helper()
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	sp, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestCompareShadowPreOverlayZeroDiffAndRejections(t *testing.T) {
	priv := mustSpace(t, "10.0.0.0/8", "fc00::/7")
	selected := mustSpace(t, "5.188.0.0/16", "10.0.0.0/8", "2a02:6b8::/32", "fc00::/7")
	base := selected.Subtract(priv)
	pinned := policy.PreOverlaySHA256(priv, base)

	hist := map[string]ipset.Space{
		"P01": priv, "P02": {}, "P03": {}, "P04": selected, "P05": base, "P06": base,
	}
	shadowSame := map[string]ipset.Space{
		"P01": priv, "P02": {}, "P03": {}, "P04": selected, "P05": base, "P06": base,
	}

	comp, err := CompareShadowPreOverlay(hist, shadowSame, pinned)
	if err != nil || !comp.ZeroDiff || comp.Status != "ZERO_DIFF_PRE_OVERLAY" {
		t.Fatalf("expected ZERO_DIFF_PRE_OVERLAY, got %+v, err=%v", comp, err)
	}
	for _, key := range []string{"RU", "PRIVATE", "P01", "P02", "P03", "P04", "P05", "P06"} {
		d := comp.Deltas[key]
		if d.IPv4.AddedAddresses != "0" || d.IPv4.RemovedAddresses != "0" || d.IPv6.AddedAddresses != "0" || d.IPv6.RemovedAddresses != "0" {
			t.Fatalf("expected zero delta for %s, got %+v", key, d)
		}
	}

	// Reject pinned pre-overlay SHA-256 mismatch even when shadow == historical.
	_, err = CompareShadowPreOverlay(hist, shadowSame, strings.Repeat("0", 64))
	assertIntegrityCode2(t, err)

	// Reject equal-size shifted PRIVATE intervals (net == 0, but added > 0 and removed > 0).
	shiftedPriv := mustSpace(t, "11.0.0.0/8", "fd00::/7")
	shiftedBase := selected.Subtract(shiftedPriv)
	shadowShifted := map[string]ipset.Space{
		"P01": shiftedPriv, "P02": {}, "P03": {}, "P04": selected, "P05": shiftedBase, "P06": shiftedBase,
	}
	compShifted, err := CompareShadowPreOverlay(hist, shadowShifted, "")
	if err == nil {
		t.Fatal("expected mismatch for equal-size shifted PRIVATE intervals")
	}
	var ec *replay.ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 3 {
		t.Fatalf("expected ExitCodeError(3), got %v", err)
	}
	if compShifted.Deltas["PRIVATE"].IPv4.NetAddresses != "0" || compShifted.Deltas["PRIVATE"].IPv4.AddedAddresses == "0" || compShifted.Deltas["PRIVATE"].IPv4.RemovedAddresses == "0" {
		t.Fatalf("expected zero net with non-zero added/removed for shifted PRIVATE, got %+v", compShifted.Deltas["PRIVATE"])
	}
}

func TestPrepareIsolatedCoreRawExcludesAdvisory(t *testing.T) {
	inputsDir := t.TempDir()
	replayDir := t.TempDir()
	for name, body := range map[string]string{
		"loyalsoldier-private.dat":       "priv",
		"iana-ipv4-special-registry.csv": "v4csv",
		"iana-ipv6-special-registry.csv": "v6csv",
		"v2fly-geoip.dat":                "advisory-v2fly",
		"v2fly-geoip.dat.sha256sum":      "advisory-sum",
		"hydra-geoip.dat":                "advisory-hydra",
		"loyalsoldier-ru.dat":            "advisory-ru",
		"loyalsoldier-by.dat":            "advisory-by",
		"w1zardz-ru-ipv4.txt":            "advisory-w1z",
	} {
		if err := os.WriteFile(filepath.Join(inputsDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"geoip_RU_iana_non_global_prefixes.txt": "192.0.0.0/24\n",
		"geoip_RU_iana_global_exceptions.txt":   "192.0.0.9/32\n",
	} {
		if err := os.WriteFile(filepath.Join(replayDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dstDir := filepath.Join(t.TempDir(), "shadow-raw")
	identities, err := prepareIsolatedCoreRaw(inputsDir, replayDir, dstDir)
	if err != nil {
		t.Fatalf("prepareIsolatedCoreRaw failed: %v", err)
	}
	if len(identities) != 5 {
		t.Fatalf("expected 5 raw input identities, got %d", len(identities))
	}
	entries, err := os.ReadDir(dstDir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("expected exactly 3 files in isolated Core raw dir, got %d (%v)", len(entries), err)
	}
	for _, adv := range omittedDiscoveryFiles {
		if _, err := os.Lstat(filepath.Join(dstDir, adv)); !os.IsNotExist(err) {
			t.Fatalf("advisory file %s must not exist in isolated Core raw dir", adv)
		}
	}
}

func TestCompareShadowGuardsRequiresPositiveFixture(t *testing.T) {
	byoip := mustSpace(t, "192.0.2.0/26", "2001:db8::/122")
	deny := mustSpace(t, "192.0.2.64/26", "2001:db8::40/122")
	newEvidence := func() policy.CoreGuardEvidence {
		return policy.CoreGuardEvidence{
			Stages: map[string]ipset.Space{
				"P07": {}, "P08": {}, "P09": {}, "P10": deny,
				"P11": {}, "P12": byoip, "mandatory": {},
			},
			EligibleBYOIP: byoip,
			P11Status:     "APPLIED",
		}
	}
	hist, shadow := newEvidence(), newEvidence()
	report, err := compareShadowGuards(hist, shadow)
	if err != nil || report.Status != "ZERO_DIFF_GUARDS_DIAGNOSTIC_ONLY" {
		t.Fatalf("positive synthetic comparison: %+v, %v", report, err)
	}
	shadow.Stages["P10"] = mustSpace(t, "192.0.2.128/26", "2001:db8::80/122")
	report, err = compareShadowGuards(hist, shadow)
	if err == nil || report.Deltas["P10"].IPv4.NetAddresses != "0" ||
		report.Deltas["P10"].IPv4.AddedAddresses != "64" ||
		report.Deltas["P10"].IPv6.RemovedAddresses != "64" {
		t.Fatalf("same-size shifted mask must fail: %+v, %v", report, err)
	}
	hist, shadow = newEvidence(), newEvidence()
	shadow.Stages["P12"] = ipset.Space{}
	if _, err := compareShadowGuards(hist, shadow); err == nil {
		t.Fatal("missing protected BYOIP accepted")
	}
	hist, shadow = newEvidence(), newEvidence()
	hist.Stages["P10"], shadow.Stages["P10"] = ipset.Space{}, ipset.Space{}
	report, err = compareShadowGuards(hist, shadow)
	if err != nil || report.Status != "BLOCKED_NO_VERIFIED_POSITIVE_FIXTURE" {
		t.Fatalf("empty P10 must not qualify: %+v, %v", report, err)
	}
	hist, shadow = newEvidence(), newEvidence()
	hist.EligibleBYOIP, shadow.EligibleBYOIP = ipset.Space{}, ipset.Space{}
	report, err = compareShadowGuards(hist, shadow)
	if err != nil || report.Status != "BLOCKED_NO_VERIFIED_POSITIVE_FIXTURE" {
		t.Fatalf("empty BYOIP must not qualify: %+v, %v", report, err)
	}
	hist, shadow = newEvidence(), newEvidence()
	shadow.P11Status = "SKIPPED"
	if _, err := compareShadowGuards(hist, shadow); err == nil {
		t.Fatal("SKIPPED P11 equals applied baseline")
	}
	hist.P11Status = "SKIPPED"
	report, err = compareShadowGuards(hist, shadow)
	if err != nil || report.Status != "BLOCKED_GUARD_NOT_APPLIED" {
		t.Fatalf("both guards skipped must not qualify: %+v, %v", report, err)
	}
}

func TestPrepareCoreCompatInputsExcludesDiscovery(t *testing.T) {
	src := t.TempDir()
	for _, name := range []string{
		"geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz",
		"telegram-official-cidrs.txt", "delegated-afrinic-latest", "delegated-apnic-latest",
		"delegated-arin-extended-latest", "delegated-lacnic-latest", "delegated-ripencc-latest",
		"hydra-geoip.dat", "w1zardz-ru-ipv4.txt", "v2fly-geoip.dat",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(src, "ris"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "compat")
	if err := prepareCoreCompatInputs(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, name := range omittedDiscoveryFiles {
		if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Fatalf("Discovery input present: %s", name)
		}
	}
	body, err := os.ReadFile(filepath.Join(dst, "as-ip-blocks.tar.gz"))
	if err != nil || string(body) != "as-ip-blocks.tar.gz" {
		t.Fatalf("critical archive unavailable: %q, %v", body, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "antifilter-ipsum.lst")); !os.IsNotExist(err) {
		t.Fatalf("absent optional input should remain absent: %v", err)
	}
	if err := os.Remove(filepath.Join(src, "v41-riswhois-inputs.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if err := prepareCoreCompatInputs(src, filepath.Join(t.TempDir(), "missing-ris")); err == nil {
		t.Fatal("missing critical RIS archive accepted")
	}
}

func TestCoreShadowRequiresClientCompilers(t *testing.T) {
	for _, paths := range [][2]string{{"", "mihomo"}, {"sing-box", ""}, {"", ""}} {
		opts := CoreShadowOptions{
			InputsDir:             "inputs",
			ReplayDir:             "replay",
			DataDir:               "data",
			ArtifactsDir:          "artifacts",
			ReferenceDir:          "reference",
			ReleaseManifest:       "manifest",
			ReleaseManifestSHA256: "digest",
			AsOf:                  "2026-12-12",
			SingBoxPath:           paths[0],
			MihomoPath:            paths[1],
		}
		if report, err := RunCoreShadowAB(opts); report != nil || err == nil || !strings.Contains(err.Error(), "requires pinned sing-box and mihomo") {
			t.Fatalf("missing compiler accepted: report=%v err=%v", report, err)
		}
	}
}
