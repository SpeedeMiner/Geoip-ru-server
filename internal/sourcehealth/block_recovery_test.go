package sourcehealth

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestHistoricalBlockRecovery(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	asset := func(path string) replay.ReleaseAsset {
		t.Helper()
		sha, size, err := replay.SHA256File(path)
		if err != nil {
			t.Fatal(err)
		}
		return replay.ReleaseAsset{SHA256: sha, Bytes: size}
	}
	const header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
	var rows strings.Builder
	rows.WriteString(header)
	for _, name := range replay.BlockBundleMembers {
		path := write(name, "fixture-"+name+"\n")
		a := asset(path)
		fmt.Fprintf(&rows, "SRC\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n", name, name, a.SHA256, a.Bytes)
	}
	prov := write("historical.tsv", rows.String())
	policy := write("historical.json", fmt.Sprintf(`{"input_provenance_sha256":%q}`, asset(prov).SHA256))
	arch := filepath.Join(dir, "block.tar.gz")
	if _, err := replay.CreateBundle(prov, dir, arch, replay.BundleScopeBlock, ""); err != nil {
		t.Fatal(err)
	}
	release, _ := json.Marshal(map[string]any{"assets": map[string]replay.ReleaseAsset{
		"geoip_RU_v41_manifest.json":    asset(policy),
		"geoip_RU_input_provenance.tsv": asset(prov),
		"v41-block-inputs.tar.gz":       asset(arch),
	}})
	releasePath := write("release.json", string(release))
	const currentSubnet = "CORE\tantifilter-subnet.lst\thttps://example.invalid/subnet\t"
	current := write("current.tsv", header+currentSubnet+strings.Repeat("a", 64)+"\t123\tdownloaded\n")
	state := blockDiagnosticState{Release: strings.Repeat("b", 40), Tag: "geoip-v41-snapshot-123.1", PolicySHA: asset(policy).SHA256}
	raw, _ := json.Marshal(state)
	doc := map[string]json.RawMessage{blockDiagnosticField: raw}
	input := HistoricalBlockInputs{Policy: policy, ReleaseManifest: releasePath, Provenance: prov, Archive: arch}
	_, tag, root, comparison, err := recoverHistoricalBlocks(input, doc, current, t.TempDir())
	if err != nil || tag != state.Tag {
		t.Fatalf("historical recovery: %s %v", tag, err)
	}
	got, err := os.ReadFile(comparison)
	if err != nil || !strings.Contains(string(got), currentSubnet) || strings.Count(string(got), "\tantifilter-subnet.lst\t") != 1 ||
		!strings.Contains(string(got), "\t"+hostSource+"\t") {
		t.Fatalf("wrong comparison provenance: %s %v", got, err)
	}
	if body, err := os.ReadFile(filepath.Join(root, hostSource)); err != nil || string(body) != "fixture-"+hostSource+"\n" {
		t.Fatalf("wrong historical host bytes: %v", err)
	}
	stale := state
	stale.PolicySHA = strings.Repeat("c", 64)
	raw, _ = json.Marshal(stale)
	if _, _, _, _, err := recoverHistoricalBlocks(input, map[string]json.RawMessage{blockDiagnosticField: raw}, current, t.TempDir()); err == nil {
		t.Fatal("stale historical policy digest accepted")
	}
	if _, _, _, _, err := recoverHistoricalBlocks(input, nil, current, t.TempDir()); err == nil {
		t.Fatal("missing recovery anchor accepted")
	}
	bad, err := os.ReadFile(arch)
	if err != nil {
		t.Fatal(err)
	}
	bad[len(bad)-8] ^= 1
	if err := os.WriteFile(arch, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := recoverHistoricalBlocks(input, doc, current, t.TempDir()); err == nil {
		t.Fatal("same-size historical archive corruption accepted")
	}
}

// Verify historical evidence survives successive Core policies and can be
// restored into the historical prep path without replacing current subnet data.
func TestHistoricalRecoveryAcrossCoreGenerations(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	asset := func(path string) replay.ReleaseAsset {
		t.Helper()
		sha, size, err := replay.SHA256File(path)
		if err != nil {
			t.Fatal(err)
		}
		return replay.ReleaseAsset{SHA256: sha, Bytes: size}
	}
	var rows strings.Builder
	rows.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	for _, name := range replay.BlockBundleMembers {
		body := "198.51.100.1/32\n"
		if strings.Contains(name, "subnet") {
			body = "203.0.113.0/24\n2001:db8:1::/112\n"
		}
		path := write(name, body)
		a := asset(path)
		fmt.Fprintf(&rows, "SRC\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n", name, name, a.SHA256, a.Bytes)
	}
	provenance := write("historical.tsv", rows.String())
	policyPath := write("historical.json", fmt.Sprintf(`{"input_provenance_sha256":%q}`, asset(provenance).SHA256))
	archive := filepath.Join(dir, "historical.tar.gz")
	if _, err := replay.CreateBundle(provenance, dir, archive, replay.BundleScopeBlock, ""); err != nil {
		t.Fatal(err)
	}
	releaseRaw, err := json.Marshal(map[string]any{"assets": map[string]replay.ReleaseAsset{"geoip_RU_v41_manifest.json": asset(policyPath), "geoip_RU_input_provenance.tsv": asset(provenance), "v41-block-inputs.tar.gz": asset(archive)}})
	if err != nil {
		t.Fatal(err)
	}
	release := write("release.json", string(releaseRaw))
	_, historical, err := loadPolicy(policyPath, provenance)
	if err != nil {
		t.Fatal(err)
	}
	ref, tag := strings.Repeat("b", 40), "geoip-v41-snapshot-123.1"
	anchor := carryBlockDiagnosticState(false, historical, ref, tag, asset(policyPath).SHA256)
	if !anchor.validAnchor() {
		t.Fatal("historical anchor missing")
	}
	core1 := map[string]json.RawMessage{}
	if err := bindBlockDiagnosticState("bind", core1, anchor); err != nil {
		t.Fatal(err)
	}
	core2 := map[string]json.RawMessage{}
	if err := bindBlockDiagnosticState("bind", core2, carryBlockDiagnosticState(true, core1, "", "", "")); err != nil {
		t.Fatal(err)
	}
	currentSubnet := write("current-subnet.lst", "203.0.113.128/25\n2001:db8:1::8000/113\n")
	currentAsset := asset(currentSubnet)
	currentProvenance := write("current.tsv", fmt.Sprintf("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\nCORE\tantifilter-subnet.lst\thttps://example.invalid/subnet\t%s\t%d\tdownloaded\n", currentAsset.SHA256, currentAsset.Bytes))
	_, recoveredTag, root, comparison, err := recoverHistoricalBlocks(HistoricalBlockInputs{Policy: policyPath, ReleaseManifest: release, Provenance: provenance, Archive: archive}, core2, currentProvenance, t.TempDir())
	if err != nil || recoveredTag != tag {
		t.Fatalf("recover historical generation: %q %v", recoveredTag, err)
	}
	if got, err := os.ReadFile(comparison); err != nil || !strings.Contains(string(got), currentAsset.SHA256) {
		t.Fatalf("current subnet provenance was replaced: %s %v", got, err)
	}
	prepare := func(root, output string) *replay.BlockedOutputs {
		t.Helper()
		cfg := replay.BlockedConfig{
			IPListPath: filepath.Join(root, "antifilter-ip.lst"), IPResolvePath: filepath.Join(root, "antifilter-ipresolve.lst"),
			SubnetPath: currentSubnet, CommunityPath: filepath.Join(root, "antifilter-community.lst"),
			RefilterPath: filepath.Join(root, "refilter-ipsum.lst"), BaselinePath: filepath.Join(root, "geoip_RU_v38_approved_blocked_baseline.txt"),
			HistoricalIPListPath: filepath.Join(root, "geoip_RU_v38_pinned_antifilter-ip.lst"),
			HistoricalIPResPath:  filepath.Join(root, "geoip_RU_v38_pinned_antifilter-ipresolve.lst"),
			HistoricalSubnetPath: filepath.Join(root, "geoip_RU_v38_pinned_antifilter-subnet.lst"),
			ApprovedOut:          filepath.Join(output, "approved"), ExactApprovedOut: filepath.Join(output, "exact"), ResolvedApprovedOut: filepath.Join(output, "resolved"),
			ReviewOut: filepath.Join(output, "review"), StatsOut: filepath.Join(output, "stats"), ChecksumsOut: filepath.Join(output, "checksums"),
			MinHostApproved: 1, MinV38Baseline: 1, MinAccepted: 1, MinHistorical: 1,
		}
		result, err := replay.PrepareBlockedSources(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	originalDir, restoredDir := t.TempDir(), t.TempDir()
	original := prepare(dir, originalDir)
	restored := prepare(root, restoredDir)
	added, removed := original.ApprovedSpace.Diff(restored.ApprovedSpace)
	if !added.IsEmpty() || !removed.IsEmpty() {
		t.Fatal("restored historical approved intervals differ")
	}
	added, removed = original.ExactSpace.Diff(restored.ExactSpace)
	if !added.IsEmpty() || !removed.IsEmpty() {
		t.Fatal("restored historical exact intervals differ")
	}
	for _, name := range []string{"approved", "exact", "resolved"} {
		want, err := os.ReadFile(filepath.Join(originalDir, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(restoredDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("historical %s provenance or bytes differ: %v", name, err)
		}
	}
	if restored.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("203.0.113.1")) ||
		!restored.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("203.0.113.129")) ||
		restored.ExactSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:1::1")) ||
		!restored.ExactSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:1::8001")) {
		t.Fatal("historical recovery did not preserve immediate predecessor subnet")
	}
}
