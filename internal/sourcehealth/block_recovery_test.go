package sourcehealth

import (
	"encoding/json"
	"fmt"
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
