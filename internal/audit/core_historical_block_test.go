package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestHistoricalBlockControlBinding(t *testing.T) {
	root := t.TempDir()
	control := filepath.Join(root, "control")
	source := filepath.Join(root, "source")
	inputs := filepath.Join(root, "inputs")
	for _, dir := range []string{control, source, inputs} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	const header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
	var rows strings.Builder
	rows.WriteString(header)
	for _, name := range replay.BlockBundleMembers {
		body := []byte("historical " + name)
		write(filepath.Join(source, name), body)
		fmt.Fprintf(&rows, "SRC\t%s\thttps://example.org/%s\t%s\t%d\tdownloaded\n", name, name, digest(body), len(body))
	}
	prov := filepath.Join(control, blockControlProvenance)
	archive := filepath.Join(control, blockControlArchive)
	write(prov, []byte(rows.String()))
	if _, err := replay.CreateBundle(prov, source, archive, replay.BundleScopeBlock, ""); err != nil {
		t.Fatal(err)
	}
	assets := map[string]replay.ReleaseAsset{}
	for _, name := range replay.RISSnapshotAssets {
		assets[name] = replay.ReleaseAsset{Bytes: 1, SHA256: digest([]byte("x"))}
	}
	for _, name := range []string{blockControlProvenance, blockControlArchive} {
		asset, err := replay.DescribeAsset(filepath.Join(control, name), replay.MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
		assets[name] = asset
	}
	const sourceSHA = "1111111111111111111111111111111111111111"
	manifest, err := json.Marshal(replay.ReleaseManifest{Schema: 3, SourceCommit: sourceSHA, Assets: assets})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(control, replay.ReleaseManifestName), manifest)
	subnet := []byte("current subnet")
	write(filepath.Join(inputs, blockControlSubnet), subnet)
	coreRows := header + "SUBNET\t" + blockControlSubnet + "\thttps://example.org/subnet\t" + digest(subnet) + "\t14\tdownloaded\n"
	report, err := addHistoricalBlockControl(control, inputs, root, coreRows, digest(manifest), sourceSHA)
	if err != nil {
		t.Fatal(err)
	}
	added, err := historicalBlockRows(report)
	if err != nil || strings.Contains(added, "\t"+blockControlSubnet+"\t") {
		t.Fatalf("subnet must remain common: %v", err)
	}
	actual, err := os.ReadFile(filepath.Join(inputs, blockControlSubnet))
	if err != nil || string(actual) != string(subnet) {
		t.Fatal("current subnet changed")
	}
	if _, err := addHistoricalBlockControl(control, inputs, root, coreRows, digest([]byte("wrong")), sourceSHA); err == nil {
		t.Fatal("accepted wrong manifest digest")
	}
	if _, err := addHistoricalBlockControl(control, inputs, root, coreRows, digest(manifest), "wrong"); err == nil {
		t.Fatal("accepted wrong source")
	}
	write(archive, []byte("corrupt"))
	if _, err := addHistoricalBlockControl(control, inputs, root, coreRows, digest(manifest), sourceSHA); err == nil {
		t.Fatal("accepted corrupt archive")
	}
}
