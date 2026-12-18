package cas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type transitionTransport struct {
	*fakeTransport
	mu   sync.Mutex
	urls []string
}

func (t *transitionTransport) DirectFetch(url, dest string, limit int64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.urls = append(t.urls, url)
	return t.fakeTransport.DirectFetch(url, dest, limit)
}

func (t *transitionTransport) PublicFetch(url, dest string, limit int64, missing bool) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.urls = append(t.urls, url)
	return t.fakeTransport.PublicFetch(url, dest, limit, missing)
}

func TestHistoricalToCoreNeverReadsAdvisoryArchive(t *testing.T) {
	const oldSubnet = "203.0.113.0/24\n2001:db8:1::/112\n"
	const changedSubnet = "203.0.114.0/24\n2001:db8:2::/112\n"
	for _, tc := range []struct {
		name, candidate                                                                                             string
		seedOld, corruptCache, seedCAS, corruptCAS, seedAsset, corruptAsset, corruptMixed, historical, previousCore bool
		tamperPrevious, tamperCandidate, wantOK                                                                     bool
	}{
		{name: "identical", candidate: oldSubnet, wantOK: true},
		{name: "identical-ignores-mixed-cache", candidate: oldSubnet, corruptMixed: true, wantOK: true},
		{name: "changed-with-independent-cache", candidate: changedSubnet, seedOld: true, wantOK: true},
		{name: "changed-with-cas", candidate: changedSubnet, seedCAS: true, wantOK: true},
		{name: "changed-with-standalone-asset", candidate: changedSubnet, seedAsset: true, wantOK: true},
		{name: "changed-without-independent-input", candidate: changedSubnet},
		{name: "corrupt-independent-cache", candidate: changedSubnet, seedOld: true, corruptCache: true},
		{name: "corrupt-independent-cas", candidate: changedSubnet, seedCAS: true, corruptCAS: true},
		{name: "corrupt-standalone-asset", candidate: changedSubnet, seedAsset: true, corruptAsset: true},
		{name: "stale-predecessor-provenance", candidate: oldSubnet, tamperPrevious: true},
		{name: "corrupt-candidate-bundle", candidate: oldSubnet, tamperCandidate: true},
		{name: "historical-remains-supported", candidate: oldSubnet, historical: true, wantOK: true},
		{name: "core-predecessor-subnet-changed", candidate: changedSubnet, previousCore: true, wantOK: true},
		{name: "core-to-historical-restore", candidate: oldSubnet, previousCore: true, historical: true, wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path string, body []byte) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			catalog := filepath.Join(root, "catalog.json")
			write(catalog, []byte("[]"))
			fixture := func(side, subnet string, historical bool) (string, string) {
				t.Helper()
				source := filepath.Join(root, side)
				members := []string{"telegram-official-cidrs.txt", "antifilter-subnet.lst"}
				if historical {
					members = append([]string{"telegram-official-cidrs.txt"}, replay.BlockBundleMembers...)
				}
				var prov strings.Builder
				prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
				for _, name := range members {
					body := []byte("198.51.100.1/32\n")
					if name == "antifilter-subnet.lst" {
						body = []byte(subnet)
					}
					if name == "telegram-official-cidrs.txt" {
						body = []byte("149.154.160.0/20\n")
					}
					write(filepath.Join(source, name), body)
					spec := shaSpec(body)
					fmt.Fprintf(&prov, "SRC\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n", name, name, spec.SHA256, spec.Bytes)
				}
				p := filepath.Join(root, side+"-provenance.tsv")
				write(p, []byte(prov.String()))
				return p, source
			}
			prevProv, prevSrc := fixture("previous", oldSubnet, !tc.previousCore)
			candProv, candSrc := fixture("candidate", tc.candidate, tc.historical)
			bundle := func(name, provenance, source string, scope replay.BundleScope) string {
				t.Helper()
				path := filepath.Join(root, name)
				if _, err := replay.CreateBundle(provenance, source, path, scope, catalog); err != nil {
					t.Fatal(err)
				}
				return path
			}
			prevUp := bundle("previous-up.gz", prevProv, prevSrc, replay.BundleScopeUpstream)
			previousScope := replay.BundleScopeBlock
			if tc.previousCore {
				previousScope = replay.BundleScopeCoreBlock
			}
			prevBlock := bundle("previous-block.gz", prevProv, prevSrc, previousScope)
			candUp := bundle("candidate-up.gz", candProv, candSrc, replay.BundleScopeUpstream)
			candidateScope := replay.BundleScopeCoreBlock
			if tc.historical {
				candidateScope = replay.BundleScopeBlock
			}
			candBlock := bundle("candidate-block.gz", candProv, candSrc, candidateScope)
			prevUpBytes, _ := os.ReadFile(prevUp)
			prevBlockBytes, _ := os.ReadFile(prevBlock)
			prevProvBytes, _ := os.ReadFile(prevProv)
			manifest := filepath.Join(root, "release.json")
			data, _ := json.Marshal(map[string]any{"assets": map[string]replay.ReleaseAsset{
				UpstreamArchive: shaSpec(prevUpBytes), BlockArchive: shaSpec(prevBlockBytes),
				"geoip_RU_input_provenance.tsv": shaSpec(prevProvBytes),
			}})
			write(manifest, data)
			if tc.tamperPrevious {
				write(prevProv, bytes.Replace(prevProvBytes, []byte("SRC"), []byte("SXC"), 1))
			}
			if tc.tamperCandidate {
				data, _ := os.ReadFile(candBlock)
				data[len(data)-1] ^= 1
				write(candBlock, data)
			}
			store := ""
			if tc.seedOld || tc.corruptMixed {
				store = filepath.Join(root, "store")
				if tc.seedOld {
					body := oldSubnet
					if tc.corruptCache {
						body = changedSubnet
					}
					write(filepath.Join(store, shaSpec([]byte(oldSubnet)).SHA256), []byte(body))
				}
				if tc.corruptMixed {
					write(filepath.Join(store, shaSpec(prevBlockBytes).SHA256), []byte("corrupt historical mixed archive"))
				}
			}
			tr := &transitionTransport{fakeTransport: newFakeTransport()}
			const base = "https://example.invalid/release"
			tr.directFiles[base+"/"+UpstreamArchive] = prevUpBytes
			tr.directFiles[base+"/"+BlockArchive] = prevBlockBytes
			if tc.seedAsset {
				body := oldSubnet
				if tc.corruptAsset {
					body = changedSubnet
				}
				tr.directFiles[base+"/antifilter-subnet.lst"] = []byte(body)
			}
			if tc.seedCAS {
				body := oldSubnet
				if tc.corruptCAS {
					body = changedSubnet
				}
				tr.files[PublicBase+"/"+Tag+"/"+ObjectName(shaSpec([]byte(oldSubnet)))] = []byte(body)
			}
			out := filepath.Join(root, "out")
			err := RestoreSnapshotArchives(RestoreArchivesOptions{StoreDir: store, UseCAS: tc.seedCAS, PreviousCoreBlocks: tc.previousCore, CandidateCoreBlocks: !tc.historical, CatalogPath: catalog, BaseURL: base, ManifestPath: manifest, OutputDir: out, PreviousProvenance: prevProv, CandidateProvenance: candProv, CandidateUpstream: candUp, CandidateBlock: candBlock, Transport: tr})
			if (err == nil) != tc.wantOK {
				t.Fatalf("got error %v, want success %t", err, tc.wantOK)
			}
			foundArchive := false
			allowed := map[string]bool{
				base + "/" + UpstreamArchive:                                          true,
				base + "/antifilter-subnet.lst":                                       true,
				PublicBase + "/" + Tag + "/" + ObjectName(shaSpec(prevUpBytes)):       true,
				PublicBase + "/" + Tag + "/" + ObjectName(shaSpec([]byte(oldSubnet))): true,
			}
			if tc.previousCore {
				allowed[base+"/"+BlockArchive] = true
			}
			for _, u := range tr.urls {
				if !tc.historical && !allowed[u] {
					t.Fatalf("unexpected Core request: %s", u)
				}
				if strings.HasSuffix(u, "/"+BlockArchive) {
					foundArchive = true
					if tc.historical || tc.previousCore {
						continue
					}
					t.Fatalf("Core fetched historical advisory archive: %s", u)
				}
			}
			if tc.historical && !foundArchive {
				t.Fatal("historical candidate did not restore its original archive")
			}
			if tc.previousCore && !foundArchive {
				t.Fatal("Core predecessor bundle was not restored")
			}
			if tc.wantOK {
				got, err := os.ReadFile(filepath.Join(out, "previous-block", "antifilter-subnet.lst"))
				if err != nil || string(got) != oldSubnet {
					t.Fatalf("wrong predecessor subnet %q: %v", got, err)
				}
				entries, err := os.ReadDir(filepath.Join(out, "previous-block"))
				if err != nil || (tc.previousCore && len(entries) != 1) || (!tc.previousCore && tc.historical && len(entries) < 2) || (!tc.previousCore && !tc.historical && len(entries) != 1) {
					t.Fatalf("unexpected predecessor block members: %v, %v", entries, err)
				}
				if tc.historical {
					for _, name := range replay.BlockBundleMembers {
						if _, err := os.Stat(filepath.Join(out, "candidate-block", name)); err != nil {
							t.Fatalf("historical candidate member missing: %s: %v", name, err)
						}
					}
				}
			}
		})
	}
}
