package upstream

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func loadProfileCatalog(t *testing.T) []CatalogGroup {
	t.Helper()
	data, err := os.ReadFile("../../testdata/historical/upstream-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var groups []CatalogGroup
	if err := json.Unmarshal(data, &groups); err != nil {
		t.Fatal(err)
	}
	return groups
}

func profileNames(groups []CatalogGroup) []string {
	var names []string
	for _, g := range groups {
		for name := range g.Files {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func TestShadowProfiles(t *testing.T) {
	core := []string{"loyalsoldier-private.dat"}
	discovery := []string{"hydra-geoip.dat", "loyalsoldier-by.dat", "loyalsoldier-ru.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "w1zardz-ru-ipv4.txt"}
	reference := []string{"davoyan-geoip.dat", "digne-geoip.dat", "escapingworm-operator-cidr.txt", "golukon-geoip.dat", "grimbird-geoip.dat", "hxehex-cidrwhitelist.txt", "hxehex-ipwhitelist.txt", "kirill-geoip.dat", "kyoresuas-ru-standard-ipv4.txt", "kyoresuas-ru-standard-ipv6.txt", "kyoresuas-services.json"}
	v42 := append(append([]string{}, core...), discovery...)
	sort.Strings(v42)
	legacy := append(append([]string{}, v42...), reference...)
	sort.Strings(legacy)
	groups := loadProfileCatalog(t)
	for profile, want := range map[string][]string{CoreProfile: core, DiscoveryProfile: discovery, "v42": v42, "legacy": legacy, "reference": reference} {
		t.Run(profile, func(t *testing.T) {
			got, err := SelectProfile(groups, profile)
			if err != nil || !reflect.DeepEqual(profileNames(got), want) {
				t.Fatalf("projection: %v, %v, want %v", profileNames(got), err, want)
			}
			if profile == CoreProfile && (len(got) != 1 || got[0].Repo != "Loyalsoldier/geoip" || got[0].Branch != "release" || got[0].Files[core[0]] != "dat/private.dat") {
				t.Fatal("PRIVATE source identity changed")
			}
		})
	}
	for _, name := range legacy {
		want := SourceRoles{"none", "diagnostic", "verify-present", "snapshot-bound"}
		if name == core[0] {
			want.Routing, want.Availability = "private", "required"
		}
		if got, ok := Roles(name); !ok || got != want {
			t.Fatalf("roles for %s: %+v", name, got)
		}
	}
	if !reflect.DeepEqual(profileNames(groups), legacy) {
		t.Fatal("projection mutated catalog")
	}
}

func TestShadowProfileRejectsInvalidCatalog(t *testing.T) {
	for _, tc := range []struct {
		name, profile string
		mutate        func([]CatalogGroup) []CatalogGroup
	}{
		{"missing PRIVATE", CoreProfile, func(g []CatalogGroup) []CatalogGroup { delete(g[9].Files, "loyalsoldier-private.dat"); return g }},
		{"wrong PRIVATE origin", CoreProfile, func(g []CatalogGroup) []CatalogGroup { g[9].Files["loyalsoldier-private.dat"] = "dat/ru.dat"; return g }},
		{"wrong selector", CoreProfile, func(g []CatalogGroup) []CatalogGroup { g[9].Release = "latest"; return g }},
		{"missing checksum", DiscoveryProfile, func(g []CatalogGroup) []CatalogGroup { delete(g[10].Files, "v2fly-geoip.dat.sha256sum"); return g }},
		{"split pair", DiscoveryProfile, func(g []CatalogGroup) []CatalogGroup {
			delete(g[10].Files, "v2fly-geoip.dat.sha256sum")
			return append(g, CatalogGroup{Repo: "v2fly/geoip", Release: "latest", Files: map[string]string{"v2fly-geoip.dat.sha256sum": "geoip.dat.sha256sum"}})
		}},
		{"unknown excluded file", CoreProfile, func(g []CatalogGroup) []CatalogGroup { g[0].Files["unknown.dat"] = "x.dat"; return g }},
		{"duplicate excluded file", CoreProfile, func(g []CatalogGroup) []CatalogGroup { return append(g, g[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SelectProfile(tc.mutate(loadProfileCatalog(t)), tc.profile); err == nil {
				t.Fatal("invalid catalog accepted")
			}
		})
	}
}

func TestShadowFetchAvailability(t *testing.T) {
	catalog, err := filepath.Abs("../../testdata/historical/upstream-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{CoreProfile, DiscoveryProfile} {
		t.Run(profile, func(t *testing.T) {
			root := t.TempDir()
			prov := filepath.Join(root, "prov.tsv")
			opts := FetchOptions{CatalogPath: catalog, ProvenancePath: prov, RootDir: root, Profile: profile, Transfer: func(u, _ string, _ int64, _ bool) error { return &TransferError{URL: u} }}
			err := Fetch(opts)
			if profile == CoreProfile {
				if err == nil {
					t.Fatal("missing required PRIVATE accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(prov)
			if err != nil || strings.Count(string(data), "\t"+DiscoveryUnavailableStatus+"\n") != 6 || strings.Contains(string(data), "\tdownloaded\n") {
				t.Fatalf("unexpected provenance: %q, %v", data, err)
			}
			files, err := os.ReadDir(root)
			if err != nil || len(files) != 1 || files[0].Name() != "prov.tsv" {
				t.Fatal("outage created placeholder files")
			}
			if err := Fetch(opts); err == nil {
				t.Fatal("stale provenance accepted")
			}
		})
	}
}

func TestDiscoveryV2flyPair(t *testing.T) {
	catalog, err := filepath.Abs("../../testdata/historical/upstream-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://github.com/v2fly/geoip/releases/download/v1/"
	dat := []byte("fixture DAT")
	sidecar := fmt.Appendf(nil, "%x  geoip.dat\n", sha256.Sum256(dat))
	for _, mode := range []string{"complete", "sidecar outage", "hash mismatch", "sidecar mismatch"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			prov := filepath.Join(root, "prov.tsv")
			sum := sidecar
			if mode == "sidecar mismatch" {
				sum = []byte(strings.Repeat("0", 64) + "  geoip.dat\n")
			}
			transfer := func(u, out string, _ int64, meta bool) error {
				if meta && u == GitHubAPI+"v2fly/geoip/releases/latest" {
					var assets []map[string]any
					for _, item := range []struct {
						name string
						body []byte
					}{{"geoip.dat", dat}, {"geoip.dat.sha256sum", sum}} {
						assets = append(assets, map[string]any{"name": item.name, "state": "uploaded", "browser_download_url": base + item.name, "digest": fmt.Sprintf("sha256:%x", sha256.Sum256(item.body)), "size": len(item.body)})
					}
					raw, _ := json.Marshal(map[string]any{"tag_name": "v1", "draft": false, "prerelease": false, "assets": assets})
					return os.WriteFile(out, raw, 0o600)
				}
				switch u {
				case base + "geoip.dat":
					body := dat
					if mode == "hash mismatch" {
						body = []byte("corrupt DAT")
					}
					return os.WriteFile(out, body, 0o600)
				case base + "geoip.dat.sha256sum":
					if mode != "sidecar outage" {
						return os.WriteFile(out, sum, 0o600)
					}
				}
				return &TransferError{URL: u}
			}
			err := Fetch(FetchOptions{CatalogPath: catalog, ProvenancePath: prov, RootDir: root, Profile: DiscoveryProfile, Transfer: transfer})
			if (err != nil) != (mode == "hash mismatch" || mode == "sidecar mismatch") {
				t.Fatalf("unexpected fetch result: %v", err)
			}
			for _, name := range []string{"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"} {
				_, err := os.Lstat(filepath.Join(root, name))
				if mode == "complete" && err != nil || mode != "complete" && !os.IsNotExist(err) {
					t.Fatalf("unexpected pair member %s: %v", name, err)
				}
			}
		})
	}
}
