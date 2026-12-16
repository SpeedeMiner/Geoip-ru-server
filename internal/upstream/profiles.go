package upstream

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	CoreProfile                = "core-v42"
	DiscoveryProfile           = "discovery-v42"
	DiscoveryUnavailableStatus = "discovery-unavailable"
)

// SourceRoles separates routing authority from availability, integrity and history.
// These roles describe the rolling upstream subset only, not admission or HOLD.
type SourceRoles struct {
	Routing, Availability, Integrity, History string
}

type shadowOrigin struct {
	repo, branch, release, path string
}

var shadowOrigins = map[string]shadowOrigin{
	"loyalsoldier-private.dat":  {"Loyalsoldier/geoip", "release", "", "dat/private.dat"},
	"loyalsoldier-ru.dat":       {"Loyalsoldier/geoip", "release", "", "dat/ru.dat"},
	"loyalsoldier-by.dat":       {"Loyalsoldier/geoip", "release", "", "dat/by.dat"},
	"v2fly-geoip.dat":           {"v2fly/geoip", "", "latest", "geoip.dat"},
	"v2fly-geoip.dat.sha256sum": {"v2fly/geoip", "", "latest", "geoip.dat.sha256sum"},
	"hydra-geoip.dat":           {"hydraponique/roscomvpn-geoip", "", "latest", "geoip.dat"},
	"w1zardz-ru-ipv4.txt":       {"w1zardz/amnezia-vpn-russia-split-tunneling", "master", "", "dist/ru-direct-ipv4.txt"},
}

func Roles(name string) (SourceRoles, bool) {
	if name == "loyalsoldier-private.dat" {
		return SourceRoles{"private", "required", "verify-present", "snapshot-bound"}, true
	}
	if _, ok := shadowOrigins[name]; ok || RetiredV42[name] {
		return SourceRoles{"none", "diagnostic", "verify-present", "snapshot-bound"}, true
	}
	return SourceRoles{}, false
}

func selectShadowProfile(groups []CatalogGroup, profile string) ([]CatalogGroup, error) {
	seen := make(map[string]bool)
	var out []CatalogGroup
	for _, g := range groups {
		files := make(map[string]string)
		for name, path := range g.Files {
			roles, known := Roles(name)
			if !known || seen[name] {
				return nil, fmt.Errorf("duplicate or unknown upstream source: %s", name)
			}
			seen[name] = true
			origin, selected := shadowOrigins[name]
			if !selected || (roles.Availability == "required") != (profile == CoreProfile) {
				continue
			}
			if origin != (shadowOrigin{g.Repo, g.Branch, g.Release, path}) {
				return nil, fmt.Errorf("unexpected upstream identity: %s", name)
			}
			files[name] = path
		}
		_, dat := files["v2fly-geoip.dat"]
		_, sum := files["v2fly-geoip.dat.sha256sum"]
		if dat != sum {
			return nil, fmt.Errorf("v2fly DAT and checksum must resolve together")
		}
		if len(files) != 0 {
			g.Files = files
			out = append(out, g)
		}
	}
	for name := range shadowOrigins {
		roles, _ := Roles(name)
		if (roles.Availability == "required") == (profile == CoreProfile) && !seen[name] {
			return nil, fmt.Errorf("missing required catalog source: %s", name)
		}
	}
	return out, nil
}

// Require a fresh diagnostic inventory: never mistake stale files or provenance
// from another profile for current observations, including excluded advisory files.
func requireFreshShadow(root, provenance string) error {
	paths := []string{provenance}
	for name := range shadowOrigins {
		paths = append(paths, filepath.Join(root, name))
	}
	for name := range RetiredV42 {
		paths = append(paths, filepath.Join(root, name))
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("shadow profile requires fresh output and provenance: %s", path)
		}
	}
	return nil
}
