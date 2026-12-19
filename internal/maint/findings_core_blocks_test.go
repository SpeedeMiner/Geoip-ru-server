package maint

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestFindingLayersWithoutLegacyBlocks(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"v41-reviewed-rkn-ip-records.tsv":            "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n8.8.8.8/32\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.org/\n",
		"v41-telegram-official-cidrs.txt":            "91.108.0.0/22\n",
		"v41-regional-admission-exclusions.tsv":      "prefix\treason\n",
		"v41-reviewed-ipv6-admission-exclusions.tsv": "prefix\treason\n",
		"v41-reviewed-unreachable.tsv":               "prefix\treason\n",
		"antifilter-subnet.lst":                      "9.9.9.0/24\n11.0.0.0/8\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	empty := ipset.Space{}
	masks := researchCoverageMasks{ru: &empty, private: &empty, effective: &empty, mandatory: &empty, admission: &empty}
	layers, err := loadFindingLayers(dir, dir, masks)
	if err != nil || !layers.ready || layers.spaces["external_subnet"].V4.Count() != "256" ||
		layers.spaces["mandatory_hard"].V4.Count() != "1" || layers.spaces["telegram"].V4.Count() != "1024" {
		t.Fatalf("unexpected Core layers: %+v, %v", layers, err)
	}
}
