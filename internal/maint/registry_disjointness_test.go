package maint

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func registryLines(t *testing.T, name string) []string {
	t.Helper()
	f, e := os.Open(filepath.Join("..", "..", ".github", "data", name))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	if e = s.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}
func registryASNs(t *testing.T, name string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, line := range registryLines(t, name) {
		v := strings.Split(line, "\t")[0]
		if strings.HasPrefix(v, "AS") && len(v) > 2 && v[2] >= '0' && v[2] <= '9' {
			out[v] = true
		}
	}
	if len(out) == 0 {
		t.Fatalf("empty ASN registry %s", name)
	}
	return out
}
func registrySpace(t *testing.T, name string, column int, header bool) ipset.Space {
	t.Helper()
	lines := registryLines(t, name)
	if header {
		lines = lines[1:]
	}
	var ps []netip.Prefix
	for _, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) <= column {
			t.Fatalf("invalid row %s: %s", name, line)
		}
		p, e := netip.ParsePrefix(strings.TrimSpace(f[column]))
		if e != nil {
			t.Fatalf("%s: %v", name, e)
		}
		ps = append(ps, p.Masked())
	}
	if len(ps) == 0 {
		t.Fatalf("empty registry %s", name)
	}
	s, e := ipset.FromPrefixes(ps)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestRepoRegistryDisjointness(t *testing.T) {
	company := registryASNs(t, "geoip_RU_company_asns.tsv")
	policy := registryASNs(t, "geoip_RU_company_asn_policy.tsv")
	overlay := registryASNs(t, "v42-verified-service-overlay.tsv")
	global := registryASNs(t, "v41-global-infrastructure-asns.tsv")
	for asn := range company {
		if !policy[asn] {
			t.Errorf("company %s missing policy", asn)
		}
		if global[asn] {
			t.Errorf("company %s global overlap", asn)
		}
	}
	for asn := range policy {
		if !company[asn] {
			t.Errorf("policy %s missing company", asn)
		}
	}
	for asn := range overlay {
		if global[asn] {
			t.Errorf("overlay %s global overlap", asn)
		}
	}
	operators := registrySpace(t, "v41-reviewed-operator-prefixes.tsv", 1, true)
	overrides := registrySpace(t, "v41-static-overrides.tsv", 0, true)
	telegram := registrySpace(t, "v41-telegram-official-cidrs.txt", 0, false)
	regional := registrySpace(t, "v41-regional-admission-exclusions.tsv", 0, true)
	ipv6 := registrySpace(t, "v41-reviewed-ipv6-admission-exclusions.tsv", 0, true)
	rkn := registrySpace(t, "v41-reviewed-rkn-ip-records.tsv", 0, true)
	if overlap := operators.Union(overrides).Intersect(telegram.Union(regional).Union(ipv6)); !overlap.IsEmpty() {
		t.Errorf("operator/override exclusion overlap: %v", overlap.ToCIDRs())
	}
	if overlap := overrides.Intersect(rkn); !overlap.IsEmpty() {
		t.Errorf("override/RKN overlap: %v", overlap.ToCIDRs())
	}
}
