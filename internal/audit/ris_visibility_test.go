package audit

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/routeviews"
)

func TestRISVisibilityAudit(t *testing.T) {
	dir := t.TempDir()
	writeDAT := func(name string, prefixes ...string) string {
		t.Helper()
		var ps []netip.Prefix
		for _, p := range prefixes {
			ps = append(ps, netip.MustParsePrefix(p))
		}
		ru, err := ipset.FromPrefixes(ps)
		if err != nil {
			t.Fatal(err)
		}
		priv, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
		raw, err := emit.EncodeDAT(priv, ru)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	prev := writeDAT("prev.dat", "8.8.8.0/24", "2a09:7c47::/32", "9.9.9.0/24")
	cand := writeDAT("candidate.dat", "9.9.9.0/24", "2001:db8::/32")
	writeRIS := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		if _, err := gz.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ris4 := writeRIS("v4.gz", "123 8.8.8.0/24 2\n124 9.9.9.0/24 1\n")
	ris6 := writeRIS("v6.gz", "33993 2a09:7c47::/32 1\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/8.8.8.0/24" {
			fmt.Fprint(w, "[]")
		} else {
			fmt.Fprint(w, `[{"prefix":"2a09:7c47::/32","origin_asn":33993,"reporting_peers":[{"collector":"rv6"}]}]`)
		}
	}))
	defer srv.Close()
	check := routeviews.NewCheck(context.Background())
	check.BaseURL = srv.URL + "/"
	out := filepath.Join(dir, "report.json")
	if err := runRISVisibilityAudit(prev, cand, ris4, ris6, out, check); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Findings []struct {
			Prefix string `json:"prefix"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 2 || report.Findings[0].Status != routeviews.VisibilityDip ||
		report.Findings[1].Status != routeviews.ConfirmedWithdrawal {
		t.Fatalf("unexpected findings: %s", raw)
	}
}
