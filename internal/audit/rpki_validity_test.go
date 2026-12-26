package audit

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func writeRPKITestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRPKIClassification(t *testing.T) {
	path := writeRPKITestFile(t, t.TempDir(), "vrps.json", `{"metadata":{"generated":"test"},"roas":[
		{"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":24},
		{"asn":64501,"prefix":"192.0.2.0/25","maxLength":26},
		{"asn":"AS0","prefix":"198.51.100.0/24","maxLength":24},
		{"asn":"AS64510","prefix":"2001:db8::/32","maxLength":48}
	]}`)
	vrps, err := readRPKIVRPs(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		prefix string
		asn    uint32
		want   string
	}{
		{"192.0.2.0/24", 64500, "VALID"},
		{"192.0.2.0/26", 64501, "VALID"},
		{"192.0.2.0/26", 64500, "INVALID_LENGTH"},
		{"192.0.2.128/25", 64501, "INVALID_ASN"},
		{"192.0.2.0/23", 64500, "NOT_FOUND"},
		{"198.51.100.0/24", 64500, "INVALID_ASN"},
		{"198.51.100.0/24", 0, "INVALID_ASN"},
		{"2001:db8:1::/48", 64510, "VALID"},
		{"2001:db8:1::/64", 64510, "INVALID_LENGTH"},
		{"2001:db8:1::/64", 64511, "INVALID_ASN"},
		{"2001:db9::/32", 64510, "NOT_FOUND"},
	} {
		t.Run(fmt.Sprintf("%s/AS%d", tc.prefix, tc.asn), func(t *testing.T) {
			if got, _ := vrps.classify(netip.MustParsePrefix(tc.prefix), tc.asn); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	if _, got := vrps.classify(netip.MustParsePrefix("192.0.2.128/25"), 64502); !reflect.DeepEqual(got, []uint32{64500}) {
		t.Fatalf("unexpected ROA ASNs: %v", got)
	}
}

func TestRPKIRejectsMalformedVRPs(t *testing.T) {
	for _, input := range []string{
		`{`, `[]`, `{}`, `{"roas":null}`, `{"roas":[]} {}`, `{"roas":[],"roas":[]}`,
		`{"roas":[{"asn":"AS4294967296","prefix":"192.0.2.0/24","maxLength":24}]}`,
		`{"roas":[{"asn":null,"prefix":"192.0.2.0/24","maxLength":24}]}`,
		`{"roas":[{"asn":64500,"prefix":"192.0.2.1/24","maxLength":24}]}`,
		`{"roas":[{"asn":64500,"prefix":"192.0.2.0","maxLength":24}]}`,
		`{"roas":[{"asn":64500,"prefix":"192.0.2.0/24","maxLength":23}]}`,
		`{"roas":[{"asn":64500,"prefix":"2001:db8::/32","maxLength":129}]}`,
		`{"roas":[{"asn":64500,"prefix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":64500,"prefix":"192.0.2.0/24","maxLength":24.5}]}`,
	} {
		t.Run(input, func(t *testing.T) {
			path := writeRPKITestFile(t, t.TempDir(), "vrps.json", input)
			if _, err := readRPKIVRPs(path); err == nil {
				t.Fatalf("accepted invalid VRP JSON %s", input)
			}
		})
	}
	path := writeRPKITestFile(t, t.TempDir(), "large", "12345")
	if f, err := openRPKILocal(path, 4); err == nil {
		f.Close()
		t.Fatal("accepted oversized input")
	}
}

func makeRPKITestInputs(t *testing.T) RPKIValidityOptions {
	t.Helper()
	dir := t.TempDir()
	prefixes := func(raw ...string) ipset.Space {
		t.Helper()
		ps := make([]netip.Prefix, 0, len(raw))
		for _, p := range raw {
			ps = append(ps, netip.MustParsePrefix(p))
		}
		s, err := ipset.FromPrefixes(ps)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	data, err := emit.EncodeDAT(prefixes("10.0.0.0/8"), prefixes(
		"192.0.2.0/24", "192.0.3.0/24", "198.51.100.0/25", "2001:db8:1::/48"))
	if err != nil {
		t.Fatal(err)
	}
	dat := filepath.Join(dir, "geoip_RU.dat")
	if err := os.WriteFile(dat, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return RPKIValidityOptions{
		DAT: dat,
		RISv4: writeRPKITestFile(t, dir, "ris4.tsv", "cidr\tasn\tpeers\n"+
			"192.0.2.0/24\t64500\t5\n192.0.2.0/25\t64500\t7\n"+
			"192.0.2.0/25\t64501\t6\n192.0.2.128/25\t64555\t8\n"+
			"192.0.3.0/24\t64512\t5\n192.0.3.0/24\t64512\t9\n"+
			"198.51.100.0/24\t64512\t5\n203.0.113.0/24\t64512\t9\n"+
			"192.0.3.0/25\t64512\t4\n192.0.3.0/26\t0\t9\n"),
		RISv6: writeRPKITestFile(t, dir, "ris6.tsv", "prefix\torigin_asn\tpeers\n"+
			"2001:db8:1::/48\t64510\t5\n2001:db8:1:1::/64\t64510\t7\n"+
			"2001:db8:1:2::/64\t64511\t8\n"),
		VRPJSON: writeRPKITestFile(t, dir, "vrps.json", `{"roas":[
			{"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":24},
			{"asn":64501,"prefix":"192.0.2.0/25","maxLength":25},
			{"asn":0,"prefix":"198.51.100.0/24","maxLength":24},
			{"asn":64510,"prefix":"2001:db8::/32","maxLength":48}
		]}`),
	}
}

func TestRPKIReportDeterministicAndScoped(t *testing.T) {
	opts := makeRPKITestInputs(t)
	opts.Limit = 2
	opts.Output = filepath.Join(t.TempDir(), "report.json")
	report, err := RunRPKIValidity(opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.AutomaticAdmission || report.ProductionRegistryMutation {
		t.Fatal("report must be advisory only")
	}
	want4 := RPKIFamilySummary{TotalObserved: 6, Valid: 2, InvalidASN: 2, InvalidLength: 1, NotFound: 1, InvalidRatio: 0.5}
	want6 := RPKIFamilySummary{TotalObserved: 3, Valid: 1, InvalidASN: 1, InvalidLength: 1, InvalidRatio: 2.0 / 3.0}
	if report.IPv4 != want4 || report.IPv6 != want6 {
		t.Fatalf("unexpected summaries: %+v %+v", report.IPv4, report.IPv6)
	}
	want := []RPKIInvalidFinding{
		{Prefix: "192.0.2.0/25", OriginASN: 64500, Peers: 7, Status: "INVALID_LENGTH", ReviewRequired: true},
		{Prefix: "192.0.2.128/25", OriginASN: 64555, ROAASNs: []uint32{64500}, Peers: 8, Status: "INVALID_ASN", ReviewRequired: true},
	}
	if !reflect.DeepEqual(report.InvalidFindings, want) {
		t.Fatalf("findings: %+v", report.InvalidFindings)
	}
	first, err := os.ReadFile(opts.Output)
	if err != nil || !bytes.HasSuffix(first, []byte("\n")) || bytes.Contains(first, []byte("\r")) {
		t.Fatalf("expected LF JSON: %v", err)
	}
	for i := 0; i < 10; i++ {
		if _, err := RunRPKIValidity(opts); err != nil {
			t.Fatal(err)
		}
		next, err := os.ReadFile(opts.Output)
		if err != nil || !bytes.Equal(first, next) {
			t.Fatalf("report changed on run %d: %v", i, err)
		}
	}
	opts.Output = opts.DAT
	if _, err := RunRPKIValidity(opts); err == nil {
		t.Fatal("allowed output to overwrite DAT")
	}
}

func TestRPKIGzipMatchesTSV(t *testing.T) {
	opts := makeRPKITestInputs(t)
	want, err := RunRPKIValidity(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		raw  string
	}{
		{opts.RISv4, "64500 192.0.2.0/24 5\n64500 192.0.2.0/25 7\n64501 192.0.2.0/25 6\n64555 192.0.2.128/25 8\n64512 192.0.3.0/24 5\n64512 192.0.3.0/24 9\n64512 198.51.100.0/24 5\n64512 203.0.113.0/24 9\n64512 192.0.3.0/25 4\n{64512,64513} 192.0.3.0/26 9\n"},
		{opts.RISv6, "64510 2001:db8:1::/48 5\n64510 2001:db8:1:1::/64 7\n64511 2001:db8:1:2::/64 8\n"},
	} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write([]byte(tc.raw)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tc.path+".gz", buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts.RISv4 += ".gz"
	opts.RISv6 += ".gz"
	got, err := RunRPKIValidity(opts)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if !bytes.Equal(a, b) {
		t.Fatalf("gzip and TSV differ:\n%s\n%s", a, b)
	}
}

func TestRPKIRejectsInvalidRIS(t *testing.T) {
	for _, row := range []string{
		"192.0.2.1/24\t64500\t5", "2001:db8::/32\t64500\t5",
		"192.0.2.0/24\tbad\t5", "192.0.2.0/24\t64500\t-1",
		"192.0.2.0/24\t64500", "192.0.2.0/24\t64500\t5\textra",
	} {
		t.Run(strings.ReplaceAll(row, "\t", "_"), func(t *testing.T) {
			opts := makeRPKITestInputs(t)
			if err := os.WriteFile(opts.RISv4, []byte("cidr\tasn\tpeers\n"+row+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := RunRPKIValidity(opts); err == nil {
				t.Fatalf("accepted invalid RIS row %q", row)
			}
		})
	}
}
