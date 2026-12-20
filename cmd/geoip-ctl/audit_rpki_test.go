package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestAuditRPKIRequiresLocalInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"audit", "rpki-validity"}, &stdout, &stderr)
	if code == exitOK || !strings.Contains(stderr.String(), "--vrp-json") || stdout.Len() != 0 {
		t.Fatalf("expected missing-input error, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestAuditRPKIWiring(t *testing.T) {
	dir := t.TempDir()
	private, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	dat, err := emit.EncodeDAT(private, ru)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"ru.dat":    dat,
		"v4.tsv":    []byte("cidr\tasn\tpeers\n192.0.2.0/24\t64501\t5\n"),
		"v6.tsv":    []byte("cidr\tasn\tpeers\n"),
		"vrps.json": []byte(`{"roas":[{"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":24}]}`),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(dir, "report.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"audit", "rpki-validity",
		"--dat", filepath.Join(dir, "ru.dat"),
		"--ris-v4", filepath.Join(dir, "v4.tsv"),
		"--ris-v6", filepath.Join(dir, "v6.tsv"),
		"--vrp-json", filepath.Join(dir, "vrps.json"),
		"--output", output, "--limit", "1",
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	data, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(data, stdout.Bytes()) || !json.Valid(data) || !bytes.Contains(data, []byte("INVALID_ASN")) {
		t.Fatalf("unexpected output: %s, %v", data, err)
	}
}
