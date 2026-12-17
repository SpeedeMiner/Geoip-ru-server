package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestDiagnosticNormalizedDispatch(t *testing.T) {
	raw := t.TempDir()
	write := func(dir, name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	private, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{CountryCode: "PRIVATE", Cidr: []*router.CIDR{
		{Ip: []byte{10, 0, 0, 0}, Prefix: 8},
		{Ip: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Prefix: 8},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	write(raw, "loyalsoldier-private.dat", private)
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.0.0/24\n2001:db8::/32\n"))
	write(raw, "geoip_RU_iana_global_exceptions.txt", []byte("192.0.0.9/32\n2001:db8::1/128\n"))
	norm := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(raw, norm); err != nil {
		t.Fatal(err)
	}
	files, err := ReadDiagnosticNormalized(norm, raw)
	if err != nil || len(files) != 7 || files["normalized/private.cidr.gz"] == "" {
		t.Fatalf("Core bindings: %d files, %v", len(files), err)
	}
	_, err = ReadDiagnosticNormalized(norm, "")
	assertIntegrityExit2(t, err)
	// Production's binding path must still reject the diagnostic schema.
	assertIntegrityExit2(t, bindNormalizedFiles(map[string]string{}, norm, ""))
	manifest, err := os.ReadFile(filepath.Join(norm, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{"v42-normalized-v1", "unknown"} {
		write(norm, "manifest.json", []byte(strings.Replace(string(manifest), "v42-core-v1", schema, 1)))
		_, err := ReadDiagnosticNormalized(norm, raw)
		assertIntegrityExit2(t, err)
	}
	write(norm, "manifest.json", manifest)
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.2.0/24\n"))
	_, err = ReadDiagnosticNormalized(norm, raw)
	assertIntegrityExit2(t, err)
}

func TestDiagnosticHistoricalNormalizedBindings(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"private.cidr.gz": "private", "source-counts.tsv": "counts", "category-audit.tsv": "audit",
		"manifest.json": `{"schema_version":"v42-normalized-v1","sets":[{"path":"private.cidr.gz","normalized_sha256":"` + sha256Hex([]byte("private")) + `"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	files, err := ReadDiagnosticNormalized(dir, "")
	if err != nil || len(files) != 4 || files["normalized/private.cidr.gz"] != sha256Hex([]byte("private")) {
		t.Fatalf("historical bindings: %v", err)
	}
}
