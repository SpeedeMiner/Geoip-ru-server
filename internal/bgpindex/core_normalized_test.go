package bgpindex

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"google.golang.org/protobuf/proto"
)

func coreFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	private, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{CountryCode: "PRIVATE", Cidr: []*router.CIDR{
		{Ip: []byte{100, 64, 0, 0}, Prefix: 10},
		{Ip: []byte{192, 88, 99, 0}, Prefix: 24},
		{Ip: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Prefix: 8},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		normalizedFiles["loyalsoldier-private"]:   private,
		normalizedFiles["iana-non-global"]:        []byte("192.0.0.0/24\n2001:db8::/32\n"),
		normalizedFiles["iana-global-exceptions"]: []byte("192.0.0.9/32\n2001:db8::1/128\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCoreNormalizedParity(t *testing.T) {
	raw := coreFixture(t)
	out := filepath.Join(t.TempDir(), "core")
	if err := ExtractNormalized(raw, out, "core-v42"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCoreNormalized(raw, out); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil || !bytes.Contains(manifest, []byte(`"schema_version": "v42-core-v1"`)) || !bytes.Contains(manifest, []byte(`"source_profile": "core-v42"`)) || bytes.Contains(manifest, []byte("v2fly")) {
		t.Fatal("unexpected Core manifest", err)
	}
	// A historical run consumes the full advisory inventory, but its PRIVATE
	// bytes must be identical to Core on the same PRIVATE/IANA inputs.
	for _, id := range []string{"hydra", "v2fly", "loyalsoldier", "loyalsoldier-by"} {
		body, err := os.ReadFile(filepath.Join(raw, normalizedFiles["loyalsoldier-private"]))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(raw, normalizedFiles[id]), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(raw, normalizedFiles["w1zardz-ru"]), []byte("192.0.2.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err := ExtractNormalized(raw, legacy, "v42"); err != nil {
		t.Fatal(err)
	}
	coreBytes, err := os.ReadFile(filepath.Join(out, "private.cidr.gz"))
	if err != nil {
		t.Fatal(err)
	}
	legacyBytes, err := os.ReadFile(filepath.Join(legacy, "private.cidr.gz"))
	if err != nil || !bytes.Equal(coreBytes, legacyBytes) {
		t.Fatal("PRIVATE parity failed", err)
	}
	z, err := gzip.NewReader(bytes.NewReader(coreBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	body, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Fields(string(body)) {
		p, err := ParseStrictPrefix(line)
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{"192.0.0.9/32", "2001:db8::1/128"} {
			excluded, _ := ParseStrictPrefix(ip)
			if p.Contains(excluded.Addr()) {
				t.Fatalf("missing PRIVATE carve-out %s", ip)
			}
		}
	}
	if err := VerifyCoreNormalized(raw, out); err == nil {
		t.Fatal("Core accepted physical advisory files")
	}
}

func TestCoreNormalizedRejectsCorruption(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, raw, out string)
	}{
		{"missing raw", func(t *testing.T, raw, _ string) {
			mustRemove(t, filepath.Join(raw, normalizedFiles["iana-non-global"]))
		}},
		{"changed raw", func(t *testing.T, raw, _ string) {
			mustWrite(t, filepath.Join(raw, normalizedFiles["iana-non-global"]), []byte("192.0.2.0/24\n"))
		}},
		{"invalid raw", func(t *testing.T, raw, _ string) {
			mustWrite(t, filepath.Join(raw, normalizedFiles["iana-non-global"]), []byte("not-a-prefix\n"))
		}},
		{"missing set", func(t *testing.T, _, out string) { mustRemove(t, filepath.Join(out, "private.cidr.gz")) }},
		{"changed set", func(t *testing.T, _, out string) { mustWrite(t, filepath.Join(out, "private.cidr.gz"), []byte("bad")) }},
		{"symlink", func(t *testing.T, _, out string) {
			path := filepath.Join(out, "private.cidr.gz")
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "same")
			mustWrite(t, target, body)
			mustRemove(t, path)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"extra file", func(t *testing.T, _, out string) { mustWrite(t, filepath.Join(out, "extra"), nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := coreFixture(t)
			out := filepath.Join(t.TempDir(), "core")
			if err := ExtractCoreNormalized(raw, out); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, raw, out)
			if err := VerifyCoreNormalized(raw, out); err == nil {
				t.Fatal("accepted corruption")
			}
		})
	}
	for _, tc := range [][2]string{
		{`"status": "ok"`, `"status": "downloaded"`},
		{`"source_profile": "core-v42"`, `"source_profile": "core-v42", "source_profile": "core-v42"`},
		{`"source_profile": "core-v42"`, `"unknown": true, "source_profile": "core-v42"`},
		{`"path": "private.cidr.gz"`, `"path": "../private.cidr.gz"`},
		{`"normalized_bytes": `, `"normalized_bytes": 9`},
		{`"input_sha256": "`, `"input_sha256": "0`},
		{`"normalized_sha256": "`, `"normalized_sha256": "0`},
	} {
		t.Run(tc[0]+tc[1], func(t *testing.T) {
			raw := coreFixture(t)
			out := filepath.Join(t.TempDir(), "core")
			if err := ExtractCoreNormalized(raw, out); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(out, "manifest.json")
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			changed := strings.Replace(string(body), tc[0], tc[1], 1)
			if changed == string(body) {
				t.Fatal("fixture key missing")
			}
			mustWrite(t, path, []byte(changed))
			if err := VerifyCoreNormalized(raw, out); err == nil {
				t.Fatal("accepted manifest corruption")
			}
		})
	}
}

func mustWrite(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// The IANA-only Core input must preserve the historical PRIVATE space while
// continuing to verify the raw input inventory and normalized bytes.
func TestCoreNormalizedWithoutPrivateDAT(t *testing.T) {
	raw := coreFixture(t)
	old := filepath.Join(t.TempDir(), "old")
	if err := ExtractCoreNormalized(raw, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(raw, normalizedFiles["loyalsoldier-private"])); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(t.TempDir(), "next")
	if err := ExtractCoreNormalized(raw, next); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCoreNormalized(raw, next); err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(filepath.Join(old, "private.cidr.gz"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(next, "private.cidr.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("historical and IANA-only PRIVATE differ")
	}
	mustWrite(t, filepath.Join(raw, "unexpected.dat"), []byte("unexpected"))
	if err := VerifyCoreNormalized(raw, next); err == nil {
		t.Fatal("unexpected input accepted")
	}
}
