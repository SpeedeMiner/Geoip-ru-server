package upstream

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveBranchAndRelease(t *testing.T) {
	body := []byte("77.88.8.0/24\n")
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(body))
	_, _ = h.Write(body)
	blobSHA := hex.EncodeToString(h.Sum(nil))
	commitSHA := strings.Repeat("a", 40)
	treeSHA := strings.Repeat("b", 40)

	branchGroup := CatalogGroup{Repo: "owner/repo", Branch: "main", Files: map[string]string{"local.txt": "dir/file.txt"}}
	entries, err := Resolve(branchGroup, func(u string) (map[string]any, error) {
		switch {
		case strings.HasSuffix(u, "/branches/main"):
			return map[string]any{
				"commit": map[string]any{
					"sha":    commitSHA,
					"commit": map[string]any{"tree": map[string]any{"sha": treeSHA}},
				},
			}, nil
		case strings.HasSuffix(u, "/git/trees/"+treeSHA):
			return map[string]any{
				"sha": treeSHA, "truncated": false,
				"tree": []any{map[string]any{"path": "dir", "type": "tree", "sha": strings.Repeat("c", 40)}},
			}, nil
		case strings.HasSuffix(u, "/git/trees/"+strings.Repeat("c", 40)):
			return map[string]any{
				"sha": strings.Repeat("c", 40), "truncated": false,
				"tree": []any{map[string]any{"path": "file.txt", "type": "blob", "mode": "100644", "sha": blobSHA, "size": float64(len(body))}},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected URL %s", u)
		}
	})
	if err != nil || len(entries) != 1 || entries[0].GitHash != blobSHA {
		t.Fatalf("branch Resolve: entries=%+v err=%v", entries, err)
	}

	relSum := sha256.Sum256(body)
	relSHA := hex.EncodeToString(relSum[:])
	relGroup := CatalogGroup{Repo: "owner/repo", Release: "latest", Files: map[string]string{"out.dat": "geoip.dat"}}
	relEntries, err := Resolve(relGroup, func(u string) (map[string]any, error) {
		return map[string]any{
			"tag_name": "v1.0.0", "draft": false, "prerelease": false,
			"assets": []any{map[string]any{
				"name": "geoip.dat", "state": "uploaded",
				"browser_download_url": "https://github.com/owner/repo/releases/download/v1.0.0/geoip.dat",
				"digest":               "sha256:" + relSHA, "size": float64(len(body)),
			}},
		}, nil
	})
	if err != nil || len(relEntries) != 1 || relEntries[0].ReleaseHash != relSHA {
		t.Fatalf("release Resolve: entries=%+v err=%v", relEntries, err)
	}
}

func TestConditionalMetadata304AndNoStore(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	out := filepath.Join(dir, "meta.json")
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	// First fetch: 200 with ETag.
	if err := ConditionalMetadata("https://api.github.com/repos/a/b", out, cacheDir, func(u, o string, cond map[string]string) (int, map[string]string, error) {
		if len(cond) != 0 {
			t.Fatalf("unexpected conditional headers: %v", cond)
		}
		_ = os.WriteFile(o, []byte(`{"ok":true}`), 0o600)
		return http.StatusOK, map[string]string{"etag": `"v1"`}, nil
	}, clock); err != nil {
		t.Fatal(err)
	}

	// Second fetch within TTL: 304 serves cached body.
	_ = os.Remove(out)
	if err := ConditionalMetadata("https://api.github.com/repos/a/b", out, cacheDir, func(u, o string, cond map[string]string) (int, map[string]string, error) {
		if cond["If-None-Match"] != `"v1"` {
			t.Fatalf("expected If-None-Match, got %v", cond)
		}
		return http.StatusNotModified, map[string]string{"etag": `"v1"`}, nil
	}, clock); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if string(b) != `{"ok":true}` {
		t.Fatalf("unexpected body: %q", string(b))
	}

	// Expired 304 must fail closed.
	now = now.Add(MaxValidatorAge + time.Second)
	if err := ConditionalMetadata("https://api.github.com/repos/a/b", out, cacheDir, func(u, o string, cond map[string]string) (int, map[string]string, error) {
		return http.StatusNotModified, map[string]string{"etag": `"v1"`}, nil
	}, clock); err == nil {
		t.Fatal("expected error for expired 304")
	}
}

func TestFetchLocked(t *testing.T) {
	dir := t.TempDir()
	data := []byte("hello locked")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	lockPath := filepath.Join(dir, "lock.json")
	provPath := filepath.Join(dir, "prov.tsv")
	raw, _ := json.Marshal(map[string]LockedSourceSpec{
		"sample.txt": {
			URL:    "https://raw.githubusercontent.com/o/r/" + strings.Repeat("a", 40) + "/sample.txt",
			SHA256: sha, Bytes: int64(len(data)),
		},
	})
	_ = os.WriteFile(lockPath, raw, 0o644)
	if err := FetchLocked(lockPath, provPath, dir, func(u, o string, capBytes int64, meta bool) error {
		return os.WriteFile(o, data, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	prov, _ := os.ReadFile(provPath)
	if !strings.Contains(string(prov), "LOCKED sample.txt\tsample.txt\t") {
		t.Fatalf("unexpected provenance: %q", string(prov))
	}

	// Unversioned URL rejected.
	badRaw, _ := json.Marshal(map[string]LockedSourceSpec{
		"sample.txt": {
			URL:    "https://github.com/o/r/releases/download/latest/sample.txt",
			SHA256: sha, Bytes: int64(len(data)),
		},
	})
	_ = os.WriteFile(lockPath, badRaw, 0o644)
	if err := FetchLocked(lockPath, provPath, dir, nil); err == nil {
		t.Fatal("expected error for unversioned /latest/ URL")
	}
}

func TestValidateAntifilterAndNotErrorPage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ip.lst")
	_ = os.WriteFile(p, []byte("<html>error</html>"), 0o644)
	if err := ValidateNotErrorPage(p); err == nil {
		t.Fatal("expected error for HTML page")
	}
	_ = os.WriteFile(p, []byte("1.2.3.4\n5.6.7.8\n"), 0o644)
	if err := ValidateNotErrorPage(p); err != nil {
		t.Fatal(err)
	}
	valid, usable, err := ValidateAntifilter(p, "ip", 2)
	if err != nil || valid != 2 || usable != 2 {
		t.Fatalf("ValidateAntifilter: valid=%d usable=%d err=%v", valid, usable, err)
	}
	if _, _, err := ValidateAntifilter(p, "ip", 3); err == nil {
		t.Fatal("expected error below minimum")
	}
}

func TestValidateServiceInventory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "inv.tsv")
	content := strings.Join(serviceInventoryHeader, "\t") + "\n" +
		"Example\texample.ru\t-\tOFFICIAL_DOMAIN\t2026-01-01\thttps://example.ru/about\tLOCAL_CRITICAL\tDOMAIN_REVIEW\n"
	_ = os.WriteFile(p, []byte(content), 0o644)
	rows, err := ReadServiceInventory(p, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || len(rows) != 1 {
		t.Fatalf("ReadServiceInventory: rows=%v err=%v", rows, err)
	}
	rep := FormatServiceInventoryReport(rows)
	if !strings.Contains(rep, "| Example | `example.ru` |") {
		t.Fatalf("unexpected report: %s", rep)
	}
}

func TestDiagnosticAdvisoryUnavailable(t *testing.T) {
	dir := t.TempDir()
	cat := filepath.Join(dir, "catalog.json")
	prov := filepath.Join(dir, "prov.tsv")
	groups := []CatalogGroup{
		{Repo: "DigneZzZ/routing", Branch: "main", Files: map[string]string{"digne-geoip.dat": "v2ray/geoip.dat"}},
	}
	raw, _ := json.Marshal(groups)
	_ = os.WriteFile(cat, raw, 0o644)
	err := Fetch(FetchOptions{
		CatalogPath:    cat,
		ProvenancePath: prov,
		RootDir:        dir,
		Profile:        "legacy",
		Transfer: func(u, o string, capBytes int64, meta bool) error {
			return &TransferError{URL: u}
		},
	})
	if err != nil {
		t.Fatalf("advisory outage should produce placeholder, got err: %v", err)
	}
	provText, _ := os.ReadFile(prov)
	if !strings.Contains(string(provText), DiagnosticUnavailableStatus) {
		t.Fatalf("expected diagnostic-unavailable status in provenance: %q", string(provText))
	}
	ph, _ := os.ReadFile(filepath.Join(dir, "digne-geoip.dat"))
	if string(ph) != string(Placeholder(AdvisoryURL("digne-geoip.dat"))) {
		t.Fatalf("unexpected placeholder: %q", string(ph))
	}
}

func TestValidateRIRRejectsInvalidResourceRanges(t *testing.T) {
	const header = "2|ripencc|1|3|20261216|20261216|+0000\n" +
		"ripencc|*|asn|*|1|summary\nripencc|*|ipv4|*|1|summary\nripencc|*|ipv6|*|1|summary\n"
	const records = "ripencc|RU|asn|4294967295|1|20261216|assigned\n" +
		"ripencc|RU|ipv4|255.255.255.0|256|20261216|allocated\n" +
		"ripencc|RU|ipv6|2001:db8::|32|20261216|allocated\n"
	for _, tc := range []struct {
		name, old, replacement string
		valid                  bool
	}{
		{"last IPv4 and ASN", "", "", true},
		{"IPv4 overflows", "255.255.255.0|256", "255.255.255.0|257", false},
		{"IPv4 excessive count", "255.255.255.0|256", "255.255.255.0|18446744073709551615", false},
		{"IPv4 default", "255.255.255.0|256", "0.0.0.0|4294967296", false},
		{"nonregional IPv4 overflow", "RU|ipv4|255.255.255.0|256", "DE|ipv4|255.255.255.0|257", false},
		{"invalid legacy IPv4", "RU|ipv4|255.255.255.0|256|20261216|allocated", "RU|ipv4|invalid|256|20261216|legacy", false},
		{"IPv6 host bits", "2001:db8::|32", "2001:db8::1|32", false},
		{"IPv6 zone", "2001:db8::|32", "2001:db8::%eth0|32", false},
		{"nonregional IPv6 host bits", "RU|ipv6|2001:db8::|32", "DE|ipv6|2001:db8::1|32", false},
		{"ASN overflow", "4294967295|1", "4294967295|2", false},
		{"ASN reserved zero", "RU|asn|4294967295|1|20261216|assigned", "|asn|0|1|20261216|reserved", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "delegated")
			if err := os.WriteFile(path, []byte(header+strings.Replace(records, tc.old, tc.replacement, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			n, err := ValidateRIR(path, "ripencc", 3, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
			if tc.valid && (err != nil || n != 3) || !tc.valid && err == nil {
				t.Fatalf("ValidateRIR = %d, %v; valid=%t", n, err, tc.valid)
			}
		})
	}
}
