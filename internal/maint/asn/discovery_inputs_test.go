package asn

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func gzipBytes(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeTestRISArchive(t *testing.T, releaseDir, v4Body, v6Body string) {
	t.Helper()
	v4GZ := gzipBytes(t, v4Body)
	v6GZ := gzipBytes(t, v6Body)
	manifestObj := map[string]any{
		"schema":           1,
		"min_peers_seeing": 5,
		"sources": map[string]any{
			"4": map[string]any{
				"status": "available",
				"url":    "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
				"bytes":  len(v4GZ),
				"sha256": sha256HexBytes(v4GZ),
			},
			"6": map[string]any{
				"status": "available",
				"url":    "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
				"bytes":  len(v6GZ),
				"sha256": sha256HexBytes(v6GZ),
			},
		},
	}
	manifestBytes, err := json.Marshal(manifestObj)
	if err != nil {
		t.Fatal(err)
	}

	archivePath := filepath.Join(releaseDir, "v41-riswhois-inputs.tar.gz")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	tw := tar.NewWriter(zw)
	for _, member := range []struct {
		name string
		data []byte
	}{
		{"riswhois-manifest.json", manifestBytes},
		{"riswhoisdump.IPv4.gz", v4GZ},
		{"riswhoisdump.IPv6.gz", v6GZ},
	} {
		hdr := &tar.Header{
			Name: member.name,
			Mode: 0o600,
			Size: int64(len(member.data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeMinimalDiscoveryDataDir(t *testing.T, dir string) {
	t.Helper()
	files := map[string]string{
		"v41-global-infrastructure-asns.tsv": "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.test/13335\n",
		"geoip_RU_company_asns.tsv":          "# test corporate registry\n# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64512\tAcmeCorp\tAcme LLC\thttps://example.test/64512\n",
		"geoip_RU_company_asn_policy.tsv":    "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tAcmeCorp\ttest\n",
		"v42-verified-service-overlay.tsv":   "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64513\tOverlaySvc\tRU\ttest\t2026-01-01\thttps://example.test/64513\t-\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrepareDiscoveryInputsBGP(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	releaseDir := filepath.Join(tmp, "release")
	outDir := filepath.Join(tmp, "out")
	for _, d := range []string{dataDir, releaseDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeMinimalDiscoveryDataDir(t, dataDir)

	// Baseline: AS64512 previously originated 198.51.100.0/24.
	baselineIn := filepath.Join(tmp, "bgp_baseline_prev.json")
	baselineDoc := bgpBaselineStateDoc{
		Schema:      bgpBaselineStateSchema,
		GeneratedAt: "2026-12-01T00:00:00Z",
		Entries: []BGPPrefixOrigin{
			{Prefix: "198.51.100.0/24", OriginASN: 64512, Source: "ripe-ris"},
		},
	}
	rawBase, err := json.Marshal(baselineDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baselineIn, rawBase, 0o644); err != nil {
		t.Fatal(err)
	}

	// Current RIS:
	// - 198.51.100.0/24 changed origin from AS64512 -> AS64550 (unknown)
	// - 203.0.113.0/24 is a new route originated by known AS64512
	// - 192.0.2.0/24 is unrelated (AS64599) and must be filtered out
	// - 2001:db8:1::/48 is a new IPv6 route for known AS64512
	v4 := strings.Join([]string{
		"64550\t198.51.100.0/24\t10",
		"64512\t203.0.113.0/24\t10",
		"64599\t192.0.2.0/24\t10",
	}, "\n") + "\n"
	v6 := "64512\t2001:db8:1::/48\t10\n"
	writeTestRISArchive(t, releaseDir, v4, v6)

	var stderr bytes.Buffer
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	res, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		DataDir:       dataDir,
		ReleaseDir:    releaseDir,
		BGPBaselineIn: baselineIn,
		OutDir:        outDir,
		Stderr:        &stderr,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("PrepareDiscoveryInputs: %v", err)
	}
	if res.BGPBaselineCount != 1 || res.BGPCurrentCount != 3 || res.BGPNextBaselineCount != 2 {
		t.Fatalf("unexpected counts: %+v (stderr=%s)", res, stderr.String())
	}

	// Verify bgp_next_baseline.json is a strict JSON object with only known ASNs.
	rawNext, err := os.ReadFile(filepath.Join(outDir, "bgp_next_baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStateJSONStrict(rawNext); err != nil {
		t.Fatalf("bgp_next_baseline.json failed DecodeStateJSONStrict: %v", err)
	}

	var baseline, current []BGPPrefixOrigin
	bBytes, err := os.ReadFile(filepath.Join(outDir, "bgp_baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	cBytes, err := os.ReadFile(filepath.Join(outDir, "bgp_current.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(bBytes, &baseline); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cBytes, &current); err != nil {
		t.Fatal(err)
	}

	known := map[uint32]bool{64512: true, 64513: true}
	knownGroups := map[uint32]string{64512: "AcmeCorp"}
	candidates, err := DiscoverBGPNewRoutesAndOriginChanges(baseline, current, known, nil, knownGroups)
	if err != nil {
		t.Fatalf("DiscoverBGPNewRoutesAndOriginChanges: %v", err)
	}
	byASN := map[uint32]DiscoveryCandidateInput{}
	for _, c := range candidates {
		byASN[c.ASN] = c
	}
	if _, ok := byASN[64512]; !ok {
		t.Fatalf("expected new route candidate for AS64512, got %+v", candidates)
	}
	originChange, ok := byASN[64550]
	if !ok {
		t.Fatalf("expected origin change candidate for AS64550, got %+v", candidates)
	}
	if originChange.PresumedGroup != "AcmeCorp" {
		t.Fatalf("expected inherited group AcmeCorp, got %q", originChange.PresumedGroup)
	}
}

func TestPrepareDiscoveryInputsRIRTransfers(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); got != discoveryInputsUserAgent {
			t.Errorf("User-Agent = %q, want %q", got, discoveryInputsUserAgent)
		}
		switch r.URL.Path {
		case "/ok.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"transfers": [
					{
						"transfer_date": "2026-12-01T19:00:00Z",
						"asns": {"transfer_set": [{"start": 64570, "end": 64570}]},
						"recipient_organization": {"name": "RU Test Org", "country_code": "RU"}
					},
					{
						"transfer_date": "2026-12-10T19:00:00Z",
						"ip4nets": {"transfer_set": [{"start_address": "198.51.100.0", "end_address": "198.51.100.255"}]},
						"recipient_organization": {"name": "RU Net LLC", "country_code": "RU"}
					},
					{
						"transfer_date": "2026-01-01T19:00:00Z",
						"asns": {"transfer_set": [{"start": 64571, "end": 64571}]},
						"recipient_organization": {"name": "Old Org", "country_code": "RU"}
					}
				]
			}`))
		case "/fail.json":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Happy path: recent ASN + IPv4 included, old ASN excluded.
	outOK := t.TempDir()
	var stderrOK bytes.Buffer
	res, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		OutDir:             outOK,
		RIRTransfersURL:    srv.URL + "/ok.json",
		TransferWindowDays: 90,
		HTTPClient:         srv.Client(),
		Stderr:             &stderrOK,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("PrepareDiscoveryInputs: %v", err)
	}
	if res.RIRTransferCount != 2 {
		t.Fatalf("expected 2 recent transfers, got %d (warnings=%v)", res.RIRTransferCount, res.Warnings)
	}
	raw, err := os.ReadFile(filepath.Join(outOK, "rir_transfers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []RIRTransferRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("unexpected records: %+v", records)
	}
	if records[0].Registry != "ripencc" || records[0].ResourceType != "asn" || records[0].RecipientASN != 64570 {
		t.Fatalf("unexpected ASN record: %+v", records[0])
	}
	if records[1].Registry != "ripencc" || records[1].ResourceType != "ipv4" || records[1].Resource != "198.51.100.0/24" {
		t.Fatalf("unexpected IPv4 record: %+v", records[1])
	}

	// Fallback path: HTTP 500 logs warning, returns nil error, does not create file.
	outFail := t.TempDir()
	var stderrFail bytes.Buffer
	resFail, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		OutDir:             outFail,
		RIRTransfersURL:    srv.URL + "/fail.json",
		TransferWindowDays: 90,
		HTTPClient:         srv.Client(),
		Stderr:             &stderrFail,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("expected soft fallback on HTTP 500, got error: %v", err)
	}
	if resFail.RIRTransferCount != 0 || len(resFail.Warnings) == 0 {
		t.Fatalf("expected warning on HTTP 500, got %+v", resFail)
	}
	if _, err := os.Stat(filepath.Join(outFail, "rir_transfers.json")); !os.IsNotExist(err) {
		t.Fatalf("rir_transfers.json must not be created on HTTP 500")
	}
}

func TestRepoOfficialPublicationsCatalogValid(t *testing.T) {
	dataDir := filepath.Join("..", "..", "..", ".github", "data")
	rows, err := readPublicationsCatalog(filepath.Join(dataDir, "v42-official-publications.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("official publications catalog is empty")
	}

	globalPath := filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv")
	globalFile, err := os.Open(globalPath)
	if err != nil {
		t.Fatal(err)
	}
	defer globalFile.Close()
	reader := csv.NewReader(globalFile)
	reader.Comma = '\t'
	reader.Comment = '#'
	globalRows, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("read %s: %v", globalPath, err)
	}
	if len(globalRows) < 2 || globalRows[0][0] != "ASN" {
		t.Fatalf("%s must have an ASN header and at least one data row", globalPath)
	}
	globalASNs := make(map[uint32]bool, len(globalRows)-1)
	for _, row := range globalRows[1:] {
		value, err := bgpindex.ParseASNToken(row[0])
		if err != nil {
			t.Fatalf("%s: invalid ASN %q: %v", globalPath, row[0], err)
		}
		globalASNs[value] = true
	}

	type publicationKey struct {
		ASN     uint32
		Country string
		URL     string
	}
	seen := make(map[publicationKey]bool, len(rows))
	for _, row := range rows {
		if err := validateHTTPSURL(row.URL); err != nil {
			t.Errorf("%s: invalid URL %q: %v", row.Provider, row.URL, err)
		}
		switch row.Format {
		case "cidr", "geofeed", "json":
		default:
			t.Errorf("%s: unsupported format %q", row.Provider, row.Format)
		}
		key := publicationKey{ASN: row.ASN, Country: row.Country, URL: row.URL}
		if seen[key] {
			t.Errorf("%s: duplicate publication for AS%d, %s, %s", row.Provider, row.ASN, row.Country, row.URL)
		}
		seen[key] = true
		if globalASNs[row.ASN] {
			t.Errorf("%s: AS%d is listed in the global infrastructure ASN catalog", row.Provider, row.ASN)
		}
	}
}

func TestPrepareDiscoveryInputsOfficialPublications(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); got != discoveryInputsUserAgent {
			t.Errorf("User-Agent = %q, want %q", got, discoveryInputsUserAgent)
		}
		switch r.URL.Path {
		case "/cidr.txt":
			_, _ = w.Write([]byte("# comment\n198.51.100.0/24\n2001:db8:2::/48\n"))
		case "/ranges.json":
			_, _ = w.Write([]byte(`{"prefixes":["203.0.113.0/24"]}`))
		case "/broken.txt":
			http.Error(w, "unavailable", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	catalog := filepath.Join(tmp, "pubs.tsv")
	content := strings.Join([]string{
		"provider\tcategory\tcountry\tformat\tasn\turl",
		"Good CIDR\tRU_CLOUD\tRU\tcidr\tAS64580\t" + srv.URL + "/cidr.txt",
		"Broken Feed\tRU_CLOUD\tRU\tcidr\tAS64581\t" + srv.URL + "/broken.txt",
		"Good JSON\tRU_CDN_DDOS\tRU\tjson\tAS64582\t" + srv.URL + "/ranges.json",
	}, "\n") + "\n"
	if err := os.WriteFile(catalog, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "out")
	var stderr bytes.Buffer
	res, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		OutDir:              outDir,
		PublicationsCatalog: catalog,
		HTTPClient:          srv.Client(),
		Stderr:              &stderr,
	})
	if err != nil {
		t.Fatalf("PrepareDiscoveryInputs: %v", err)
	}
	if res.OfficialPublicationCount != 2 {
		t.Fatalf("expected 2 publications, got %d (stderr=%s)", res.OfficialPublicationCount, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Broken Feed") {
		t.Fatalf("expected warning for Broken Feed, got %q", stderr.String())
	}

	pubsDir := filepath.Join(outDir, "official-publications")
	pubs, err := loadOfficialPublicationsDir(pubsDir)
	if err != nil {
		t.Fatalf("loadOfficialPublicationsDir: %v", err)
	}
	if len(pubs) != 2 {
		t.Fatalf("expected 2 loaded publications, got %d", len(pubs))
	}
	candidates, err := DiscoverOfficialPublications(pubs, nil, nil)
	if err != nil {
		t.Fatalf("DiscoverOfficialPublications: %v", err)
	}
	if len(candidates) != 2 {
		t.Fatalf("expected 2 discovery candidates, got %+v", candidates)
	}

	// All failing feeds must not create an empty manifest.json.
	allFailCatalog := filepath.Join(tmp, "all-fail.tsv")
	allFailContent := "provider\tcategory\tcountry\tformat\tasn\turl\nBroken Only\tRU_CLOUD\tRU\tcidr\tAS64581\t" + srv.URL + "/broken.txt\n"
	if err := os.WriteFile(allFailCatalog, []byte(allFailContent), 0o644); err != nil {
		t.Fatal(err)
	}
	outEmpty := filepath.Join(tmp, "out-empty")
	var stderrEmpty bytes.Buffer
	resEmpty, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		OutDir:              outEmpty,
		PublicationsCatalog: allFailCatalog,
		HTTPClient:          srv.Client(),
		Stderr:              &stderrEmpty,
	})
	if err != nil {
		t.Fatalf("PrepareDiscoveryInputs all-fail: %v", err)
	}
	if resEmpty.OfficialPublicationCount != 0 {
		t.Fatalf("expected 0 publications, got %d", resEmpty.OfficialPublicationCount)
	}
	if _, err := os.Stat(filepath.Join(outEmpty, "official-publications", "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("manifest.json must not be created when no publications succeeded")
	}
}

func TestPrepareDiscoveryInputsRejectsHTTPRedirectDowngrade(t *testing.T) {
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"transfers": [
					{
						"transfer_date": "2026-12-01T19:00:00Z",
						"asns": {"transfer_set": [{"start": 64570, "end": 64570}]},
						"recipient_organization": {"name": "RU Test Org", "country_code": "RU"}
					}
				]
			}`))
		case "/cidr.txt":
			_, _ = w.Write([]byte("198.51.100.0/24\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer plainSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/transfers.json":
			http.Redirect(w, r, plainSrv.URL+"/ok.json", http.StatusFound)
		case "/cidr.txt":
			http.Redirect(w, r, plainSrv.URL+"/cidr.txt", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	tmp := t.TempDir()
	catalog := filepath.Join(tmp, "pubs.tsv")
	content := strings.Join([]string{
		"provider\tcategory\tcountry\tformat\tasn\turl",
		"Downgraded Feed\tRU_CLOUD\tRU\tcidr\tAS64580\t" + tlsSrv.URL + "/cidr.txt",
	}, "\n") + "\n"
	if err := os.WriteFile(catalog, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "out")
	var stderr bytes.Buffer
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	res, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		OutDir:              outDir,
		RIRTransfersURL:     tlsSrv.URL + "/transfers.json",
		PublicationsCatalog: catalog,
		TransferWindowDays:  90,
		HTTPClient:          tlsSrv.Client(),
		Stderr:              &stderr,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("PrepareDiscoveryInputs: %v", err)
	}
	if res.RIRTransferCount != 0 {
		t.Fatalf("expected 0 transfers on https->http redirect, got %d", res.RIRTransferCount)
	}
	if res.OfficialPublicationCount != 0 {
		t.Fatalf("expected 0 publications on https->http redirect, got %d", res.OfficialPublicationCount)
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected at least 2 warnings, got %+v", res.Warnings)
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "https") {
		t.Fatalf("expected stderr warning to mention https, got %q", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, "rir_transfers.json")); !os.IsNotExist(err) {
		t.Fatalf("rir_transfers.json must not be created on https->http redirect")
	}
	if _, err := os.Stat(filepath.Join(outDir, "official-publications", "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("official-publications/manifest.json must not be created on https->http redirect")
	}
}

func TestPrepareDiscoveryInputsBGPBaselineGeneratedAtStability(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	releaseDir1 := filepath.Join(tmp, "release1")
	releaseDir2 := filepath.Join(tmp, "release2")
	outDir1 := filepath.Join(tmp, "out1")
	outDir2 := filepath.Join(tmp, "out2")
	for _, d := range []string{dataDir, releaseDir1, releaseDir2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeMinimalDiscoveryDataDir(t, dataDir)

	prevGeneratedAt := "2026-12-01T00:00:00Z"
	baselineIn := filepath.Join(tmp, "bgp_baseline_prev.json")
	baselineDoc := bgpBaselineStateDoc{
		Schema:      bgpBaselineStateSchema,
		GeneratedAt: prevGeneratedAt,
		Entries: []BGPPrefixOrigin{
			{Prefix: "198.51.100.0/24", OriginASN: 64512, Source: "ripe-ris"},
			{Prefix: "2001:db8:1::/48", OriginASN: 64512, Source: "ripe-ris"},
		},
	}
	rawBase, err := json.Marshal(baselineDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baselineIn, rawBase, 0o644); err != nil {
		t.Fatal(err)
	}

	writeTestRISArchive(t, releaseDir1, "64512\t198.51.100.0/24\t10\n", "64512\t2001:db8:1::/48\t10\n")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	var stderr1 bytes.Buffer
	if _, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		DataDir:       dataDir,
		ReleaseDir:    releaseDir1,
		BGPBaselineIn: baselineIn,
		OutDir:        outDir1,
		Stderr:        &stderr1,
		Now:           func() time.Time { return now },
	}); err != nil {
		t.Fatalf("PrepareDiscoveryInputs unchanged: %v", err)
	}
	rawNext1, err := os.ReadFile(filepath.Join(outDir1, "bgp_next_baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	var next1 bgpBaselineStateDoc
	if err := json.Unmarshal(rawNext1, &next1); err != nil {
		t.Fatal(err)
	}
	if next1.GeneratedAt != prevGeneratedAt {
		t.Fatalf("expected unchanged baseline to preserve generated_at %q, got %q", prevGeneratedAt, next1.GeneratedAt)
	}

	v4Changed := strings.Join([]string{
		"64512\t198.51.100.0/24\t10",
		"64512\t203.0.113.0/24\t10",
	}, "\n") + "\n"
	writeTestRISArchive(t, releaseDir2, v4Changed, "64512\t2001:db8:1::/48\t10\n")

	var stderr2 bytes.Buffer
	if _, err := PrepareDiscoveryInputs(PrepareDiscoveryInputsOptions{
		DataDir:       dataDir,
		ReleaseDir:    releaseDir2,
		BGPBaselineIn: baselineIn,
		OutDir:        outDir2,
		Stderr:        &stderr2,
		Now:           func() time.Time { return now },
	}); err != nil {
		t.Fatalf("PrepareDiscoveryInputs changed: %v", err)
	}
	rawNext2, err := os.ReadFile(filepath.Join(outDir2, "bgp_next_baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	var next2 bgpBaselineStateDoc
	if err := json.Unmarshal(rawNext2, &next2); err != nil {
		t.Fatal(err)
	}
	wantNow := now.UTC().Format(time.RFC3339)
	if next2.GeneratedAt != wantNow {
		t.Fatalf("expected changed baseline to update generated_at to %q, got %q", wantNow, next2.GeneratedAt)
	}
}
