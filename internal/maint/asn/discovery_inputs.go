package asn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	discoveryInputsUserAgent = "Geoip-ru-server-v42-audit/1.0"
	// DefaultRIRTransfersURL is the default RIPE NCC transfers feed URL.
	DefaultRIRTransfersURL = "https://ftp.ripe.net/ripe/stats/transfers/transfers_latest.json"
	// DefaultTransferWindowDays is the default lookback window for RIR transfers.
	DefaultTransferWindowDays = 90
	// DefaultDiscoveryHTTPTimeout is the default timeout per HTTPS fetch.
	DefaultDiscoveryHTTPTimeout = 30 * time.Second

	// bgpBaselineStateSchema identifies wrapped bgp_baseline_prev.json documents
	// stored on the v42-maintenance-state branch (DecodeStateJSONStrict requires
	// a top-level JSON object).
	bgpBaselineStateSchema = "v42-bgp-baseline-v1"

	// defaultMaxRIRTransfersBytes bounds streaming download of transfers_latest.json.
	// Live RIPE transfers_latest.json is ~33.4 MiB (35,015,177 bytes).
	defaultMaxRIRTransfersBytes int64 = 64 << 20
	defaultMaxPublicationBytes  int64 = 4 << 20
	maxASNTransferRange               = 1024
)

// PrepareDiscoveryInputsOptions configures advisory preparation of BGP, RIR
// transfer, and official publication inputs for maint asn-audit.
type PrepareDiscoveryInputsOptions struct {
	DataDir              string
	ReleaseDir           string
	BGPBaselineIn        string
	OutDir               string
	RIRTransfersURL      string
	PublicationsCatalog  string
	TransferWindowDays   int
	HTTPTimeout          time.Duration
	Stderr               io.Writer
	HTTPClient           *http.Client
	Now                  func() time.Time
	MaxRIRTransfersBytes int64
	MaxPublicationBytes  int64
}

// PrepareDiscoveryInputsResult summarizes the generated discovery input counts
// and any non-fatal warnings emitted by individual generators.
type PrepareDiscoveryInputsResult struct {
	BGPCurrentCount          int      `json:"bgp_current_count"`
	BGPBaselineCount         int      `json:"bgp_baseline_count"`
	BGPNextBaselineCount     int      `json:"bgp_next_baseline_count"`
	RIRTransferCount         int      `json:"rir_transfer_count"`
	OfficialPublicationCount int      `json:"official_publication_count"`
	Warnings                 []string `json:"warnings,omitempty"`
}

type bgpBaselineStateDoc struct {
	Schema      string            `json:"schema"`
	GeneratedAt string            `json:"generated_at"`
	Entries     []BGPPrefixOrigin `json:"entries"`
}

type officialPublicationManifestEntry struct {
	Provider string `json:"provider"`
	Category string `json:"category,omitempty"`
	Country  string `json:"country,omitempty"`
	Format   string `json:"format"`
	ASN      uint32 `json:"asn"`
	File     string `json:"file"`
}

type officialPublicationCatalogRow struct {
	Provider string
	Category string
	Country  string
	Format   string
	ASN      uint32
	URL      string
}

// PrepareDiscoveryInputs runs three independent advisory generators (BGP, RIR
// transfers, official publications). Failure in any single generator emits a
// warning to stderr and does not abort the remaining generators.
func PrepareDiscoveryInputs(opts PrepareDiscoveryInputsOptions) (PrepareDiscoveryInputsResult, error) {
	if strings.TrimSpace(opts.OutDir) == "" {
		return PrepareDiscoveryInputsResult{}, fmt.Errorf("--out-dir is required")
	}
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return PrepareDiscoveryInputsResult{}, fmt.Errorf("create out-dir: %w", err)
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	windowDays := opts.TransferWindowDays
	if windowDays <= 0 {
		windowDays = DefaultTransferWindowDays
	}
	httpTimeout := opts.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = DefaultDiscoveryHTTPTimeout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	maxRIRBytes := opts.MaxRIRTransfersBytes
	if maxRIRBytes <= 0 {
		maxRIRBytes = defaultMaxRIRTransfersBytes
	}
	maxPubBytes := opts.MaxPublicationBytes
	if maxPubBytes <= 0 {
		maxPubBytes = defaultMaxPublicationBytes
	}
	client := wrapDiscoveryHTTPClient(opts.HTTPClient, httpTimeout)

	var res PrepareDiscoveryInputsResult
	warn := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		res.Warnings = append(res.Warnings, msg)
		fmt.Fprintf(stderr, "warning: %s\n", msg)
	}

	// Generator 1: BGP current/baseline/next-baseline snapshots from RIS.
	prefixOrigins, bgpCur, bgpBase, bgpNext, bgpErr := prepareBGPInputs(dataDir, opts.ReleaseDir, opts.BGPBaselineIn, opts.OutDir, now, warn)
	if bgpErr != nil {
		warn("BGP discovery input preparation failed: %v", bgpErr)
	} else {
		res.BGPCurrentCount = bgpCur
		res.BGPBaselineCount = bgpBase
		res.BGPNextBaselineCount = bgpNext
	}

	// Generator 2: RIR transfers from RIPE NCC transfers_latest.json.
	if rirURL := strings.TrimSpace(opts.RIRTransfersURL); rirURL != "" {
		rirCount, rirErr := prepareRIRTransfersInput(client, rirURL, httpTimeout, maxRIRBytes, windowDays, now, opts.OutDir, prefixOrigins)
		if rirErr != nil {
			warn("RIR transfers discovery input preparation failed: %v", rirErr)
		} else {
			res.RIRTransferCount = rirCount
		}
	}

	// Generator 3: Official provider publications catalog.
	if catalogPath := strings.TrimSpace(opts.PublicationsCatalog); catalogPath != "" {
		pubCount, pubErr := prepareOfficialPublicationsInput(client, catalogPath, httpTimeout, maxPubBytes, opts.OutDir, warn)
		if pubErr != nil {
			warn("official publications discovery input preparation failed: %v", pubErr)
		} else {
			res.OfficialPublicationCount = pubCount
		}
	}

	return res, nil
}

func wrapDiscoveryHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	var c http.Client
	if base == nil {
		c = http.Client{Timeout: timeout}
	} else {
		c = *base
	}
	origCheck := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if err := validateHTTPSURL(req.URL.String()); err != nil {
			return fmt.Errorf("redirect rejected: %w", err)
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	return &c
}

func bgpPrefixOriginsEqual(a, b []BGPPrefixOrigin) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortBGPPrefixOrigins(entries []BGPPrefixOrigin) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Prefix != entries[j].Prefix {
			return entries[i].Prefix < entries[j].Prefix
		}
		if entries[i].OriginASN != entries[j].OriginASN {
			return entries[i].OriginASN < entries[j].OriginASN
		}
		return entries[i].Source < entries[j].Source
	})
}

func loadBGPBaselineEntries(path string) ([]BGPPrefixOrigin, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "", fmt.Errorf("empty baseline file")
	}
	var rawEntries []BGPPrefixOrigin
	var generatedAt string
	if trimmed[0] == '{' {
		var doc bgpBaselineStateDoc
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, "", fmt.Errorf("parse baseline object: %w", err)
		}
		generatedAt = strings.TrimSpace(doc.GeneratedAt)
		rawEntries = doc.Entries
	} else if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawEntries); err != nil {
			return nil, "", fmt.Errorf("parse baseline array: %w", err)
		}
	} else {
		return nil, "", fmt.Errorf("baseline JSON must be an object or array")
	}

	seen := map[BGPPrefixOrigin]bool{}
	out := make([]BGPPrefixOrigin, 0, len(rawEntries))
	for _, e := range rawEntries {
		if e.OriginASN == 0 {
			continue
		}
		p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(e.Prefix))
		if err != nil || p.Bits() == 0 {
			continue
		}
		src := strings.TrimSpace(e.Source)
		if src == "" {
			src = "ripe-ris"
		}
		norm := BGPPrefixOrigin{
			Prefix:    p.String(),
			OriginASN: e.OriginASN,
			Source:    src,
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sortBGPPrefixOrigins(out)
	return out, generatedAt, nil
}

func prepareBGPInputs(dataDir, releaseDir, baselineIn, outDir string, now time.Time, warn func(string, ...any)) (map[string]uint32, int, int, int, error) {
	if strings.TrimSpace(releaseDir) == "" {
		return nil, 0, 0, 0, fmt.Errorf("--release-dir is required for BGP input preparation")
	}
	targets, _, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("read ASN monitor targets: %w", err)
	}
	known := make(map[uint32]bool, len(targets))
	for _, t := range targets {
		known[t.asn] = true
	}

	baselinePrefixes := map[string]bool{}
	baselineCount := 0
	var prevBaselineEntries []BGPPrefixOrigin
	var prevGeneratedAt string
	hasPrevBaseline := false
	if baselineIn = strings.TrimSpace(baselineIn); baselineIn != "" {
		if _, statErr := os.Stat(baselineIn); statErr == nil {
			entries, genAt, bErr := loadBGPBaselineEntries(baselineIn)
			if bErr != nil {
				warn("ignoring invalid BGP baseline %s: %v", baselineIn, bErr)
			} else {
				prevBaselineEntries = entries
				prevGeneratedAt = genAt
				hasPrevBaseline = true
				for _, e := range entries {
					baselinePrefixes[e.Prefix] = true
				}
				if err := fileutil.WriteJSONAtomic(filepath.Join(outDir, "bgp_baseline.json"), entries, 0o644); err != nil {
					return nil, 0, 0, 0, fmt.Errorf("write bgp_baseline.json: %w", err)
				}
				baselineCount = len(entries)
			}
		} else if !os.IsNotExist(statErr) {
			warn("cannot stat BGP baseline %s: %v", baselineIn, statErr)
		}
	}

	risDir := releaseDir
	archive := filepath.Join(releaseDir, corporateRISArchive)
	if _, err := os.Stat(archive); err == nil {
		tmp, err := os.MkdirTemp("", "v42-discovery-ris-*")
		if err != nil {
			return nil, 0, baselineCount, 0, err
		}
		defer os.RemoveAll(tmp)
		digest, _, err := replay.SHA256File(archive)
		if err != nil {
			return nil, 0, baselineCount, 0, err
		}
		risDir = filepath.Join(tmp, "ris")
		if err := replay.RestoreRIS(archive, digest, risDir); err != nil {
			return nil, 0, baselineCount, 0, err
		}
	} else if !os.IsNotExist(err) {
		return nil, 0, baselineCount, 0, err
	}

	currentSeen := map[BGPPrefixOrigin]bool{}
	nextSeen := map[BGPPrefixOrigin]bool{}
	currentEntries := []BGPPrefixOrigin{}
	nextEntries := []BGPPrefixOrigin{}
	// Map unique prefix -> origin ASN for enriching RIR IP transfer records.
	uniquePrefixOrigin := map[string]uint32{}
	ambiguousPrefix := map[string]bool{}

	for _, family := range []int{4, 6} {
		path := filepath.Join(risDir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family))
		stats, err := bgpindex.ReadRISStream(path, family, bgpindex.RISMinPeers, func(p netip.Prefix, asn uint32, peers string) {
			n, err := strconv.ParseUint(peers, 10, 64)
			if asn == 0 || (err == nil && n < bgpindex.RISMinPeers) || (err != nil && len(peers) > 0 && peers[0] == '-') {
				return
			}
			key := p.String()
			if !ambiguousPrefix[key] {
				if prev, ok := uniquePrefixOrigin[key]; !ok {
					uniquePrefixOrigin[key] = asn
				} else if prev != asn {
					delete(uniquePrefixOrigin, key)
					ambiguousPrefix[key] = true
				}
			}
			obs := BGPPrefixOrigin{
				Prefix:    key,
				OriginASN: asn,
				Source:    "ripe-ris",
			}
			isKnown := known[asn]
			if isKnown || baselinePrefixes[key] {
				if !currentSeen[obs] {
					currentSeen[obs] = true
					currentEntries = append(currentEntries, obs)
				}
			}
			if isKnown {
				if !nextSeen[obs] {
					nextSeen[obs] = true
					nextEntries = append(nextEntries, obs)
				}
			}
		})
		if err != nil {
			return nil, 0, baselineCount, 0, fmt.Errorf("read RIS IPv%d: %w", family, err)
		}
		if stats.Rows == 0 {
			return nil, 0, baselineCount, 0, fmt.Errorf("empty RIS IPv%d", family)
		}
	}

	sortBGPPrefixOrigins(currentEntries)
	sortBGPPrefixOrigins(nextEntries)

	if err := fileutil.WriteJSONAtomic(filepath.Join(outDir, "bgp_current.json"), currentEntries, 0o644); err != nil {
		return nil, 0, baselineCount, 0, fmt.Errorf("write bgp_current.json: %w", err)
	}
	generatedAt := now.UTC().Format(time.RFC3339)
	if hasPrevBaseline && prevGeneratedAt != "" && bgpPrefixOriginsEqual(prevBaselineEntries, nextEntries) {
		generatedAt = prevGeneratedAt
	}
	nextDoc := bgpBaselineStateDoc{
		Schema:      bgpBaselineStateSchema,
		GeneratedAt: generatedAt,
		Entries:     nextEntries,
	}
	if err := fileutil.WriteJSONAtomic(filepath.Join(outDir, "bgp_next_baseline.json"), nextDoc, 0o644); err != nil {
		return nil, 0, baselineCount, 0, fmt.Errorf("write bgp_next_baseline.json: %w", err)
	}
	return uniquePrefixOrigin, len(currentEntries), baselineCount, len(nextEntries), nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("URL %q must use https scheme with host", raw)
	}
	return nil
}

func prepareRIRTransfersInput(client *http.Client, rawURL string, timeout time.Duration, maxBytes int64, windowDays int, now time.Time, outDir string, prefixOrigins map[string]uint32) (int, error) {
	if err := validateHTTPSURL(rawURL); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", discoveryInputsUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("fetch %s: HTTP %d", rawURL, resp.StatusCode)
	}

	counted := &countingReader{r: io.LimitReader(resp.Body, maxBytes+1)}
	cutoff := now.UTC().AddDate(0, 0, -windowDays)
	records, err := parseRIPETransfersJSON(counted, cutoff, prefixOrigins)
	if counted.n > maxBytes {
		return 0, fmt.Errorf("RIR transfers response exceeds %d bytes", maxBytes)
	}
	if err != nil {
		return 0, err
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].TransferDate != records[j].TransferDate {
			return records[i].TransferDate < records[j].TransferDate
		}
		if records[i].ResourceType != records[j].ResourceType {
			return records[i].ResourceType < records[j].ResourceType
		}
		if records[i].Resource != records[j].Resource {
			return records[i].Resource < records[j].Resource
		}
		if records[i].RecipientASN != records[j].RecipientASN {
			return records[i].RecipientASN < records[j].RecipientASN
		}
		return records[i].RecipientOrg < records[j].RecipientOrg
	})
	if err := fileutil.WriteJSONAtomic(filepath.Join(outDir, "rir_transfers.json"), records, 0o644); err != nil {
		return 0, fmt.Errorf("write rir_transfers.json: %w", err)
	}
	return len(records), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type ripeTransferOrg struct {
	Name        string `json:"name"`
	CountryCode string `json:"country_code"`
}

type ripeASNRange struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

type ripeIPRange struct {
	StartAddress string `json:"start_address"`
	EndAddress   string `json:"end_address"`
}

type ripeTransferItem struct {
	TransferDate string          `json:"transfer_date"`
	Date         string          `json:"date"`
	Country      string          `json:"country"`
	RecipientOrg string          `json:"recipient_org"`
	RecipientASN uint32          `json:"recipient_asn"`
	Recipient    ripeTransferOrg `json:"recipient_organization"`
	ASNs         struct {
		TransferSet []ripeASNRange `json:"transfer_set"`
	} `json:"asns"`
	IP4Nets struct {
		TransferSet []ripeIPRange `json:"transfer_set"`
	} `json:"ip4nets"`
	IP6Nets struct {
		TransferSet []ripeIPRange `json:"transfer_set"`
	} `json:"ip6nets"`
	// Fallback fields for simplified formats.
	ASN  []string `json:"asn"`
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

func parseRIPETransferDate(raw string) (time.Time, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, "", false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			return u, u.Format("2006-01-02"), true
		}
	}
	return time.Time{}, "", false
}

func parseRIPETransfersJSON(r io.Reader, cutoff time.Time, prefixOrigins map[string]uint32) ([]RIRTransferRecord, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse RIPE transfers JSON: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("parse RIPE transfers JSON: expected top-level object")
	}

	records := []RIRTransferRecord{}
	foundTransfers := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse RIPE transfers JSON key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("parse RIPE transfers JSON: expected string key")
		}
		if key != "transfers" {
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, fmt.Errorf("skip field %q: %w", key, err)
			}
			continue
		}
		foundTransfers = true
		arrTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse transfers array: %w", err)
		}
		if delim, ok := arrTok.(json.Delim); !ok || delim != '[' {
			return nil, fmt.Errorf("parse transfers field: expected array")
		}
		for dec.More() {
			var item ripeTransferItem
			if err := dec.Decode(&item); err != nil {
				return nil, fmt.Errorf("decode transfer entry: %w", err)
			}
			dateRaw := item.TransferDate
			if dateRaw == "" {
				dateRaw = item.Date
			}
			t, dateStr, ok := parseRIPETransferDate(dateRaw)
			if !ok || (!cutoff.IsZero() && t.Before(cutoff)) {
				continue
			}
			org := strings.TrimSpace(item.Recipient.Name)
			if org == "" {
				org = strings.TrimSpace(item.RecipientOrg)
			}
			country := researchCountry(item.Recipient.CountryCode)
			if country == "" {
				country = researchCountry(item.Country)
			}

			// ASN transfers
			for _, rng := range item.ASNs.TransferSet {
				if rng.Start == 0 || rng.End < rng.Start || rng.End-rng.Start > maxASNTransferRange {
					continue
				}
				for n := rng.Start; n <= rng.End; n++ {
					if n > uint64(^uint32(0)) {
						break
					}
					asn := uint32(n)
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "asn",
						Resource:     fmt.Sprintf("AS%d", asn),
						RecipientOrg: org,
						RecipientASN: asn,
						TransferDate: dateStr,
					})
				}
			}
			for _, rawASN := range item.ASN {
				if asn, err := bgpindex.ParseASNToken(rawASN); err == nil && asn > 0 {
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "asn",
						Resource:     fmt.Sprintf("AS%d", asn),
						RecipientOrg: org,
						RecipientASN: asn,
						TransferDate: dateStr,
					})
				}
			}

			// IPv4 transfers
			for _, rng := range item.IP4Nets.TransferSet {
				for _, p := range ipRangeToPrefixes(rng.StartAddress, rng.EndAddress, true) {
					key := p.String()
					recASN := item.RecipientASN
					if recASN == 0 && prefixOrigins != nil {
						recASN = prefixOrigins[key]
					}
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "ipv4",
						Resource:     key,
						RecipientOrg: org,
						RecipientASN: recASN,
						TransferDate: dateStr,
					})
				}
			}
			for _, rawCIDR := range item.IPv4 {
				if p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(rawCIDR)); err == nil && p.Bits() > 0 && p.Addr().Is4() {
					key := p.String()
					recASN := item.RecipientASN
					if recASN == 0 && prefixOrigins != nil {
						recASN = prefixOrigins[key]
					}
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "ipv4",
						Resource:     key,
						RecipientOrg: org,
						RecipientASN: recASN,
						TransferDate: dateStr,
					})
				}
			}

			// IPv6 transfers
			for _, rng := range item.IP6Nets.TransferSet {
				for _, p := range ipRangeToPrefixes(rng.StartAddress, rng.EndAddress, false) {
					key := p.String()
					recASN := item.RecipientASN
					if recASN == 0 && prefixOrigins != nil {
						recASN = prefixOrigins[key]
					}
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "ipv6",
						Resource:     key,
						RecipientOrg: org,
						RecipientASN: recASN,
						TransferDate: dateStr,
					})
				}
			}
			for _, rawCIDR := range item.IPv6 {
				if p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(rawCIDR)); err == nil && p.Bits() > 0 && p.Addr().Is6() {
					key := p.String()
					recASN := item.RecipientASN
					if recASN == 0 && prefixOrigins != nil {
						recASN = prefixOrigins[key]
					}
					records = append(records, RIRTransferRecord{
						Registry:     "ripencc",
						Country:      country,
						ResourceType: "ipv6",
						Resource:     key,
						RecipientOrg: org,
						RecipientASN: recASN,
						TransferDate: dateStr,
					})
				}
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("parse transfers array end: %w", err)
		}
	}
	if !foundTransfers {
		return nil, fmt.Errorf("parse RIPE transfers JSON: missing \"transfers\" array")
	}
	return records, nil
}

// ipRangeToPrefixes decomposes an inclusive [start, end] IP range into the
// minimal set of canonical CIDR prefixes.
func ipRangeToPrefixes(startRaw, endRaw string, wantV4 bool) []netip.Prefix {
	start, err1 := netip.ParseAddr(strings.TrimSpace(startRaw))
	end, err2 := netip.ParseAddr(strings.TrimSpace(endRaw))
	if err1 != nil || err2 != nil || start.Is4() != wantV4 || end.Is4() != wantV4 || start.Compare(end) > 0 {
		return nil
	}
	maxBits := 128
	if wantV4 {
		maxBits = 32
	}
	var out []netip.Prefix
	cur := start
	for cur.Compare(end) <= 0 {
		// Find largest aligned prefix starting at cur that does not exceed end.
		bits := maxBits
		for bits > 0 {
			candidate := netip.PrefixFrom(cur, bits-1).Masked()
			if candidate.Addr() != cur {
				break
			}
			last := prefixLastAddr(candidate)
			if last.Compare(end) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(cur, bits).Masked()
		out = append(out, p)
		last := prefixLastAddr(p)
		if last.Compare(end) >= 0 {
			break
		}
		next := last.Next()
		if !next.IsValid() || next.Compare(cur) <= 0 {
			break
		}
		cur = next
	}
	return out
}

func prefixLastAddr(p netip.Prefix) netip.Addr {
	addr := p.Masked().Addr()
	if addr.Is4() {
		b := addr.As4()
		hostBits := 32 - p.Bits()
		for i := 3; i >= 0 && hostBits > 0; i-- {
			if hostBits >= 8 {
				b[i] = 0xff
				hostBits -= 8
			} else {
				b[i] |= byte((1 << hostBits) - 1)
				hostBits = 0
			}
		}
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	hostBits := 128 - p.Bits()
	for i := 15; i >= 0 && hostBits > 0; i-- {
		if hostBits >= 8 {
			b[i] = 0xff
			hostBits -= 8
		} else {
			b[i] |= byte((1 << hostBits) - 1)
			hostBits = 0
		}
	}
	return netip.AddrFrom16(b)
}

func readPublicationsCatalog(path string) ([]officialPublicationCatalogRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	headerSeen := false
	rows := []officialPublicationCatalogRow{}
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !headerSeen {
			if line != "provider\tcategory\tcountry\tformat\tasn\turl" {
				return nil, fmt.Errorf("invalid publications catalog header at line %d: %q", lineNo, line)
			}
			headerSeen = true
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			return nil, fmt.Errorf("invalid publications catalog row at line %d: expected 6 tab-separated columns", lineNo)
		}
		provider := strings.TrimSpace(fields[0])
		category := strings.TrimSpace(fields[1])
		country := strings.TrimSpace(fields[2])
		format := strings.ToLower(strings.TrimSpace(fields[3]))
		asn, err := bgpindex.ParseASNToken(strings.TrimSpace(fields[4]))
		rawURL := strings.TrimSpace(fields[5])
		if provider == "" || err != nil || asn == 0 {
			return nil, fmt.Errorf("invalid publications catalog row at line %d: invalid provider or ASN", lineNo)
		}
		if format != "cidr" && format != "geofeed" && format != "json" {
			return nil, fmt.Errorf("invalid publications catalog row at line %d: unsupported format %q", lineNo, format)
		}
		if err := validateHTTPSURL(rawURL); err != nil {
			return nil, fmt.Errorf("invalid publications catalog row at line %d: %w", lineNo, err)
		}
		rows = append(rows, officialPublicationCatalogRow{
			Provider: provider,
			Category: category,
			Country:  country,
			Format:   format,
			ASN:      asn,
			URL:      rawURL,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !headerSeen {
		return nil, fmt.Errorf("empty publications catalog")
	}
	return rows, nil
}

func sanitizePublicationName(provider string) string {
	lower := strings.ToLower(strings.TrimSpace(provider))
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "feed"
	}
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	return s
}

func prepareOfficialPublicationsInput(client *http.Client, catalogPath string, timeout time.Duration, maxBytes int64, outDir string, warn func(string, ...any)) (int, error) {
	if _, err := os.Stat(catalogPath); os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	rows, err := readPublicationsCatalog(catalogPath)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}

	pubsDir := filepath.Join(outDir, "official-publications")
	if err := os.MkdirAll(pubsDir, 0o755); err != nil {
		return 0, err
	}

	manifest := make([]officialPublicationManifestEntry, 0, len(rows))
	for i, row := range rows {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, row.URL, nil)
		if err != nil {
			cancel()
			warn("official publication %s: invalid request: %v", row.Provider, err)
			continue
		}
		req.Header.Set("User-Agent", discoveryInputsUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			warn("official publication %s: fetch failed: %v", row.Provider, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			warn("official publication %s: HTTP %d", row.Provider, resp.StatusCode)
			continue
		}
		if readErr != nil {
			warn("official publication %s: read failed: %v", row.Provider, readErr)
			continue
		}
		if int64(len(body)) > maxBytes {
			warn("official publication %s: response exceeds %d bytes", row.Provider, maxBytes)
			continue
		}
		if len(bytes.TrimSpace(body)) == 0 {
			warn("official publication %s: empty body", row.Provider)
			continue
		}

		ext := "txt"
		switch row.Format {
		case "json":
			ext = "json"
		case "geofeed":
			ext = "csv"
		}
		safeFile := fmt.Sprintf("%03d-%s.%s", i+1, sanitizePublicationName(row.Provider), ext)
		if err := fileutil.WriteAtomicFile(filepath.Join(pubsDir, safeFile), body, 0o644); err != nil {
			warn("official publication %s: write failed: %v", row.Provider, err)
			continue
		}
		manifest = append(manifest, officialPublicationManifestEntry{
			Provider: row.Provider,
			Category: row.Category,
			Country:  row.Country,
			Format:   row.Format,
			ASN:      row.ASN,
			File:     safeFile,
		})
	}

	if len(manifest) == 0 {
		_ = os.RemoveAll(pubsDir)
		return 0, nil
	}
	if err := fileutil.WriteJSONAtomic(filepath.Join(pubsDir, "manifest.json"), manifest, 0o644); err != nil {
		return 0, fmt.Errorf("write official-publications/manifest.json: %w", err)
	}
	return len(manifest), nil
}
