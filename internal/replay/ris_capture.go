package replay

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	RISMinPeers         = 5
	RISMaxBytes         = 256 << 20
	RISMaxExpandedBytes = bgpindex.RISMaxExpandedBytes
	RISMaxRecords       = bgpindex.RISMaxRecords
	RISDefaultMinRows4  = 100_000
	RISDefaultMinRows6  = 10_000
)

var (
	RISURLs = map[int]string{
		4: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
		6: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
	}
	risMappedIPv6 = netip.MustParsePrefix("::ffff:0:0/96")
)

// RISCounts summarizes rows seen while parsing a RISwhois dump.
type RISCounts struct {
	Rows          int `json:"rows"`
	Excluded      int `json:"excluded"`
	LowVisibility int `json:"low_visibility"`
	ASSet         int `json:"as_set"`
}

// RISSourceRow describes one family's fetch outcome in riswhois-manifest.json.
type RISSourceRow struct {
	URL          string     `json:"url"`
	Status       string     `json:"status"`
	LastModified *string    `json:"last_modified,omitempty"`
	SHA256       string     `json:"sha256,omitempty"`
	Bytes        int64      `json:"bytes,omitempty"`
	Counts       *RISCounts `json:"counts,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	FetchedAt    string     `json:"fetched_at"`
}

// RISManifest matches riswhois-manifest.json schema 1.
type RISManifest struct {
	Schema         int                     `json:"schema"`
	MinPeersSeeing int                     `json:"min_peers_seeing"`
	Sources        map[string]RISSourceRow `json:"sources"`
	IPverseSHA256  string                  `json:"ipverse_sha256"`
	PolicySHA256   string                  `json:"policy_sha256"`
}

// RISRoutes maps prefix -> origin ASN (0 = AS-SET sentinel) -> max peer count.
type RISRoutes map[netip.Prefix]map[uint32]int

// CoreASNs reads unique CORE_CORPORATE ASNs from geoip_RU_company_asn_policy.tsv.
func CoreASNs(policyPath string) ([]uint32, error) {
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	// The registry permits literal quotes in unquoted company-group text,
	// as did the previous Python TSV reader.
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	asnIdx, classIdx := -1, -1
	for i, h := range header {
		switch h {
		case "ASN":
			if asnIdx >= 0 {
				return nil, errors.New("duplicate ASN policy column")
			}
			asnIdx = i
		case "EXCEPTION_CLASS":
			if classIdx >= 0 {
				return nil, errors.New("duplicate EXCEPTION_CLASS policy column")
			}
			classIdx = i
		}
	}
	if asnIdx < 0 || classIdx < 0 {
		return nil, errors.New("company ASN policy missing ASN or EXCEPTION_CLASS column")
	}
	seen := make(map[uint32]bool)
	var out []uint32
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
		if row[classIdx] != "CORE_CORPORATE" {
			continue
		}
		tok, ok := strings.CutPrefix(row[asnIdx], "AS")
		v, perr := strconv.ParseUint(tok, 10, 32)
		if !ok || perr != nil || v == 0 {
			return nil, fmt.Errorf("invalid CORE ASN %q", row[asnIdx])
		}
		asn := uint32(v)
		if seen[asn] {
			return nil, errors.New("duplicate core ASN selection")
		}
		seen[asn] = true
		out = append(out, asn)
	}
	if len(out) == 0 {
		return nil, errors.New("empty core ASN selection")
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// ParseRISDump streams a gzip RISwhois dump and retains selected origins (or all if asns == nil).
func ParseRISDump(path string, family int, minRows int, asns map[uint32]bool) (RISRoutes, RISCounts, error) {
	return parseRISDump(path, family, minRows, asns, RISMaxExpandedBytes, RISMaxRecords)
}

func parseRISDump(path string, family, minRows int, asns map[uint32]bool, maxBytes int64, maxRecords int) (RISRoutes, RISCounts, error) {
	if family != 4 && family != 6 {
		return nil, RISCounts{}, fmt.Errorf("invalid RIS family %d", family)
	}
	if minRows <= 0 {
		if family == 4 {
			minRows = RISDefaultMinRows4
		} else {
			minRows = RISDefaultMinRows6
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, RISCounts{}, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, RISCounts{}, err
	}
	defer gz.Close()

	routes := make(RISRoutes)
	var counts RISCounts
	limited := &io.LimitedReader{R: gz, N: maxBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		if counts.Rows >= maxRecords {
			return nil, RISCounts{}, errors.New("RIS record limit exceeded")
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return nil, RISCounts{}, fmt.Errorf("malformed RIS row: %q", line)
		}
		originTok := fields[len(fields)-3]
		prefixTok := fields[len(fields)-2]
		peersTok := fields[len(fields)-1]

		net, perr := netip.ParsePrefix(prefixTok)
		if perr != nil || net != net.Masked() {
			return nil, RISCounts{}, fmt.Errorf("invalid RIS prefix: %q", prefixTok)
		}
		peers, perr := strconv.Atoi(peersTok)
		if perr != nil || peers < 0 {
			return nil, RISCounts{}, fmt.Errorf("invalid RIS peer count: %q", peersTok)
		}
		isV4 := net.Addr().Is4()
		if (family == 4 && !isV4) || (family == 6 && isV4) {
			return nil, RISCounts{}, errors.New("invalid RIS family or peer count")
		}
		counts.Rows++
		if net.Bits() == 0 || (family == 6 && risMappedIPv6.Overlaps(net) && net.Bits() >= risMappedIPv6.Bits()) {
			counts.Excluded++
			continue
		}
		tok := strings.TrimPrefix(originTok, "AS")
		var asn uint32
		if isASCIIDigits(tok) && tok != "" {
			v, aerr := strconv.ParseUint(tok, 10, 32)
			if aerr != nil || v == 0 {
				counts.Excluded++
				continue
			}
			asn = uint32(v)
		} else {
			counts.ASSet++
			asn = 0
		}
		if peers < RISMinPeers {
			counts.LowVisibility++
		}
		if asns != nil && !asns[asn] {
			continue
		}
		seen := routes[net]
		if seen == nil {
			seen = make(map[uint32]int, 1)
			routes[net] = seen
		}
		if peers > seen[asn] {
			seen[asn] = peers
		}
	}
	if limited.N == 0 {
		return nil, RISCounts{}, errors.New("RIS expanded size exceeds limit")
	}
	if err := sc.Err(); err != nil {
		return nil, RISCounts{}, err
	}
	if counts.Rows < minRows || (len(routes) == 0 && asns == nil) {
		return nil, RISCounts{}, errors.New("RIS dump unexpectedly small or empty")
	}
	return routes, counts, nil
}

func isASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ReadIPverseOrigins streams as-ip-blocks.tar.gz and returns IPv4/IPv6 prefix sets for wanted ASNs.
func ReadIPverseOrigins(archivePath string, wanted map[uint32]bool) (map[uint32]map[int][]netip.Prefix, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := make(map[uint32]map[int][]netip.Prefix)
	for {
		hdr, terr := tr.Next()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			return nil, terr
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		parts := strings.Split(strings.Trim(name, "/"), "/")
		if len(parts) < 3 || parts[len(parts)-3] != "as" || parts[len(parts)-1] != "aggregated.json" {
			continue
		}
		v, perr := strconv.ParseUint(parts[len(parts)-2], 10, 32)
		if perr != nil || v == 0 {
			continue
		}
		asn := uint32(v)
		if wanted != nil && !wanted[asn] {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > ipverseMaxRecordBytes {
			return nil, fmt.Errorf("invalid ipverse record size for AS%d", asn)
		}
		raw, rerr := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if rerr != nil || int64(len(raw)) != hdr.Size {
			return nil, fmt.Errorf("failed reading ipverse record for AS%d", asn)
		}
		var doc struct {
			ASN      uint32 `json:"asn"`
			Prefixes struct {
				IPv4 []string `json:"ipv4"`
				IPv6 []string `json:"ipv6"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		famMap := map[int][]netip.Prefix{4: nil, 6: nil}
		for _, s := range doc.Prefixes.IPv4 {
			p, e := netip.ParsePrefix(s)
			if e == nil && p.Addr().Is4() {
				famMap[4] = append(famMap[4], p.Masked())
			}
		}
		for _, s := range doc.Prefixes.IPv6 {
			p, e := netip.ParsePrefix(s)
			if e == nil && p.Addr().Is6() {
				famMap[6] = append(famMap[6], p.Masked())
			}
		}
		out[asn] = famMap
	}
	return out, nil
}

func prefixSpace(list []netip.Prefix) ipset.Space {
	sp, _ := ipset.FromPrefixes(list)
	return sp
}

func countBig(sp ipset.Space, family int) string {
	if family == 4 {
		return sp.V4.Count()
	}
	return sp.V6.Count()
}

func compareRISAndIPverseFamily(oldList, risList []netip.Prefix, family int) map[string]any {
	oldSp := prefixSpace(oldList)
	risSp := prefixSpace(risList)
	risOnly := risSp.Subtract(oldSp)
	ipverseOnly := oldSp.Subtract(risSp)
	risOnlyStr := countBig(risOnly, family)
	ipverseOnlyStr := countBig(ipverseOnly, family)
	return map[string]any{
		"ipverse_addresses":      countBig(oldSp, family),
		"ris_addresses":          countBig(risSp, family),
		"ris_only_addresses":     risOnlyStr,
		"ipverse_only_addresses": ipverseOnlyStr,
	}
}

// CorporateRISReport builds the per-ASN RIS vs ipverse report.
func CorporateRISReport(asns []uint32, observed map[uint32]map[int][]netip.Prefix, routes map[int]RISRoutes) map[string]any {
	selected := make(map[uint32]bool, len(asns))
	for _, a := range asns {
		selected[a] = true
	}
	seen := make(map[uint32]map[int][]netip.Prefix, len(asns))
	weak := make(map[uint32]map[int][]netip.Prefix, len(asns))
	for _, a := range asns {
		seen[a] = map[int][]netip.Prefix{}
		weak[a] = map[int][]netip.Prefix{}
	}
	for family, table := range routes {
		for net, origins := range table {
			for asn, peers := range origins {
				if !selected[asn] {
					continue
				}
				if peers >= RISMinPeers {
					seen[asn][family] = append(seen[asn][family], net)
				} else {
					weak[asn][family] = append(weak[asn][family], net)
				}
			}
		}
	}
	result := make(map[string]any, len(asns))
	for _, asn := range asns {
		old, hasOld := observed[asn]
		fams := make(map[string]any, 2)
		for _, family := range []int{4, 6} {
			key := fmt.Sprintf("ipv%d", family)
			if _, ok := routes[family]; !ok {
				fams[key] = map[string]any{"status": "UNKNOWN"}
				continue
			}
			var oldList []netip.Prefix
			if old != nil {
				oldList = old[family]
			}
			newList := seen[asn][family]
			d := compareRISAndIPverseFamily(oldList, newList, family)
			var status string
			switch {
			case len(oldList) == 0 && len(newList) == 0:
				if len(weak[asn][family]) > 0 {
					status = "LOW_VISIBILITY"
				} else {
					status = "NOT_OBSERVED"
				}
			case len(oldList) == 0:
				status = "RIS_ONLY"
			case len(newList) == 0:
				status = "IPVERSE_ONLY"
			case d["ris_only_addresses"] != "0" || d["ipverse_only_addresses"] != "0":
				status = "DIFFERENT"
			default:
				status = "MATCH"
			}
			d["status"] = status
			d["low_visibility"] = len(weak[asn][family])
			fams[key] = d
		}
		result[fmt.Sprintf("AS%d", asn)] = map[string]any{
			"ipverse_present": hasOld,
			"families":        fams,
		}
	}
	return result
}

func risHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("RIS redirect must use HTTPS")
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func acquireRISFamily(outDir string, family int, fetchURL string, selected map[uint32]bool) (RISRoutes, RISSourceRow) {
	path := filepath.Join(outDir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family))
	row := RISSourceRow{URL: fetchURL, Status: "unknown"}
	client := risHTTPClient()
	var parsed RISRoutes
	for attempt := 0; attempt < 3; attempt++ {
		if err := func() error {
			req, err := http.NewRequest(http.MethodGet, fetchURL, nil)
			if err != nil {
				return err
			}
			req.Header.Set("User-Agent", "GeoIP-v41/1")
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			out, err := os.Create(path)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(resp.Body, RISMaxBytes+1))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > RISMaxBytes {
				return errors.New("RIS input exceeds size cap")
			}
			if lm := resp.Header.Get("Last-Modified"); lm != "" {
				row.LastModified = &lm
			}
			routes, counts, err := ParseRISDump(path, family, 0, selected)
			if err != nil {
				return err
			}
			sha, size, err := SHA256File(path)
			if err != nil {
				return err
			}
			parsed = routes
			row.Status = "available"
			row.SHA256 = sha
			row.Bytes = size
			row.Counts = &counts
			row.Reason = ""
			return nil
		}(); err != nil {
			_ = os.Remove(path)
			parsed = nil
			row.Reason = err.Error()
			if attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * time.Second)
			}
		} else {
			break
		}
	}
	row.FetchedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return parsed, row
}

// AcquireRIS downloads IPv4 and IPv6 RISwhois dumps concurrently (fail-open per family).
func AcquireRIS(outDir string, selected map[uint32]bool) (map[int]RISRoutes, map[string]RISSourceRow, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, nil, err
	}
	routes := make(map[int]RISRoutes)
	meta := make(map[string]RISSourceRow)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, family := range []int{4, 6} {
		wg.Add(1)
		go func(fam int) {
			defer wg.Done()
			r, row := acquireRISFamily(outDir, fam, RISURLs[fam], selected)
			mu.Lock()
			if r != nil {
				routes[fam] = r
			}
			meta[strconv.Itoa(fam)] = row
			mu.Unlock()
		}(family)
	}
	wg.Wait()
	return routes, meta, nil
}

// CaptureRISOptions configures CaptureRIS.
type CaptureRISOptions struct {
	PolicyPath  string
	ArchivePath string
	OutputDir   string
	SummaryPath string
}

// CaptureRIS executes the full RISwhois snapshot capture, writes manifest/report/tarball, and self-verifies.
func CaptureRIS(opts CaptureRISOptions, stdout io.Writer) error {
	asns, err := CoreASNs(opts.PolicyPath)
	if err != nil {
		return err
	}
	selected := make(map[uint32]bool, len(asns))
	for _, a := range asns {
		selected[a] = true
	}
	routes, meta, err := AcquireRIS(opts.OutputDir, selected)
	if err != nil {
		return err
	}
	observed, err := ReadIPverseOrigins(opts.ArchivePath, selected)
	if err != nil {
		return err
	}
	report := CorporateRISReport(asns, observed, routes)
	archiveSHA, _, err := SHA256File(opts.ArchivePath)
	if err != nil {
		return err
	}
	policySHA, _, err := SHA256File(opts.PolicyPath)
	if err != nil {
		return err
	}
	manifest := RISManifest{
		Schema:         1,
		MinPeersSeeing: RISMinPeers,
		Sources:        meta,
		IPverseSHA256:  archiveSHA,
		PolicySHA256:   policySHA,
	}
	manRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manRaw = append(manRaw, '\n')
	if err := writeFileLF(filepath.Join(opts.OutputDir, risManifest), manRaw); err != nil {
		return err
	}
	repRaw, err := json.MarshalIndent(map[string]any{"manifest": manifest, "asns": report}, "", "  ")
	if err != nil {
		return err
	}
	repRaw = append(repRaw, '\n')
	if err := writeFileLF(filepath.Join(opts.OutputDir, "v41-corporate-ris.json"), repRaw); err != nil {
		return err
	}
	bundlePath := filepath.Join(opts.OutputDir, risArchive)
	if err := writeRISBundle(bundlePath, opts.OutputDir); err != nil {
		return err
	}
	tmpVerify, err := os.MkdirTemp("", "ris-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpVerify)
	if _, err := unpackRIS(bundlePath, tmpVerify, nil, risBundleMaxExpanded); err != nil {
		return fmt.Errorf("RIS bundle self-verification failed: %w", err)
	}

	unknown, candidates := 0, 0
	var lines []string
	var detailLines []string
	sortedKeys := make([]string, 0, len(report))
	for k := range report {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)
	for _, k := range sortedKeys {
		entry := report[k].(map[string]any)
		fams := entry["families"].(map[string]any)
		hasUnknown, hasRISOnly := false, false
		for _, fv := range fams {
			fm := fv.(map[string]any)
			if fm["status"] == "UNKNOWN" {
				hasUnknown = true
			}
			if v, ok := fm["ris_only_addresses"].(string); ok && v != "0" {
				hasRISOnly = true
			}
		}
		if hasUnknown {
			unknown++
		}
		if hasRISOnly {
			candidates++
		}
		if !entry["ipverse_present"].(bool) || hasRISOnly {
			fb, _ := json.Marshal(fams)
			detailLines = append(detailLines, k+": "+string(fb))
		}
	}
	lines = append(lines, fmt.Sprintf("RISwhois: checked=%d unknown=%d RIS-only ASNs=%d", len(asns), unknown, candidates))
	lines = append(lines, detailLines...)
	if unknown > 0 {
		lines = append(lines, "::warning::RISwhois incomplete; publication unaffected.")
	}
	msg := strings.Join(lines, "\n") + "\n"
	if stdout != nil {
		_, _ = io.WriteString(stdout, msg)
	}
	if opts.SummaryPath != "" {
		sf, err := os.OpenFile(opts.SummaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, werr := io.WriteString(sf, msg)
		cerr := sf.Close()
		if werr != nil || cerr != nil {
			return errors.Join(werr, cerr)
		}
	}
	return nil
}

func writeRISBundle(bundlePath, outDir string) error {
	f, err := os.Create(bundlePath)
	if err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err != nil {
		_ = f.Close()
		return err
	}
	tw := tar.NewWriter(gz)
	members := []string{risManifest, "riswhoisdump.IPv4.gz", "riswhoisdump.IPv6.gz"}
	for _, name := range members {
		p := filepath.Join(outDir, name)
		info, serr := os.Stat(p)
		if serr != nil {
			if errors.Is(serr, os.ErrNotExist) && name != risManifest {
				continue
			}
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return serr
		}
		hdr := &tar.Header{
			Name:     name,
			Size:     info.Size(),
			Mode:     0o644,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		src, oerr := os.Open(p)
		if oerr != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return oerr
		}
		_, cerr := io.Copy(tw, src)
		_ = src.Close()
		if cerr != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return cerr
		}
	}
	return errors.Join(tw.Close(), gz.Close(), f.Close())
}
