package gate

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	ReviewedIPv6RecordKey = "reviewed_ipv6_admission_exclusions"
	DirectAdmissionRole   = "exact-foreign-admission-review"
)

var (
	reviewedIPv6Header = []string{
		"prefix", "origin_asn", "assignment_country", "basis", "checked_on",
		"rdap_url", "geofeed_url",
	}
	asnTokenExactRe = regexp.MustCompile(`^AS[1-9][0-9]{0,9}$`)
	countryCode2Re  = regexp.MustCompile(`^[A-Z]{2}$`)
	regionalSet     = map[string]bool{"RU": true, "BY": true, "KZ": true}
	ipv6Multicast   = netip.MustParsePrefix("ff00::/8")
	ipv6SiteLocal   = netip.MustParsePrefix("fec0::/10")
	ipv6PrivateULA  = netip.MustParsePrefix("fc00::/7")
	ipv6LinkLocal   = netip.MustParsePrefix("fe80::/10")
	ipv6Doc         = netip.MustParsePrefix("2001:db8::/32")
	ipv6Discard     = netip.MustParsePrefix("100::/64")
)

func isHTTPSReference(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] <= 32 || value[i] >= 127 {
			return false
		}
	}
	u, err := url.Parse(value)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Hostname() != "" && u.Path != "" && u.User == nil && u.Fragment == ""
}

func isGlobalUnicastIPv6(p netip.Prefix) bool {
	a := p.Addr()
	if !a.Is6() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false
	}
	if ipv6Multicast.Overlaps(p) || ipv6SiteLocal.Overlaps(p) || ipv6PrivateULA.Overlaps(p) ||
		ipv6LinkLocal.Overlaps(p) || ipv6Doc.Overlaps(p) || ipv6Discard.Overlaps(p) {
		return false
	}
	return true
}

// ReadReviewedIPv6Admission parses and strictly validates v41-reviewed-ipv6-admission-exclusions.tsv.
func ReadReviewedIPv6Admission(path string) ([]netip.Prefix, []map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return parseReviewedIPv6Admission(path, raw)
}

func parseReviewedIPv6Admission(path string, raw []byte) ([]netip.Prefix, []map[string]string, error) {
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || !slices.Equal(header, reviewedIPv6Header) {
		return nil, nil, fmt.Errorf("%s: invalid reviewed IPv6 admission header", path)
	}
	seen := map[netip.Prefix]bool{}
	var prefixes []netip.Prefix
	var rows []map[string]string
	lineNum := 1
	for {
		rec, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		lineNum++
		if rerr != nil || len(rec) != len(reviewedIPv6Header) {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		row := make(map[string]string, len(reviewedIPv6Header))
		for i, col := range reviewedIPv6Header {
			if rec[i] == "" {
				return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
			}
			row[col] = rec[i]
		}
		p, perr := netip.ParsePrefix(row["prefix"])
		if perr != nil || !p.Addr().Is6() || p != p.Masked() || p.String() != row["prefix"] ||
			p.Bits() != 48 || !isGlobalUnicastIPv6(p) || seen[p] {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		origin := row["origin_asn"]
		if !asnTokenExactRe.MatchString(origin) {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		asnNum, aerr := strconv.ParseUint(origin[2:], 10, 32)
		if aerr != nil || asnNum == 0 {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		country := row["assignment_country"]
		if !countryCode2Re.MatchString(country) || regionalSet[country] || row["basis"] != "selected_origin_ASN" {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		checked, derr := time.Parse(time.DateOnly, row["checked_on"])
		if derr != nil || checked.Format(time.DateOnly) != row["checked_on"] {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		if row["rdap_url"] != "https://rdap.db.ripe.net/ip/"+row["prefix"] || !isHTTPSReference(row["geofeed_url"]) {
			return nil, nil, fmt.Errorf("%s:%d: invalid reviewed IPv6 admission row", path, lineNum)
		}
		seen[p] = true
		prefixes = append(prefixes, p)
		rows = append(rows, row)
	}
	return prefixes, rows, nil
}

// ReviewedIPv6Options configures VerifyReviewedIPv6Candidate.
type ReviewedIPv6Options struct {
	TablePath         string
	RegionalTablePath string
	CorePath          string
	ManifestPath      string
	GeoIPPath         string
	BYOIPPath         string
	NormalizedDir     string
}

func readCIDRList(path string, allowHosts bool) ([]netip.Prefix, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCIDRList(path, raw, allowHosts)
}

func parseCIDRList(path string, raw []byte, allowHosts bool) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.ContainsRune(line, '/') {
			p, perr := netip.ParsePrefix(line)
			if perr != nil || p != p.Masked() {
				return nil, fmt.Errorf("%s:%d: invalid CIDR %q", path, i+1, line)
			}
			out = append(out, p)
		} else {
			if !allowHosts {
				return nil, fmt.Errorf("%s:%d: host IP not allowed: %q", path, i+1, line)
			}
			a, aerr := netip.ParseAddr(line)
			if aerr != nil {
				return nil, fmt.Errorf("%s:%d: invalid IP %q", path, i+1, line)
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, nil
}

func readFirstColumnTSVPrefixes(path string) ([]netip.Prefix, []map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return parseFirstColumnTSVPrefixes(path, raw)
}

func parseFirstColumnTSVPrefixes(path string, raw []byte) ([]netip.Prefix, []map[string]string, error) {
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, nil, err
	}
	pfxIdx := slices.Index(header, "prefix")
	if pfxIdx < 0 {
		return nil, nil, fmt.Errorf("%s: missing prefix column", path)
	}
	var prefixes []netip.Prefix
	var rows []map[string]string
	for {
		rec, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil || len(rec) != len(header) {
			return nil, nil, fmt.Errorf("%s: malformed TSV row", path)
		}
		m := make(map[string]string, len(header))
		for i, col := range header {
			m[col] = rec[i]
		}
		p, perr := netip.ParsePrefix(rec[pfxIdx])
		if perr != nil || p != p.Masked() {
			return nil, nil, fmt.Errorf("%s: invalid prefix %q", path, rec[pfxIdx])
		}
		prefixes = append(prefixes, p)
		rows = append(rows, m)
	}
	return prefixes, rows, nil
}

func manifestRecordsEqual(raw json.RawMessage, expected []map[string]string) bool {
	var got []map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		return false
	}
	if len(got) == 0 && len(expected) == 0 {
		return true
	}
	return reflect.DeepEqual(got, expected)
}

// reviewedCDNForProfile preserves the reviewed interpretation and verifies the
// authoritative reviewed CDN registry directly for a new Core candidate.
func reviewedCDNForProfile(man map[string]json.RawMessage, dataDir string, core bool) (ipset.Space, error) {
	return reviewedCDNForProfileWithReader(man, dataDir, core, os.ReadFile)
}

func reviewedCDNForProfileWithReader(man map[string]json.RawMessage, dataDir string, core bool, readFile func(string) ([]byte, error)) (ipset.Space, error) {
	if !core {
		return extractCDNPrefixes(man)
	}
	var inputs map[string]string
	var asOf string
	if json.Unmarshal(man["input_sha256"], &inputs) != nil || json.Unmarshal(man["review_as_of"], &asOf) != nil {
		return ipset.Space{}, errors.New("missing Core reviewed CDN provenance")
	}
	today, err := time.Parse(time.DateOnly, asOf)
	if err != nil {
		return ipset.Space{}, err
	}
	path := filepath.Join(dataDir, "v41-reviewed-reachable-cdn.tsv")
	raw, err := readFile(path)
	if err != nil {
		return ipset.Space{}, err
	}
	sum := sha256.Sum256(raw)
	if inputs["reviewed_reachable_cdn"] != hex.EncodeToString(sum[:]) {
		return ipset.Space{}, errors.New("build input SHA-256 mismatch: reviewed_reachable_cdn")
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || !slices.Equal(header, []string{"address", "provider", "provider_evidence", "ru_asn", "ru_measurement", "verified_on", "review_after"}) {
		return ipset.Space{}, errors.New("invalid reviewed CDN header")
	}
	var rows []map[string]string
	var prefixes []netip.Prefix
	seen := map[netip.Addr]bool{}
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(rec) != len(header) {
			return ipset.Space{}, errors.New("invalid reviewed CDN row")
		}
		addr, addrErr := netip.ParseAddr(rec[0])
		verified, vErr := time.Parse(time.DateOnly, rec[5])
		expires, eErr := time.Parse(time.DateOnly, rec[6])
		if addrErr != nil || addr.Zone() != "" || addr.String() != rec[0] || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
			seen[addr] || strings.TrimSpace(rec[1]) == "" || !isHTTPSReference(rec[2]) ||
			!asnTokenExactRe.MatchString(rec[3]) || !isHTTPSReference(rec[4]) || rec[2] == rec[4] ||
			vErr != nil || eErr != nil || today.Before(verified) || today.After(expires) {
			return ipset.Space{}, errors.New("invalid or expired reviewed CDN evidence")
		}
		seen[addr] = true
		row := make(map[string]string, len(header))
		for i, key := range header {
			row[key] = rec[i]
		}
		rows = append(rows, row)
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	var section struct {
		Records json.RawMessage `json:"records"`
	}
	if json.Unmarshal(man["reviewed_reachable_cdn"], &section) != nil || !manifestRecordsEqual(section.Records, rows) {
		return ipset.Space{}, errors.New("reviewed CDN records provenance mismatch")
	}
	return ipset.FromPrefixes(prefixes)
}

func extractCDNPrefixes(man map[string]json.RawMessage) (ipset.Space, error) {
	var section map[string]json.RawMessage
	if err := json.Unmarshal(man["cdn_direct_admission"], &section); err != nil {
		return ipset.Space{}, nil
	}
	var cidrs []string
	if raw, ok := section["cidrs"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &cidrs); err != nil {
			var recs []struct {
				Prefix string `json:"prefix"`
			}
			if err2 := json.Unmarshal(raw, &recs); err2 != nil {
				return ipset.Space{}, err
			}
			for _, rec := range recs {
				cidrs = append(cidrs, rec.Prefix)
			}
		}
	}
	if raw, ok := section["records"]; ok && len(raw) > 0 && len(cidrs) == 0 {
		var recs []map[string]any
		if err := json.Unmarshal(raw, &recs); err == nil {
			for _, rec := range recs {
				if p, ok := rec["prefix"].(string); ok {
					cidrs = append(cidrs, p)
				}
			}
		}
	}
	var prefixes []netip.Prefix
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return ipset.Space{}, err
		}
		prefixes = append(prefixes, p.Masked())
	}
	return ipset.FromPrefixes(prefixes)
}

// VerifyReviewedIPv6Candidate rechecks reviewed IPv4/IPv6 foreign admission provenance before tagging.
func VerifyReviewedIPv6Candidate(opts ReviewedIPv6Options) (regCount, v6Count int, err error) {
	byoipPath := opts.BYOIPPath
	if byoipPath == "" {
		byoipPath = filepath.Join(filepath.Dir(opts.TablePath), "v41-reviewed-corporate-byoip.tsv")
	}
	manRaw, err := os.ReadFile(opts.ManifestPath)
	if err != nil {
		return 0, 0, err
	}
	var man map[string]json.RawMessage
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return 0, 0, err
	}
	var inputSHA map[string]string
	_ = json.Unmarshal(man["input_sha256"], &inputSHA)
	var outSHA string
	_ = json.Unmarshal(man["output_sha256"], &outSHA)
	core, err := coreGuardProfile(man, opts.NormalizedDir)
	if err != nil {
		return 0, 0, err
	}

	v6Prefixes, v6Rows, err := ReadReviewedIPv6Admission(opts.TablePath)
	if err != nil {
		return 0, 0, err
	}
	tableSHA, err := replay.SHA256FileHex(opts.TablePath)
	if err != nil {
		return 0, 0, err
	}
	var v6Sec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man[ReviewedIPv6RecordKey], &v6Sec); err != nil {
		return 0, 0, errors.New("Reviewed IPv6 admission exclusion provenance mismatch")
	}
	if inputSHA[ReviewedIPv6RecordKey] != tableSHA || !manifestRecordsEqual(v6Sec.Records, v6Rows) {
		return 0, 0, errors.New("Reviewed IPv6 admission exclusion provenance mismatch")
	}
	if v6Sec.Role != DirectAdmissionRole {
		return 0, 0, errors.New("Missing exact foreign admission policy")
	}

	datSHA, err := replay.SHA256FileHex(opts.GeoIPPath)
	if err != nil {
		return 0, 0, err
	}
	if outSHA != datSHA {
		return 0, 0, errors.New("Reviewed IPv6 admission candidate DAT SHA-256 mismatch")
	}
	datBytes, err := os.ReadFile(opts.GeoIPPath)
	if err != nil {
		return 0, 0, err
	}
	cats, err := emit.DecodeDAT(datBytes)
	if err != nil {
		return 0, 0, err
	}
	ru, hasRU := cats["RU"]
	_, hasPriv := cats["PRIVATE"]
	if len(cats) != 2 || !hasRU || !hasPriv {
		return 0, 0, errors.New("Expected GeoIP categories RU and PRIVATE only")
	}

	regPrefixes, regRows, err := readFirstColumnTSVPrefixes(opts.RegionalTablePath)
	if err != nil {
		return 0, 0, err
	}
	regSHA, err := replay.SHA256FileHex(opts.RegionalTablePath)
	if err != nil {
		return 0, 0, err
	}
	var regSec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man["regional_admission_exclusions"], &regSec); err != nil {
		return 0, 0, errors.New("Reviewed IPv4 admission provenance mismatch")
	}
	if regSec.Role != DirectAdmissionRole || !manifestRecordsEqual(regSec.Records, regRows) || inputSHA["regional_admission_exclusions"] != regSHA {
		return 0, 0, errors.New("Reviewed IPv4 admission provenance mismatch")
	}

	if !core {
		return 0, 0, errors.New("reviewed IPv6 requires Core profile")
	}
	byoipSHA, err := replay.SHA256FileHex(byoipPath)
	if err != nil {
		return 0, 0, err
	}
	if inputSHA["reviewed_corporate_byoip"] != byoipSHA {
		return 0, 0, errors.New("Corporate BYOIP hash mismatch")
	}
	coreSHA, err := replay.SHA256FileHex(opts.CorePath)
	if err != nil {
		return 0, 0, err
	}
	if inputSHA["corporate_core_prefixes"] != coreSHA {
		return 0, 0, errors.New("Corporate core hash mismatch")
	}

	coreList, err := readCIDRList(opts.CorePath, false)
	if err != nil {
		return 0, 0, err
	}
	byoipList, _, err := readFirstColumnTSVPrefixes(byoipPath)
	if err != nil {
		return 0, 0, err
	}
	coreSp, err := ipset.FromPrefixes(append(coreList, byoipList...))
	if err != nil {
		return 0, 0, err
	}
	cdnSp, err := reviewedCDNForProfile(man, filepath.Dir(opts.TablePath), core)
	if err != nil {
		return 0, 0, err
	}
	geoSp, err := ipset.FromPrefixes(append(v6Prefixes, regPrefixes...))
	if err != nil {
		return 0, 0, err
	}
	exempt := coreSp.Union(cdnSp)
	mustExclude := geoSp.Subtract(exempt)
	if !ru.Intersect(mustExclude).IsEmpty() {
		return 0, 0, errors.New("DIRECT intersects reviewed foreign admission exclusion")
	}
	return len(regPrefixes), len(v6Prefixes), nil
}
