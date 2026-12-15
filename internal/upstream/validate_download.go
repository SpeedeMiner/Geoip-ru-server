package upstream

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var (
	AntifilterMinimum = map[string]int{
		"ip":     25000,
		"subnet": 35,
	}
	serviceInventoryHeader = []string{
		"service_name", "domains", "asn_or_cidr", "evidence_type",
		"verified_date", "evidence_url", "source_scope", "routing_hint",
	}
	hostDomainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	rirCountries = map[string]bool{"RU": true, "BY": true, "KZ": true}
	rirStatuses  = map[string]bool{"allocated": true, "assigned": true}
)

// ValidateNotErrorPage rejects empty or HTML/XML responses.
func ValidateNotErrorPage(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 4096)
	n, rerr := f.Read(buf)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return rerr
	}
	head := bytes.TrimPrefix(buf[:n], []byte{0xef, 0xbb, 0xbf})
	head = bytes.ToLower(bytes.TrimLeft(head, " \t\r\n"))
	if len(head) == 0 {
		return fmt.Errorf("empty or HTML/XML response: %s", path)
	}
	for _, prefix := range [][]byte{
		[]byte("<!doctype html"), []byte("<html"), []byte("<head"),
		[]byte("<body"), []byte("<?xml"), []byte("<error"),
	} {
		if bytes.HasPrefix(head, prefix) {
			return fmt.Errorf("empty or HTML/XML response: %s", path)
		}
	}
	return nil
}

// ValidateRIR verifies delegated stats header, age, per-family summaries, regional resources, and record counts.
func ValidateRIR(path, registry string, minRecords int, asOf time.Time) (int, error) {
	if minRecords <= 0 {
		minRecords = 100
	}
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	var hasHeader bool
	var expected int
	declared := map[string]int{}
	counts := map[string]int{}
	asnUnits := 0

	for i, lineRaw := range lines {
		line := strings.TrimSpace(lineRaw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		for j := range fields {
			fields[j] = strings.TrimSpace(fields[j])
		}
		if !hasHeader {
			if len(fields) < 7 || (fields[0] != "2" && !strings.HasPrefix(fields[0], "2.")) || strings.ToLower(fields[1]) != registry {
				return 0, fmt.Errorf("%s:%d: invalid delegated header", path, i+1)
			}
			exp, e1 := strconv.Atoi(fields[3])
			snap, e2 := time.Parse("20060102", fields[5])
			if e1 != nil || e2 != nil {
				return 0, fmt.Errorf("%s: invalid header count/date", path)
			}
			ageDays := int(asOf.UTC().Truncate(24*time.Hour).Sub(snap.UTC().Truncate(24*time.Hour)) / (24 * time.Hour))
			if ageDays < -2 || ageDays > 14 {
				return 0, fmt.Errorf("%s: delegated snapshot date %s out of range (age=%d days)", path, fields[5], ageDays)
			}
			expected = exp
			hasHeader = true
			continue
		}
		if len(fields) >= 6 && fields[1] == "*" && strings.ToLower(fields[5]) == "summary" {
			kind := strings.ToLower(fields[2])
			if _, exists := declared[kind]; strings.ToLower(fields[0]) != registry || exists || !isDigits(fields[4]) {
				return 0, fmt.Errorf("%s:%d: invalid summary", path, i+1)
			}
			v, _ := strconv.Atoi(fields[4])
			declared[kind] = v
			continue
		}
		kind := ""
		if len(fields) >= 3 {
			kind = strings.ToLower(fields[2])
		}
		if len(fields) < 7 || strings.ToLower(fields[0]) != registry || (kind != "asn" && kind != "ipv4" && kind != "ipv6") {
			return 0, fmt.Errorf("%s:%d: malformed resource record", path, i+1)
		}
		counts[kind]++
		if rirCountries[strings.ToUpper(fields[1])] && (kind == "ipv4" || kind == "ipv6") && rirStatuses[strings.ToLower(fields[6])] {
			addr, aerr := netip.ParseAddr(fields[3])
			if aerr != nil {
				return 0, fmt.Errorf("%s:%d: invalid regional %s resource", path, i+1, kind)
			}
			if kind == "ipv4" {
				cnt, cerr := strconv.ParseUint(fields[4], 10, 64)
				if !addr.Is4() || cerr != nil || cnt == 0 {
					return 0, fmt.Errorf("%s:%d: invalid regional ipv4 resource", path, i+1)
				}
			} else {
				plen, perr := strconv.Atoi(fields[4])
				if !addr.Is6() || perr != nil || plen <= 0 || plen > 128 {
					return 0, fmt.Errorf("%s:%d: invalid regional ipv6 resource", path, i+1)
				}
			}
		}
		if kind == "asn" {
			v, verr := strconv.Atoi(fields[4])
			if !isDigits(fields[4]) || verr != nil || v <= 0 {
				return 0, fmt.Errorf("%s:%d: invalid ASN range size", path, i+1)
			}
			asnUnits += v
		}
	}
	if !hasHeader {
		return 0, fmt.Errorf("%s: missing delegated header", path)
	}
	total := 0
	for _, c := range counts {
		total += c
	}
	if expected < minRecords || total != expected {
		return 0, fmt.Errorf("%s: declared record count differs from received data or is too small; declared=%d, actual=%d, asn_units=%d", path, expected, total, asnUnits)
	}
	for k, c := range counts {
		d, ok := declared[k]
		if !ok || d != c {
			return 0, fmt.Errorf("%s: per-family summary counts do not match records", path)
		}
	}
	for k, d := range declared {
		if counts[k] != d {
			return 0, fmt.Errorf("%s: per-family summary counts do not match records", path)
		}
	}
	return total, nil
}

// ValidateAntifilter verifies Antifilter ip.lst or subnet.lst minimum distinct usable rows.
func ValidateAntifilter(path, kind string, minRecords int) (valid, usable int, err error) {
	if minRecords <= 0 {
		var ok bool
		minRecords, ok = AntifilterMinimum[kind]
		if !ok {
			return 0, 0, fmt.Errorf("unknown antifilter feed kind %q", kind)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	records := map[netip.Prefix]bool{}
	usableSet := map[netip.Prefix]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	lineNum := 0
	for sc.Scan() {
		lineNum++
		token := sc.Text()
		if idx := strings.IndexByte(token, '#'); idx >= 0 {
			token = token[:idx]
		}
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		val, bitsPart, hasSlash := strings.Cut(token, "/")
		if strings.ContainsRune(val, '%') || (hasSlash && !isDigits(bitsPart)) {
			return 0, 0, fmt.Errorf("%s:%d: invalid Antifilter %s row", path, lineNum, kind)
		}
		var rec netip.Prefix
		if kind == "ip" {
			addr, aerr := netip.ParseAddr(val)
			if aerr != nil {
				return 0, 0, fmt.Errorf("%s:%d: expected exact host IP", path, lineNum)
			}
			if hasSlash {
				bits, berr := strconv.Atoi(bitsPart)
				if berr != nil || bits != addr.BitLen() {
					return 0, 0, fmt.Errorf("%s:%d: expected exact host IP", path, lineNum)
				}
			}
			rec = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			if !hasSlash {
				return 0, 0, fmt.Errorf("%s:%d: expected aligned, explicit non-default CIDR", path, lineNum)
			}
			p, perr := netip.ParsePrefix(token)
			if perr != nil || p != p.Masked() || p.Bits() == 0 {
				return 0, 0, fmt.Errorf("%s:%d: expected aligned, explicit non-default CIDR", path, lineNum)
			}
			rec = p
		}
		records[rec] = true
		if kind == "ip" || replay.SubnetAutoApproved(rec) {
			usableSet[rec] = true
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	if len(usableSet) < minRecords {
		return 0, 0, fmt.Errorf("%s: only %d distinct usable Antifilter %s records (%d distinct valid total); minimum=%d",
			path, len(usableSet), kind, len(records), minRecords)
	}
	return len(records), len(usableSet), nil
}

// ValidateIANA checks an IANA special-purpose CSV registry for IPv4 (4) or IPv6 (6).
func ValidateIANA(path string, family int) (nonGlobal, reachable int, err error) {
	tmpDir, err := os.MkdirTemp("", "iana-validate-*")
	if err != nil {
		return 0, 0, err
	}
	defer os.RemoveAll(tmpDir)
	// Reuse replay.BuildIANASpecialPrefixes by providing a minimal valid counterpart for the other family.
	v4Path, v6Path := path, path
	dummy := tmpDir + "/dummy.csv"
	if family == 4 {
		_ = os.WriteFile(dummy, []byte("Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n::1/128,Loopback,[RFC4291],2006-02,,True,True,False,False,False\n"), 0o644)
		v6Path = dummy
	} else {
		_ = os.WriteFile(dummy, []byte("Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n127.0.0.0/8,Loopback,[RFC1122],1981-09,,True,True,False,False,False\n"), 0o644)
		v4Path = dummy
	}
	ng, exc, err := replay.BuildIANASpecialPrefixes(v4Path, v6Path, tmpDir+"/priv.txt", tmpDir+"/pub.txt")
	if err != nil {
		return 0, 0, err
	}
	if family == 4 {
		return len(ng.V4.ToCIDRs()), len(exc.V4.ToCIDRs()), nil
	}
	return len(ng.V6.ToCIDRs()), len(exc.V6.ToCIDRs()), nil
}

// ValidateTelegram validates an official Telegram CIDR file.
func ValidateTelegram(path string) (int, error) {
	list, err := policy.ReadOfficialTelegram(path)
	return len(list), err
}

// ValidateSHA256 verifies a file matches an exact lowercase 64-hex SHA-256 digest.
func ValidateSHA256(path, expected string) error {
	if !sha256Re.MatchString(expected) {
		return errors.New("invalid pinned SHA-256")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("pinned input SHA-256 mismatch")
	}
	return nil
}

// ValidateServicesInput checks the Kyoresuas JSON service catalog (>= 50 services).
func ValidateServicesInput(path string) (services, uniquePrefixes int, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc) == 0 {
		return 0, 0, errors.New("invalid service catalog JSON")
	}
	prefixes := map[netip.Prefix]bool{}
	for svcName, body := range doc {
		var entry struct {
			IPv4  []string `json:"ipv4"`
			IPv6  []string `json:"ipv6"`
			CIDRs []string `json:"cidrs"`
		}
		var list []string
		if err := json.Unmarshal(body, &entry); err == nil {
			list = append(list, entry.IPv4...)
			list = append(list, entry.IPv6...)
			list = append(list, entry.CIDRs...)
		} else if err2 := json.Unmarshal(body, &list); err2 != nil {
			return 0, 0, fmt.Errorf("invalid service entry %q", svcName)
		}
		services++
		for _, tok := range list {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.ContainsRune(tok, '/') {
				p, perr := netip.ParsePrefix(tok)
				if perr != nil {
					return 0, 0, fmt.Errorf("invalid CIDR %q in service %q", tok, svcName)
				}
				prefixes[p.Masked()] = true
			} else {
				addr, aerr := netip.ParseAddr(tok)
				if aerr != nil {
					return 0, 0, fmt.Errorf("invalid IP %q in service %q", tok, svcName)
				}
				prefixes[netip.PrefixFrom(addr, addr.BitLen())] = true
			}
		}
	}
	if services < 50 {
		return 0, 0, fmt.Errorf("Kyoresuas ru-standard service catalog unexpectedly small: %d services", services)
	}
	return services, len(prefixes), nil
}

// ServiceInventoryRow represents one validated row of v41-service-inventory.tsv.
type ServiceInventoryRow struct {
	ServiceName  string
	Domains      string
	VerifiedDate string
	EvidenceURL  string
}

// ReadServiceInventory validates v41-service-inventory.tsv.
func ReadServiceInventory(path string, asOf time.Time) ([]ServiceInventoryRow, error) {
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}
	today := asOf.UTC().Truncate(24 * time.Hour)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil || !slices.Equal(header, serviceInventoryHeader) {
		return nil, fmt.Errorf("%s: invalid service inventory header", path)
	}
	names := map[string]bool{}
	domains := map[string]bool{}
	var out []ServiceInventoryRow
	rowNum := 1
	for {
		rec, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		rowNum++
		if rerr != nil || len(rec) != len(serviceInventoryHeader) {
			return nil, fmt.Errorf("%s:%d: missing or malformed field", path, rowNum)
		}
		m := map[string]string{}
		for i, col := range serviceInventoryHeader {
			v := rec[i]
			if v == "" || v != strings.TrimSpace(v) {
				return nil, fmt.Errorf("%s:%d: missing or malformed field", path, rowNum)
			}
			m[col] = v
		}
		name, domain := m["service_name"], m["domains"]
		if names[name] || domains[domain] || len(domain) > 253 || !hostDomainRe.MatchString(domain) {
			return nil, fmt.Errorf("%s:%d: invalid or duplicate service/domain", path, rowNum)
		}
		names[name] = true
		domains[domain] = true
		u, uerr := url.Parse(m["evidence_url"])
		if uerr != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(m["evidence_url"], " \t\r\n") {
			return nil, fmt.Errorf("%s:%d: invalid evidence URL", path, rowNum)
		}
		verified, verr := time.Parse(time.DateOnly, m["verified_date"])
		if verr != nil || verified.Format(time.DateOnly) != m["verified_date"] || verified.After(today) {
			return nil, fmt.Errorf("%s:%d: evidence date is in the future", path, rowNum)
		}
		if m["evidence_type"] != "OFFICIAL_DOMAIN" || m["source_scope"] != "LOCAL_CRITICAL" || m["routing_hint"] != "DOMAIN_REVIEW" || m["asn_or_cidr"] != "-" {
			return nil, fmt.Errorf("%s:%d: unsupported evidence claim or inferred routing", path, rowNum)
		}
		out = append(out, ServiceInventoryRow{
			ServiceName:  name,
			Domains:      domain,
			VerifiedDate: m["verified_date"],
			EvidenceURL:  m["evidence_url"],
		})
	}
	if len(out) == 0 {
		return nil, errors.New("service inventory is empty")
	}
	return out, nil
}

// FormatServiceInventoryReport renders the Markdown summary table for v41-service-inventory.tsv.
func FormatServiceInventoryReport(rows []ServiceInventoryRow) string {
	var sb strings.Builder
	sb.WriteString("## Critical service inventory (review only)\n\n")
	sb.WriteString("Official domain evidence only; no claim of Ministry whitelist membership, IP reachability or dedicated CIDRs.\n\n")
	sb.WriteString("| Service | Domain | Mapping | Verified |\n|---|---|---|---|\n")
	for _, r := range rows {
		name := strings.ReplaceAll(strings.ReplaceAll(r.ServiceName, "|", `\|`), "\n", " ")
		fmt.Fprintf(&sb, "| %s | `%s` | domain review; no ASN/CIDR asserted | %s |\n", name, r.Domains, r.VerifiedDate)
	}
	return sb.String()
}
