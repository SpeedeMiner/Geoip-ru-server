package replay

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

var rirNames = []string{"afrinic", "apnic", "arin", "lacnic", "ripencc"}

var rirFileNames = map[string]string{
	"afrinic": "delegated-afrinic-latest",
	"apnic":   "delegated-apnic-latest",
	"arin":    "delegated-arin-extended-latest",
	"lacnic":  "delegated-lacnic-latest",
	"ripencc": "delegated-ripencc-latest",
}

const maxRIRSnapshotAgeDays = 14

var ianaFootnoteRE = regexp.MustCompile(`(?:\s*\[[0-9]+\])+\s*$`)

func stripIANANotes(value string) string {
	return strings.TrimSpace(ianaFootnoteRE.ReplaceAllString(strings.TrimSpace(value), ""))
}

func summarizeIPv4Range(first uint32, count uint64) []netip.Prefix {
	if count == 0 || uint64(first)+count-1 > 0xffffffff {
		return nil
	}
	end := uint32(uint64(first) + count - 1)
	s, err := ipset.FromRanges32([]ipset.Range32{{Start: first, End: end}})
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, p := range s.ToCIDRs() {
		if p.Bits() == 0 {
			continue
		}
		out = append(out, p)
	}
	return out
}

func validateRIRHeader(lines []string, expectedRegistry string, reference time.Time) (time.Time, error) {
	for _, raw := range lines {
		norm := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if norm == "" || strings.HasPrefix(norm, "#") {
			continue
		}
		fields := strings.Split(norm, "|")
		if len(fields) >= 7 {
			ver := strings.TrimSpace(fields[0])
			reg := strings.ToLower(strings.TrimSpace(fields[1]))
			if (ver == "2" || strings.HasPrefix(ver, "2.")) && reg == expectedRegistry {
				dateStr := strings.TrimSpace(fields[5])
				snapDate, err := time.Parse("20060102", dateStr)
				if err != nil {
					return time.Time{}, errSyntax("invalid snapshot enddate in %s: %q", expectedRegistry, dateStr)
				}
				age := int(reference.Sub(snapDate).Hours() / 24)
				if age > maxRIRSnapshotAgeDays {
					return time.Time{}, errGuard("RIR snapshot %s is stale (%d days old, max %d)", expectedRegistry, age, maxRIRSnapshotAgeDays)
				}
				return snapDate, nil
			}
		}
	}
	return time.Time{}, errSyntax("invalid/mismatched %s stats header", expectedRegistry)
}

// BuildRIRInventories ports build_v41_rir_legacy_inventory.py and build_rir_rukzby_prefixes.py.
func BuildRIRInventories(
	rirPaths map[string]string,
	asOf time.Time,
	asnOut, byKzASNOut, ruPrefixOut, legacyStatsOut string,
	rukzbyOut, rukzbyStatsOut string,
) (ruASNs map[uint32]bool, byKzASNs map[uint32]bool, ruRIRSpace ipset.Space, err error) {
	return buildRIRInventories(rirPaths, asOf, asnOut, byKzASNOut, ruPrefixOut, legacyStatsOut,
		rukzbyOut, rukzbyStatsOut, nil)
}

func buildRIRInventories(
	rirPaths map[string]string, asOf time.Time,
	asnOut, byKzASNOut, ruPrefixOut, legacyStatsOut, rukzbyOut, rukzbyStatsOut string,
	visit func(string, time.Time, []string) error,
) (ruASNs map[uint32]bool, byKzASNs map[uint32]bool, ruRIRSpace ipset.Space, err error) {
	ruASNs = make(map[uint32]bool)
	byKzASNs = make(map[uint32]bool)
	ruPrefixesSet := make(map[netip.Prefix]bool)
	type rukzbyRow struct {
		country, prefix, registry, status string
		parsed                            netip.Prefix
	}
	rukzbyUnique := make(map[string]rukzbyRow)
	var legacySummaries, rukzbySummaries []string

	for _, reg := range rirNames {
		path := rirPaths[reg]
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, nil, ipset.Space{}, errSyntax("cannot read %s delegated stats: %v", reg, rerr)
		}
		lines := splitLinesLF(data)
		if len(lines) == 0 {
			return nil, nil, ipset.Space{}, errSyntax("empty delegated stats file: %s", reg)
		}
		snapDate, herr := validateRIRHeader(lines, reg, asOf)
		if herr != nil {
			return nil, nil, ipset.Space{}, herr
		}
		resources := 0
		generated := 0
		regRows := 0
		for _, raw := range lines {
			norm := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
			if norm == "" || strings.HasPrefix(norm, "#") {
				continue
			}
			fields := strings.Split(norm, "|")
			for i := range fields {
				fields[i] = strings.TrimSpace(fields[i])
			}
			if visit != nil {
				if err := visit(rirFileNames[reg], asOf, fields); err != nil {
					return nil, nil, ipset.Space{}, fmt.Errorf("%s policy inventory: %w", reg, err)
				}
			}
			if len(fields) < 7 {
				continue
			}
			rir := strings.ToLower(strings.TrimSpace(fields[0]))
			country := strings.ToUpper(strings.TrimSpace(fields[1]))
			kind := strings.ToLower(strings.TrimSpace(fields[2]))
			start := strings.TrimSpace(fields[3])
			valStr := strings.TrimSpace(fields[4])
			status := strings.ToLower(strings.TrimSpace(fields[6]))
			if rir != reg || (country != "RU" && country != "BY" && country != "KZ") {
				continue
			}
			if status != "allocated" && status != "assigned" && status != "legacy" {
				continue
			}
			switch kind {
			case "asn":
				first, e1 := strconv.ParseUint(start, 10, 64)
				count, e2 := strconv.ParseUint(valStr, 10, 64)
				if e1 != nil || e2 != nil || first < 1 || count < 1 || first+count-1 > 4294967295 {
					continue
				}
				for a := first; a < first+count; a++ {
					if country == "RU" {
						ruASNs[uint32(a)] = true
					} else {
						byKzASNs[uint32(a)] = true
					}
				}
			case "ipv4":
				addr, aerr := netip.ParseAddr(start)
				count, cerr := strconv.ParseUint(valStr, 10, 64)
				if aerr != nil || !addr.Is4() || cerr != nil || count < 1 {
					continue
				}
				firstIP, _ := ipset.Uint32FromAddr(addr)
				nets := summarizeIPv4Range(firstIP, count)
				if len(nets) == 0 {
					continue
				}
				resources++
				generated += len(nets)
				for _, p := range nets {
					if country == "RU" {
						ruPrefixesSet[p] = true
					}
					pStr := FormatPrefixPython(p)
					key := country + "\t" + pStr + "\t" + reg + "\t" + status
					if _, exists := rukzbyUnique[key]; !exists {
						rukzbyUnique[key] = rukzbyRow{country: country, prefix: pStr, registry: reg, status: status, parsed: p}
						regRows++
					}
				}
			case "ipv6":
				addr, aerr := netip.ParseAddr(start)
				bitsLen, berr := strconv.Atoi(valStr)
				if aerr != nil || !addr.Is6() || berr != nil || bitsLen <= 0 || bitsLen > 128 {
					continue
				}
				p := netip.PrefixFrom(addr, bitsLen).Masked()
				if p.Bits() == 0 {
					continue
				}
				resources++
				generated++
				if country == "RU" {
					ruPrefixesSet[p] = true
				}
				pStr := FormatPrefixPython(p)
				key := country + "\t" + pStr + "\t" + reg + "\t" + status
				if _, exists := rukzbyUnique[key]; !exists {
					rukzbyUnique[key] = rukzbyRow{country: country, prefix: pStr, registry: reg, status: status, parsed: p}
					regRows++
				}
			}
		}
		snapStr := snapDate.Format("2006-01-02")
		legacySummaries = append(legacySummaries, fmt.Sprintf("%s: snapshot=%s; resource_records=%d; CIDR_components=%d", reg, snapStr, resources, generated))
		rukzbySummaries = append(rukzbySummaries, fmt.Sprintf("%s: snapshot=%s; resource_records=%d; CIDR_components=%d; unique_country_registry_rows=%d", reg, snapStr, resources, generated, regRows))
	}

	writeASNs := func(path, header string, m map[uint32]bool) error {
		list := make([]uint32, 0, len(m))
		for asn := range m {
			list = append(list, asn)
		}
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		var sb strings.Builder
		sb.WriteString(header + "\n")
		for _, asn := range list {
			fmt.Fprintf(&sb, "AS%d\n", asn)
		}
		return writeLF(path, sb.String())
	}
	if err := writeASNs(asnOut, "# RIR delegated-stats registered RU ASNs", ruASNs); err != nil {
		return nil, nil, ipset.Space{}, err
	}
	if err := writeASNs(byKzASNOut, "# RIR delegated-stats registered BY/KZ ASNs", byKzASNs); err != nil {
		return nil, nil, ipset.Space{}, err
	}

	ruList := make([]netip.Prefix, 0, len(ruPrefixesSet))
	for p := range ruPrefixesSet {
		ruList = append(ruList, p)
	}
	sortPrefixList(ruList)
	var ruSB strings.Builder
	ruSB.WriteString("# RIR delegated-stats registered RU public IP prefixes\n")
	for _, p := range ruList {
		ruSB.WriteString(FormatPrefixPython(p) + "\n")
	}
	if err := writeLF(ruPrefixOut, ruSB.String()); err != nil {
		return nil, nil, ipset.Space{}, err
	}
	ruRIRSpace, err = ipset.FromPrefixes(ruList)
	if err != nil {
		return nil, nil, ipset.Space{}, err
	}

	if err := writeLF(legacyStatsOut,
		"Generated UTC: "+asOf.UTC().Format(time.RFC3339)+"\n"+
			"Freshness reference UTC date: "+asOf.Format("2006-01-02")+"\n"+
			strings.Join(legacySummaries, "\n")+"\n"+
			fmt.Sprintf("RU ASNs: %d\nBY/KZ ASNs: %d\nRU prefixes: %d\n", len(ruASNs), len(byKzASNs), len(ruList)),
	); err != nil {
		return nil, nil, ipset.Space{}, err
	}

	rows := make([]rukzbyRow, 0, len(rukzbyUnique))
	for _, r := range rukzbyUnique {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].country != rows[j].country {
			return rows[i].country < rows[j].country
		}
		if rows[i].parsed != rows[j].parsed {
			return prefixSortLess(rows[i].parsed, rows[j].parsed)
		}
		if rows[i].registry != rows[j].registry {
			return rows[i].registry < rows[j].registry
		}
		return rows[i].status < rows[j].status
	})
	var tsv strings.Builder
	tsv.WriteString("country\tprefix\tregistry\tstatus\n")
	for _, r := range rows {
		fmt.Fprintf(&tsv, "%s\t%s\t%s\t%s\n", r.country, r.prefix, r.registry, r.status)
	}
	if err := writeLF(rukzbyOut, tsv.String()); err != nil {
		return nil, nil, ipset.Space{}, err
	}
	if err := writeLF(rukzbyStatsOut,
		"Generated UTC: "+asOf.UTC().Format(time.RFC3339)+"\n"+
			"Freshness reference UTC date: "+asOf.Format("2006-01-02")+"\n"+
			"Rows are resource registration evidence; they do not imply physical geolocation or current BGP reachability.\n"+
			strings.Join(rukzbySummaries, "\n")+"\n"+
			fmt.Sprintf("Total RU+BY+KZ resource rows: %d\n", len(rows)),
	); err != nil {
		return nil, nil, ipset.Space{}, err
	}
	return ruASNs, byKzASNs, ruRIRSpace, nil
}

// ReadIANARegistry parses and validates one IANA special-purpose registry.
func ReadIANARegistry(path string, family int) ([]netip.Prefix, []netip.Prefix, error) {
	var minPriv, minPub int
	switch family {
	case 4:
		minPriv, minPub = 15, 4
	case 6:
		minPriv, minPub = 10, 6
	default:
		return nil, nil, errSyntax("invalid IANA family %d", family)
	}
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return nil, nil, rerr
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	r := csv.NewReader(bytes.NewReader(data))
	r.LazyQuotes = true
	header, herr := r.Read()
	if herr != nil {
		return nil, nil, errSyntax("invalid IANA CSV header in %s: %v", path, herr)
	}
	addrCol, reachCol := -1, -1
	addrCount, reachCount := 0, 0
	for i, col := range header {
		switch col {
		case "Address Block":
			addrCol = i
			addrCount++
		case "Globally Reachable":
			reachCol = i
			reachCount++
		}
	}
	if addrCount != 1 || reachCount != 1 {
		return nil, nil, errSyntax("unexpected IANA CSV schema: %s", path)
	}
	privSet := make(map[netip.Prefix]bool)
	pubSet := make(map[netip.Prefix]bool)
	for {
		rec, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, nil, errSyntax("malformed IANA CSV record in %s: %v", path, e)
		}
		status := strings.ToLower(stripIANANotes(rec[reachCol]))
		if status != "" && status != "n/a" && status != "true" && status != "false" {
			return nil, nil, errSyntax("unknown IANA reachability %q in %s", status, path)
		}
		for _, part := range strings.Split(rec[addrCol], ",") {
			token := stripIANANotes(part)
			if !strings.Contains(token, "/") {
				return nil, nil, errSyntax("missing prefix length in IANA CSV %s: %q", path, token)
			}
			p, perr := parsePrefixStringStrict(token)
			if perr != nil || p.Bits() == 0 {
				return nil, nil, errSyntax("invalid IPv%d CIDR %q in %s", family, token, path)
			}
			isFam := (family == 4 && p.Addr().Is4()) || (family == 6 && p.Addr().Is6())
			if !isFam {
				return nil, nil, errSyntax("wrong family CIDR %q in %s", token, path)
			}
			switch status {
			case "true":
				pubSet[p] = true
			case "false":
				privSet[p] = true
			}
		}
	}
	for p := range privSet {
		if pubSet[p] {
			return nil, nil, errSyntax("conflicting reachability for %s in %s", FormatPrefixPython(p), path)
		}
	}
	if len(privSet) < minPriv || len(pubSet) < minPub {
		return nil, nil, errGuard("unusually small IPv%d IANA registry: non-global=%d (min %d), global=%d (min %d)", family, len(privSet), minPriv, len(pubSet), minPub)
	}
	priv := make([]netip.Prefix, 0, len(privSet))
	for p := range privSet {
		priv = append(priv, p)
	}
	pub := make([]netip.Prefix, 0, len(pubSet))
	for p := range pubSet {
		pub = append(pub, p)
	}
	return priv, pub, nil
}

// BuildIANASpecialPrefixes ports build_v41_iana_special_prefixes.py.
func BuildIANASpecialPrefixes(v4CSV, v6CSV, privateOut, reachableOut string) (nonGlobal, exceptions ipset.Space, err error) {
	return buildIANASpecialPrefixes(v4CSV, v6CSV, privateOut, reachableOut, nil)
}

func buildIANASpecialPrefixes(v4CSV, v6CSV, privateOut, reachableOut string, visit func(int, []netip.Prefix, []netip.Prefix) error) (nonGlobal, exceptions ipset.Space, err error) {

	priv4, pub4, err := ReadIANARegistry(v4CSV, 4)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	priv6, pub6, err := ReadIANARegistry(v6CSV, 6)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	if visit != nil {
		if err := visit(32, priv4, pub4); err != nil {
			return ipset.Space{}, ipset.Space{}, err
		}
		if err := visit(128, priv6, pub6); err != nil {
			return ipset.Space{}, ipset.Space{}, err
		}
	}
	allPriv := append(priv4, priv6...)
	allPub := append(pub4, pub6...)
	sortPrefixList(allPriv)
	sortPrefixList(allPub)

	var privSB strings.Builder
	privSB.WriteString("# IANA Special-Purpose entries where Globally Reachable=False\n")
	for _, p := range allPriv {
		// Python 3.13+ renders mapped IPv6 with a dotted IPv4 suffix.
		// Preserve IPv6 family and match normalized input bytes.
		privSB.WriteString(p.String() + "\n")
	}
	if err := writeLF(privateOut, privSB.String()); err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	var pubSB strings.Builder
	pubSB.WriteString("# IANA Special-Purpose entries where Globally Reachable=True; carve-outs from broad special blocks\n")
	for _, p := range allPub {
		pubSB.WriteString(p.String() + "\n")
	}
	if err := writeLF(reachableOut, pubSB.String()); err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	nonGlobal, err = ipset.FromPrefixes(allPriv)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	exceptions, err = ipset.FromPrefixes(allPub)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, err
	}
	return nonGlobal, exceptions, nil
}
