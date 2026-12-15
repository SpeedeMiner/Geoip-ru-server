package sourcehealth

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

func readStrictPrefix(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		return bgpindex.ParseStrictPrefix(text)
	}
	a, err := netip.ParseAddr(text)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("invalid CIDR or address")
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

type originRecords map[netip.Prefix][]uint32

var baseOriginLabel = regexp.MustCompile(`\bAS([0-9]+)\b`)

func readOrigins(path string, materialized bool) (originRecords, error) {
	raw, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(raw) {
		return nil, errors.New("unreadable selected origins")
	}
	if !materialized {
		raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	}
	records := make(originRecords)
	lines := bufio.NewScanner(bytes.NewReader(raw))
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefixText, labels, found := strings.Cut(line, "#")
		prefix, err := readStrictPrefix(strings.TrimSpace(prefixText))
		if !found || err != nil || prefix.Bits() == 0 {
			return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
		}
		if _, duplicate := records[prefix]; duplicate {
			return nil, failure("DUPLICATE_RECORD", "selected-origins")
		}
		seen := make(map[uint32]bool)
		if !materialized {
			for _, label := range baseOriginLabel.FindAllString(labels, -1) {
				asn, err := bgpindex.ParseASNToken(label)
				if err != nil {
					return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
				}
				seen[asn] = true
			}
			if len(seen) == 0 {
				return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
			}
			records[prefix] = slices.Sorted(maps.Keys(seen))
			continue
		}
		for _, token := range strings.Split(strings.TrimSpace(labels), ",") {
			if !strings.HasPrefix(token, "AS") || len(token) < 3 || token[2] == '0' {
				return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
			}
			for _, c := range token[2:] {
				if c < '0' || c > '9' {
					return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
				}
			}
			asn, err := bgpindex.ParseASNToken(token)
			if err != nil {
				return nil, failure("INVALID_ORIGIN_LABEL", "selected-origins")
			}
			if seen[asn] {
				return nil, failure("DUPLICATE_RECORD", "selected-origins")
			}
			seen[asn] = true
		}
		records[prefix] = slices.Sorted(maps.Keys(seen))
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, failure("EMPTY_SOURCE", "selected-origins")
	}
	return records, nil
}

type originAdmission struct {
	regional [][2]uint64
	curated  map[uint32]bool
	guard    map[uint32]bool
	fallback ipset.Space
}

// Use the same curated and reviewed admission inputs as the Python comparator.
// The worker supplies the already validated RIR and W1ZARDZ prefix inventory.
func loadOriginAdmission(dataDir string, regional [][2]uint64, guard map[uint32]bool, fallback []netip.Prefix) (*originAdmission, error) {
	context := &originAdmission{regional: regional, curated: make(map[uint32]bool), guard: guard}
	for _, name := range []string{"geoip_RU_company_asns.tsv", "v42-verified-service-overlay.tsv"} {
		raw, err := os.ReadFile(filepath.Join(dataDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n") {
			token, _, _ := strings.Cut(strings.TrimSpace(line), "\t")
			token = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(token)), "AS")
			if len(token) == 0 || token[0] < '1' || token[0] > '9' {
				continue
			}
			asn, err := strconv.ParseUint(token, 10, 32)
			if err == nil {
				context.curated[uint32(asn)] = true
			}
		}
	}
	for _, spec := range []struct{ name, column string }{
		{"v41-reviewed-corporate-byoip.tsv", "prefix"},
		{"v41-reviewed-operator-prefixes.tsv", "prefix"},
		{"v41-static-overrides.tsv", "cidr"},
		{"v41-reviewed-reachable-cdn.tsv", "address"},
		{"v41-temporary-release-retention.tsv", "prefix"},
	} {
		raw, err := os.ReadFile(filepath.Join(dataDir, spec.name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
		reader.Comma, reader.FieldsPerRecord = '\t', -1
		header, err := reader.Read()
		if errors.Is(err, io.EOF) {
			continue
		}
		if err != nil {
			return nil, err
		}
		column := slices.Index(header, spec.column)
		if column < 0 {
			continue
		}
		for {
			row, err := reader.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			if column >= len(row) {
				continue
			}
			token := strings.TrimSpace(row[column])
			if token == "" || strings.HasPrefix(token, "#") {
				continue
			}
			prefix, err := readStrictPrefix(token)
			if err != nil {
				return nil, err
			}
			fallback = append(fallback, prefix)
		}
	}
	var err error
	context.fallback, err = ipset.FromPrefixes(fallback)
	return context, err
}

func compareOrigins(old, current originRecords, admission *originAdmission) ([]any, error) {
	rows := make([]any, 0, 2)
	for _, family := range []int{4, 6} {
		common, changed, replaced := 0, 0, 0
		var affected []netip.Prefix
		for prefix, previous := range old {
			now, found := current[prefix]
			if !found || prefix.Addr().Is4() != (family == 4) {
				continue
			}
			common++
			if !slices.Equal(previous, now) {
				changed++
			}
			if slices.ContainsFunc(previous, func(asn uint32) bool { return slices.Contains(now, asn) }) {
				continue
			}
			replaced++
			if admission != nil {
				guarded := slices.ContainsFunc(now, func(asn uint32) bool { return admission.guard[asn] })
				if !guarded && slices.ContainsFunc(now, func(asn uint32) bool {
					if admission.curated[asn] {
						return true
					}
					// Regional ranges are sorted and merged by the inventory worker.
					_, found := slices.BinarySearchFunc(admission.regional, uint64(asn), func(r [2]uint64, value uint64) int {
						if r[1] < value {
							return -1
						}
						if r[0] > value {
							return 1
						}
						return 0
					})
					return found
				}) {
					continue
				}
				space, err := ipset.FromPrefixes([]netip.Prefix{prefix})
				if err != nil {
					return nil, err
				}
				if space.Subtract(admission.fallback).IsEmpty() {
					continue
				}
			}
			affected = append(affected, prefix)
		}
		space, err := ipset.FromPrefixes(affected)
		if err != nil {
			return nil, err
		}
		digest := sha256.New()
		fmt.Fprint(digest, "A\n")
		for _, r := range space.V4.Ranges() {
			fmt.Fprintf(digest, "%032x-%032x\n", r.Start, r.End)
		}
		for _, r := range space.V6.Ranges() {
			fmt.Fprintf(digest, "%016x%016x-%016x%016x\n", r.Start.Hi, r.Start.Lo, r.End.Hi, r.End.Lo)
		}
		fmt.Fprint(digest, "R\n")
		reasons := []string{}
		row := map[string]any{"source": "selected-origin-labels", "family": family,
			"common_records": common, "changed_records": changed, "replaced_records": replaced,
			"affected_intervals_digest": fmt.Sprintf("%x", digest.Sum(nil)), "needs_review": len(affected) != 0}
		if admission == nil {
			if replaced != 0 {
				reasons = append(reasons, "ORIGIN_LABEL_REPLACED")
			}
		} else {
			confirmed := replaced - len(affected)
			row["admissible_replaced_records"], row["unconfirmed_replaced_records"] = confirmed, len(affected)
			blocking := []string{}
			warnings := []map[string]any{}
			if len(affected) != 0 {
				reasons = append(reasons, "ORIGIN_ADMISSION_LOST")
				blocking = append(blocking, reasons...)
			} else if replaced != 0 {
				reasons = append(reasons, "ORIGIN_LABEL_REPLACED")
			}
			if confirmed != 0 {
				warnings = append(warnings, map[string]any{"reason_code": "ORIGIN_LABEL_REPLACED", "records": confirmed})
			}
			if replaced != 0 {
				row["blocking_reasons"], row["warnings"] = blocking, warnings
			}
		}
		row["reasons"] = reasons
		rows = append(rows, row)
	}
	return rows, nil
}

func readRegions(path string) (map[string][]netip.Prefix, error) {
	raw, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(raw) {
		return nil, errors.New("unreadable regional RIR inventory")
	}
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.Comma, reader.FieldsPerRecord, reader.LazyQuotes = '\t', -1, true
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	columns := make(map[string]int)
	for i, name := range header {
		columns[name] = i
	}
	for _, name := range []string{"country", "prefix", "registry", "status"} {
		if _, found := columns[name]; !found {
			return nil, errors.New("invalid regional RIR header")
		}
	}
	groups := map[string][]netip.Prefix{"RIR:RU": nil, "RIR:BY": nil, "RIR:KZ": nil}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(row) > len(header) || len(row) <= max(columns["country"], columns["prefix"]) {
			return nil, errors.New("invalid regional RIR record")
		}
		name := "RIR:" + row[columns["country"]]
		group, found := groups[name]
		prefix, err := readStrictPrefix(row[columns["prefix"]])
		if !found || err != nil {
			return nil, errors.New("invalid regional RIR prefix or country")
		}
		groups[name] = append(group, prefix)
	}
	return groups, nil
}

func materializedInputs(input Snapshot, manifest buildPolicy, rawTelegramPath, tsvPath string) (originRecords, error) {
	for _, item := range []struct{ path, sha string }{
		{input.Origins, manifest.RegionalOrigins.SelectedSHA},
		{input.RIR, manifest.InputSHA["regional_rir_inventory"]},
		{input.Telegram, manifest.Telegram.SHA},
	} {
		if err := verifyDigest(item.path, item.sha); err != nil {
			return nil, err
		}
	}
	origins, err := readOrigins(input.Origins, true)
	if err != nil {
		return nil, err
	}
	groups, err := readRegions(input.RIR)
	if err != nil {
		return nil, err
	}
	groups["selected-origins"] = slices.Collect(maps.Keys(origins))
	groups["Telegram"], err = policy.ReadOfficialTelegram(input.Telegram)
	if err != nil {
		return nil, err
	}
	rawTelegram := groups["Telegram"]
	if rawTelegramPath != input.Telegram {
		rawTelegram, err = policy.ReadOfficialTelegram(rawTelegramPath)
		if err != nil {
			return nil, failure("MANDATORY_RAW_SEMANTIC_INVALID", "telegram-official-cidrs.txt")
		}
	}
	var out bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		nets := groups[name]
		if len(nets) == 0 {
			return nil, failure("EMPTY_SOURCE", name)
		}
		for _, p := range nets {
			if p.Addr().Is4() && p.Bits() < 8 || !p.Addr().Is4() && p.Bits() < 16 {
				return nil, failure("OVERBROAD_PREFIX", name)
			}
			fmt.Fprintf(&out, "derived\t%s\t%s\n", name, p)
		}
	}
	for _, p := range rawTelegram {
		fmt.Fprintf(&out, "raw\ttelegram-official-cidrs.txt\t%s\n", p)
	}
	return origins, os.WriteFile(tsvPath, out.Bytes(), 0o600)
}
