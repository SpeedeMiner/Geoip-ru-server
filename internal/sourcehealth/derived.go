package sourcehealth

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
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

func compareOrigins(old, current originRecords) []any {
	rows := make([]any, 0, 2)
	for _, family := range []int{4, 6} {
		common, changed, replaced := 0, 0, 0
		for prefix, previous := range old {
			now, found := current[prefix]
			if !found || prefix.Addr().Is4() != (family == 4) {
				continue
			}
			common++
			if !slices.Equal(previous, now) {
				changed++
			}
			if !slices.ContainsFunc(previous, func(asn uint32) bool { return slices.Contains(now, asn) }) {
				replaced++
			}
		}
		reasons := []string{}
		if replaced != 0 {
			reasons = append(reasons, "ORIGIN_LABEL_REPLACED")
		}
		rows = append(rows, map[string]any{"source": "selected-origin-labels", "family": family,
			"common_records": common, "changed_records": changed, "replaced_records": replaced,
			"reasons": reasons, "needs_review": replaced != 0})
	}
	return rows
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
