package maint

import (
	"bufio"
	"compress/bzip2"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const caidaCompressedLimit = 16 << 20
const caidaExpandedLimit = 64 << 20

type caidaCandidate struct {
	ASN       uint32
	Providers []uint32
}

// parseCAIDACustomers treats provider relationships as discovery signals only.
func parseCAIDACustomers(path string, seedProviders, exclude map[uint32]bool, minProviders int) ([]caidaCandidate, error) {
	if minProviders < 1 {
		return nil, fmt.Errorf("CAIDA minimum providers must be positive")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	compressed := strings.HasSuffix(strings.ToLower(path), ".bz2")
	limit := int64(caidaExpandedLimit)
	if compressed {
		limit = caidaCompressedLimit
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("CAIDA input exceeds size limit or is not a regular file")
	}
	raw := &io.LimitedReader{R: f, N: limit + 1}
	var reader io.Reader = raw
	if compressed {
		reader = bzip2.NewReader(raw)
	}
	expanded := &io.LimitedReader{R: reader, N: caidaExpandedLimit + 1}
	scanner := bufio.NewScanner(expanded)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	providers := map[uint32]map[uint32]bool{}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		if (len(fields) != 3 && len(fields) != 4) || strings.TrimSpace(fields[2]) != "-1" {
			continue
		}
		p, e1 := strconv.ParseUint(strings.TrimSpace(fields[0]), 10, 32)
		c, e2 := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 32)
		if e1 != nil || e2 != nil || p == 0 || c == 0 || p == c || !seedProviders[uint32(p)] || exclude[uint32(c)] {
			continue
		}
		if providers[uint32(c)] == nil {
			providers[uint32(c)] = map[uint32]bool{}
		}
		providers[uint32(c)][uint32(p)] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read CAIDA input: %w", err)
	}
	if expanded.N == 0 || raw.N == 0 {
		return nil, fmt.Errorf("CAIDA input exceeds size limit")
	}
	result := []caidaCandidate{}
	for asn, set := range providers {
		if len(set) < minProviders {
			continue
		}
		c := caidaCandidate{ASN: asn}
		for p := range set {
			c.Providers = append(c.Providers, p)
		}
		sort.Slice(c.Providers, func(i, j int) bool { return c.Providers[i] < c.Providers[j] })
		result = append(result, c)
	}
	sort.Slice(result, func(i, j int) bool {
		if len(result[i].Providers) != len(result[j].Providers) {
			return len(result[i].Providers) > len(result[j].Providers)
		}
		return result[i].ASN < result[j].ASN
	})
	return result, nil
}

// The project priority list contains the curated RU/BY/KZ monitoring seeds.
func readCAIDASeedProviders(path string) (map[uint32]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seeds := map[uint32]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "AS") {
			return nil, fmt.Errorf("invalid CAIDA seed %q", line)
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(line, "AS"), 10, 32)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid CAIDA seed %q", line)
		}
		seeds[uint32(n)] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("empty CAIDA seed list")
	}
	return seeds, nil
}

func mergeCAIDADiscovery(discovery map[string]any, customers []caidaCandidate, progress map[string]any, now time.Time) {
	rows := discovery["candidates"].([]map[string]any)
	byASN := make(map[uint32]map[string]any, len(rows))
	for _, row := range rows {
		byASN[row["asn"].(uint32)] = row
	}
	added := make([]map[string]any, 0, len(customers))
	for _, c := range customers {
		reason := fmt.Sprintf("CAIDA customer of seed providers %v", c.Providers)
		row := map[string]any{"asn": c.ASN, "organization": "", "presumed_group": "", "discovery_sources": []string{"caida:as-rel"}, "discovery_reasons": []string{reason}, "evidence_status": "INSUFFICIENT", "automatic_admission": false}
		added = append(added, row)
		if existing := byASN[c.ASN]; existing != nil {
			existing["discovery_sources"] = researchStrings(existing["discovery_sources"], row["discovery_sources"])
			existing["discovery_reasons"] = researchStrings(existing["discovery_reasons"], row["discovery_reasons"])
		} else {
			rows = append(rows, row)
			byASN[c.ASN] = row
		}
	}
	discovery["candidates"] = rows
	if progress != nil {
		enqueueResearchCandidates(progress, added, now)
		entries := progress["candidates"].(map[string]any)
		for _, c := range customers {
			entry := entries[strconv.FormatUint(uint64(c.ASN), 10)].(map[string]any)
			if entry["lifecycle_status"] == "NEW" && entry["evidence_status"] == nil {
				entry["evidence_status"] = "INSUFFICIENT"
			}
		}
	}
}
