package asn

import (
	"bufio"
	"compress/bzip2"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

const caidaCompressedLimit = 16 << 20
const caidaExpandedLimit = 64 << 20

type CAIDACandidate struct {
	ASN       uint32
	Providers []uint32
}

// parseCAIDACustomers treats provider relationships as discovery signals only.
func ParseCAIDACustomers(path string, seedProviders, exclude map[uint32]bool, minProviders int) ([]CAIDACandidate, error) {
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
	result := []CAIDACandidate{}
	for asn, set := range providers {
		if len(set) < minProviders {
			continue
		}
		c := CAIDACandidate{ASN: asn}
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
func ReadCAIDASeedProviders(path string) (map[uint32]bool, error) {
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
