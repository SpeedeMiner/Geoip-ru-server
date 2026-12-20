package bgpindex

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var normalizedFiles = map[string]string{
	"iana-non-global":        "geoip_RU_iana_non_global_prefixes.txt",
	"iana-global-exceptions": "geoip_RU_iana_global_exceptions.txt",
}

type normRow map[string]any

func normStats(p []netip.Prefix) normRow {
	v4 := 0
	for _, n := range p {
		if n.Addr().Is4() {
			v4++
		}
	}
	return normRow{
		"ipv4": normRow{"cidrs": v4, "addresses": countAddressSpace(p, 32).String()},
		"ipv6": normRow{"cidrs": len(p) - v4, "addresses": countAddressSpace(p, 128).String()},
	}
}

func normWrite(dir, name string, data []byte) error {
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func normSet(dir, id, cat string, raw, canonical []netip.Prefix) (normRow, error) {
	name := "private.cidr.gz"
	if id != "private" {
		name = fmt.Sprintf("%s/c-%x.cidr.gz", id, sha256.Sum256([]byte(cat)))
	}
	sortPrefixes(canonical)
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.OS = 255
	for _, p := range canonical {
		if _, err := fmt.Fprintln(z, p); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	row := normRow{
		"source_id":         id,
		"raw_category":      cat,
		"path":              name,
		"normalized_sha256": fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())),
		"normalized_bytes":  buf.Len(),
		"before":            normStats(raw),
		"after":             normStats(canonical),
	}
	return row, normWrite(dir, name, buf.Bytes())
}

func normRead(path string) (map[string][]netip.Prefix, normRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	groups := map[string][]netip.Prefix{"text": nil}
	skipped, invalid := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 4*1024*1024)
	for sc.Scan() {
		p, ok, err := textRecord(sc.Text(), path)
		if err != nil {
			return nil, nil, err
		}
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		switch {
		case ok:
			groups["text"] = append(groups["text"], p)
		case line == "" || strings.HasPrefix(line, "#"):
			skipped++
		default:
			invalid++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	meta := normRow{
		"input_sha256": fmt.Sprintf("%x", sha256.Sum256(data)),
		"status":       "ok",
		"skipped":      skipped,
		"invalid":      invalid,
		"raw_filename": filepath.Base(path),
		"raw_bytes":    len(data),
	}
	return groups, meta, nil
}

// extractNormalized extracts the native Core normalized sets from the IANA input directory.
func extractNormalized(in, out string) error {
	if err := checkCoreInventory(in); err != nil {
		return err
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return err
	}
	priv, exceptions := newIPTrie(), newIPTrie()
	insertBuiltInPrivate(priv)
	privateRaw := priv.toPrefixes()
	var ids []string
	for id := range normalizedFiles {
		if !isCoreID(id) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var inputs, sets []normRow
	var sources, audit strings.Builder
	sources.WriteString("source_id\tcategories\tcidrs\tskipped\tinvalid\n")
	audit.WriteString("source_id\traw_category_json\tbefore\tafter\n")
	for _, id := range ids {
		path := filepath.Join(in, normalizedFiles[id])
		groups, meta, err := normRead(path)
		if err != nil {
			return err
		}
		if meta["invalid"] != 0 || len(groups) != 1 {
			return fmt.Errorf("invalid Core source %s", id)
		}
		for cat := range groups {
			if cat != "text" {
				return fmt.Errorf("unexpected Core category %s/%q", id, cat)
			}
		}
		meta["source_id"] = id
		inputs = append(inputs, meta)
		var cats []string
		for cat := range groups {
			cats = append(cats, cat)
		}
		sort.Strings(cats)
		total := 0
		for _, cat := range cats {
			raw := groups[cat]
			total += len(raw)
			trie := newIPTrie()
			for _, p := range raw {
				trie.insert(p)
			}
			trie.compress()
			switch id {
			case "iana-non-global":
				privateRaw = append(privateRaw, raw...)
				unionInto(priv, trie)
			case "iana-global-exceptions":
				exceptions = trie
			}
			p := trie.toPrefixes()
			row, err := normSet(out, id, cat, raw, p)
			if err != nil {
				return err
			}
			// Validate admission against raw masks, before sibling aggregation.
			for _, family := range []int{32, 128} {
				minimum := family + 1
				for _, n := range raw {
					if n.Addr().BitLen() == family && n.Bits() < minimum {
						minimum = n.Bits()
					}
				}
				row[fmt.Sprintf("min_bits_%d", family)] = minimum
			}
			sets = append(sets, row)
			label, _ := json.Marshal(cat)
			fmt.Fprintf(&audit, "%s\t%s\t%d\t%d\n", id, label, len(raw), len(p))
		}
		if total == 0 {
			return fmt.Errorf("empty input %s", id)
		}
		fmt.Fprintf(&sources, "%s\t%d\t%d\t%d\t%d\n", id, len(cats), total, meta["skipped"], meta["invalid"])
	}
	priv.subtract(exceptions)
	priv.compress()
	private := priv.toPrefixes()
	v4, v6 := false, false
	for _, p := range private {
		v4 = v4 || p.Addr().Is4()
		v6 = v6 || p.Addr().Is6()
	}
	if !v4 || !v6 {
		return fmt.Errorf("incomplete Core PRIVATE")
	}
	row, err := normSet(out, "private", "PRIVATE", privateRaw, private)
	if err != nil {
		return err
	}
	for name, data := range map[string]string{"source-counts.tsv": sources.String(), "category-audit.tsv": audit.String()} {
		if err := normWrite(out, name, []byte(data)); err != nil {
			return err
		}
	}
	manifest := normRow{
		"schema_version": "v42-core-v2",
		"source_profile": "core-v42",
		"inputs":         inputs,
		"sets":           append(sets, row),
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return normWrite(out, "manifest.json", append(data, '\n'))
}
