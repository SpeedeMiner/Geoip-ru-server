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

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"google.golang.org/protobuf/proto"
)

var normalizedFiles = map[string]string{
	"hydra":                  "hydra-geoip.dat",
	"grimbird":               "grimbird-geoip.dat",
	"digne":                  "digne-geoip.dat",
	"davoyan":                "davoyan-geoip.dat",
	"kirill":                 "kirill-geoip.dat",
	"golukon":                "golukon-geoip.dat",
	"v2fly":                  "v2fly-geoip.dat",
	"loyalsoldier":           "loyalsoldier-ru.dat",
	"loyalsoldier-by":        "loyalsoldier-by.dat",
	"loyalsoldier-private":   "loyalsoldier-private.dat",
	"hxehex-whitelist":       "hxehex-cidrwhitelist.txt",
	"w1zardz-ru":             "w1zardz-ru-ipv4.txt",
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

func normSet(dir, id, cat string, raw, canonical []netip.Prefix, core bool) (normRow, error) {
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
	row := normRow{"source_id": id, "raw_category": cat, "path": name,
		"normalized_sha256": fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())),
		"before":            normStats(raw), "after": normStats(canonical)}
	if core {
		row["normalized_bytes"] = buf.Len()
	}
	return row, normWrite(dir, name, buf.Bytes())
}

func normRead(path string, core bool) (map[string][]netip.Prefix, normRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	groups := make(map[string][]netip.Prefix)
	skipped, invalid := 0, 0
	if strings.HasSuffix(path, ".dat") {
		list := new(router.GeoIPList)
		err := proto.Unmarshal(data, list)
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range list.Entry {
			cat := entry.CountryCode
			if _, exists := groups[cat]; core && exists {
				return nil, nil, fmt.Errorf("%s: duplicate category %q", path, cat)
			}
			if entry.InverseMatch {
				return nil, nil, fmt.Errorf("%s: inverse category %q", path, cat)
			}
			rows := groups[cat]
			for _, c := range entry.Cidr {
				p, ok := cidrPrefix(c)
				if !ok || (core && p.Bits() == 0) {
					invalid++
					continue
				}
				rows = append(rows, p)
			}
			groups[cat] = rows
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, 4*1024*1024)
		groups["text"] = nil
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
	}
	meta := normRow{"input_sha256": fmt.Sprintf("%x", sha256.Sum256(data)),
		"status": "ok", "skipped": skipped, "invalid": invalid}
	if core {
		meta["raw_filename"] = filepath.Base(path)
		meta["raw_bytes"] = len(data)
	}
	return groups, meta, nil
}

// extractNormalized takes the legacy input directory and a fresh output directory.
func extractNormalized(in, out string, core bool) error {
	if core {
		if err := checkCoreInventory(in); err != nil {
			return err
		}
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return err
	}
	priv, exceptions := newIPTrie(), newIPTrie()
	_, historicalErr := os.Lstat(filepath.Join(in, normalizedFiles["loyalsoldier-private"]))
	historical := !core || historicalErr == nil
	insertBuiltInPrivate(priv, historical)
	privateRaw := priv.toPrefixes()
	var ids []string
	for id := range normalizedFiles {
		if core && !isCoreID(id) {
			continue
		}
		if os.Getenv("V42_PIPELINE_MODE") == "v42" {
			switch id {
			case "grimbird", "davoyan", "digne", "golukon", "kirill", "hxehex-whitelist":
				continue
			}
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var inputs, sets []normRow
	var sources, audit strings.Builder
	sources.WriteString("source_id\tcategories\tcidrs\tskipped\tinvalid\n")
	audit.WriteString("source_id\traw_category_json\tbefore\tafter\n")
	found := false
	for _, id := range ids {
		path := filepath.Join(in, normalizedFiles[id])
		// Historical Core snapshots have this input; new snapshots omit it.
		if core && id == "loyalsoldier-private" {
			if _, err := os.Lstat(path); os.IsNotExist(err) {
				continue
			}
		}
		// The Python gate verifies exact unavailable markers against retained provenance.
		switch id {
		case "digne", "kirill", "golukon", "hxehex-whitelist":
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.HasPrefix(data, []byte("# Optional source unavailable during this build: ")) {
				continue
			}
		}
		groups, meta, err := normRead(path, core)
		if err != nil {
			return err
		}
		if core {
			if meta["invalid"] != 0 || len(groups) != 1 {
				return fmt.Errorf("invalid Core source %s", id)
			}
			for cat := range groups {
				if (id == "loyalsoldier-private" && normalizeName(cat) != "private") || (id != "loyalsoldier-private" && cat != "text") {
					return fmt.Errorf("unexpected Core category %s/%q", id, cat)
				}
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
			switch {
			case id == "loyalsoldier-private" && normalizeName(cat) == "private":
				if meta["invalid"] != 0 {
					return fmt.Errorf("invalid private data")
				}
				if core {
					v4, v6 := false, false
					for _, p := range raw {
						v4 = v4 || p.Addr().Is4()
						v6 = v6 || p.Addr().Is6()
					}
					if !v4 || !v6 {
						return fmt.Errorf("incomplete Loyalsoldier PRIVATE")
					}
				}
				found = found || len(raw) > 0
				fallthrough
			case id == "iana-non-global":
				privateRaw = append(privateRaw, raw...)
				unionInto(priv, trie)
			case id == "iana-global-exceptions":
				exceptions = trie
			}
			p := trie.toPrefixes()
			row, err := normSet(out, id, cat, raw, p, core)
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
	if !core && !found {
		return fmt.Errorf("missing Loyalsoldier PRIVATE")
	}
	priv.subtract(exceptions)
	priv.compress()
	private := priv.toPrefixes()
	if core {
		v4, v6 := false, false
		for _, p := range private {
			v4 = v4 || p.Addr().Is4()
			v6 = v6 || p.Addr().Is6()
		}
		if !v4 || !v6 {
			return fmt.Errorf("incomplete Core PRIVATE")
		}
	}
	row, err := normSet(out, "private", "PRIVATE", privateRaw, private, core)
	if err != nil {
		return err
	}
	for name, data := range map[string]string{"source-counts.tsv": sources.String(), "category-audit.tsv": audit.String()} {
		if err := normWrite(out, name, []byte(data)); err != nil {
			return err
		}
	}
	manifest := normRow{"schema_version": "v42-normalized-v1",
		"inputs": inputs, "sets": append(sets, row)}
	if core {
		manifest["schema_version"] = "v42-core-v1"
		if !found {
			manifest["schema_version"] = "v42-core-v2"
		}
		manifest["source_profile"] = "core-v42"
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return normWrite(out, "manifest.json", append(data, '\n'))
}
