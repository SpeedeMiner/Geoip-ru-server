package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestShadowReference is compiled only into the offline test binary. Read the
// original feeds via v37, never via normRead or the candidate manifest.
func TestShadowReference(t *testing.T) {
	if os.Getenv("V42_REFERENCE") != "1" {
		t.Skip("offline shadow only")
	}
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, trie *ipTrie) {
		trie.compress()
		rows := trie.toPrefixes()
		sortPrefixes(rows)
		f, err := os.Create(name)
		check(err)
		var buf strings.Builder
		for _, n := range rows {
			fmt.Fprintln(&buf, n)
		}
		_, err = f.WriteString(buf.String())
		check(err)
		check(f.Close())
	}
	check(os.Mkdir("raw", 0755))
	loyal, fly, priv := newIPTrie(), newIPTrie(), newIPTrie()
	insertBuiltInPrivate(priv)
	regional := map[string]*ipTrie{"BY": newIPTrie(), "KZ": newIPTrie()}
	feeds := map[string]*ipTrie{}
	for _, id := range []string{"grimbird", "davoyan", "digne", "golukon"} {
		feeds[id] = newIPTrie()
	}
	read := func(path string) *ipTrie {
		x := newIPTrie()
		_, err := loadTextPrefixes(x, path)
		check(err)
		x.compress()
		return x
	}
	for id, path := range normalizedFiles {
		groups := map[string]*ipTrie{}
		if strings.HasSuffix(path, ".dat") {
			_, _, _, err := loadGeoIPSource(sourceFile{id, path, "dat"}, newIPTrie(), newIPTrie(), priv,
				loyal, fly, regional, map[string]int{}, feeds, map[string]int{})
			check(err)
			list, err := loadGeoIP(path)
			check(err)
			for _, entry := range list.Entry {
				c := entry.CountryCode
				if groups[c] == nil {
					groups[c] = newIPTrie()
				}
				for _, row := range entry.Cidr {
					if p, ok := cidrPrefix(row); ok {
						groups[c].insert(p)
					}
				}
			}
		} else {
			groups["text"] = read(path)
		}
		for cat, trie := range groups {
			write(fmt.Sprintf("raw/%s-%x", id, sha256.Sum256([]byte(cat))), trie)
		}
	}
	unionInto(priv, read(normalizedFiles["iana-non-global"]))
	priv.subtract(read(normalizedFiles["iana-global-exceptions"]))
	write("P01", priv)
	for _, group := range []*ipTrie{fly, regional["BY"], regional["KZ"]} {
		unionInto(loyal, group)
	}
	write("P02", loyal)
	asn := read(os.Getenv("RU_PREFIX_INPUT"))
	all, votes := additionalVotes(feeds, os.Getenv("V41_ADVISORY_DUPES") == "1")
	all.intersect(read(os.Getenv("RIR_PREFIX_INPUT")))
	extra := buildTwoGroupAgreement(votes)
	unionInto(extra, all)
	extra.subtract(priv)
	extra.subtract(loyal)
	extra.subtract(asn)
	write("P03", extra)
	write("P04", asn)
	unionInto(loyal, extra)
	unionInto(loyal, asn)
	loyal.subtract(priv)
	write("P05", loyal)
}
