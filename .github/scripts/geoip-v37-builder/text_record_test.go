package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestTextRecordRejectsScopedIPv6(t *testing.T) {
	for _, raw := range []string{"2001:db8::1%eth0", "IP-CIDR6,2001:db8::1%eth0/64,no-resolve"} {
		if p, ok, err := textRecord(raw, "input"); err == nil || ok {
			t.Errorf("textRecord(%q) = %v, %v, %v; want rejection", raw, p, ok, err)
		}
	}
	for raw, want := range map[string]string{
		"255.255.255.255":                         "255.255.255.255/32",
		"::ffff:192.0.2.1":                        "::ffff:192.0.2.1/128",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
	} {
		if p, ok, err := textRecord(raw, "input"); err != nil || !ok || p != netip.MustParsePrefix(want) {
			t.Errorf("textRecord(%q) = %v, %v, %v; want %s", raw, p, ok, err, want)
		}
	}
}

func TestPrefixLoadersRejectScopedIPv6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefixes.txt")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\n2001:db8::1%eth0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readExactPrefixSet(path); err == nil {
		t.Error("exact prefix set accepted scoped address")
	}
	trie := newIPTrie()
	if n, err := loadApprovedBlockedPrefixes(trie, path); err == nil || n != 1 || trie.overlaps(netip.MustParsePrefix("2001:db8::1/128")) {
		t.Fatalf("scoped address accepted in blocked set: count=%d err=%v", n, err)
	}
}
