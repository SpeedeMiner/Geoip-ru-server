package main

import (
	"net/netip"
	"testing"
)

func TestAdvisoryVotes(t *testing.T) {
	feeds := map[string]*ipTrie{}
	for _, name := range []string{"grimbird", "davoyan", "digne", "golukon"} {
		feeds[name] = newIPTrie()
	}
	for _, name := range []string{"digne", "golukon"} {
		feeds[name].insert(netip.MustParsePrefix("2001:db8::/32"))
	}
	union, groups := additionalVotes(feeds, true)
	if len(union.toPrefixes()) != 0 || len(groups) != 2 || len(buildTwoGroupAgreement(groups).toPrefixes()) != 0 {
		t.Fatal("duplicate feeds contributed addresses or votes")
	}
	for _, name := range []string{"grimbird", "davoyan"} {
		feeds[name].insert(netip.MustParsePrefix("192.0.2.0/24"))
	}
	union, groups = additionalVotes(feeds, true)
	if len(union.toPrefixes()) != 1 || len(buildTwoGroupAgreement(groups).toPrefixes()) != 1 {
		t.Fatal("active feeds lost their votes")
	}
}
