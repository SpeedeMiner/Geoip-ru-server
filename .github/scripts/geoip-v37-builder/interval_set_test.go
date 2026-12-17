package main

import (
	"net/netip"
	"testing"
)

func intervalsFromCIDRs(values ...string) intervalSet {
	result := make(intervalSet, 0, len(values))
	for _, value := range values {
		result = append(result, prefixInterval(netip.MustParsePrefix(value)))
	}
	return mergeIntervals(result)
}

func TestIntervalBoundaries(t *testing.T) {
	for _, tc := range []struct {
		prefix, size string
	}{
		{"::/0", "340282366920938463463374607431768211456"},
		{"2000::/3", "42535295865117307932921825928971026432"},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "1"},
		{"0.0.0.0/0", "4294967296"},
		{"255.255.255.255/32", "1"},
		{"::ffff:192.0.2.0/120", "256"},
	} {
		if got := intervalsFromCIDRs(tc.prefix).size(); got != tc.size {
			t.Errorf("%s: size %s, want %s", tc.prefix, got, tc.size)
		}
	}
	mapped := intervalsFromCIDRs("::ffff:192.0.2.0/120")
	if mapped.contains(addressValue(netip.MustParseAddr("192.0.2.1"))) {
		t.Fatal("mapped IPv6 must not cover IPv4")
	}
}

func TestIntervalPartialSubtraction(t *testing.T) {
	for _, tc := range []struct {
		set, mask []string
		want      string
	}{
		{[]string{"::/0"}, []string{"::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}, "340282366920938463463374607431768211454"},
		{[]string{"0.0.0.0/0"}, []string{"0.0.0.0/2", "128.0.0.0/1"}, "1073741824"},
		{[]string{"2001:db8::/63"}, []string{"2001:db8::/64", "2001:db8:0:1::/128"}, "18446744073709551615"},
		{[]string{"::/127", "::2/127", "::6/127"}, []string{"::/126", "::7/128"}, "1"},
		{[]string{"1.0.0.0/24", "1.0.2.0/24"}, []string{"1.0.0.0/22"}, "0"},
	} {
		got := intervalsFromCIDRs(tc.set...).subtract(intervalsFromCIDRs(tc.mask...)).size()
		if got != tc.want {
			t.Errorf("%v minus %v: size %s, want %s", tc.set, tc.mask, got, tc.want)
		}
	}
}
