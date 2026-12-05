import ipaddress
import unittest
from v41_global_infrastructure_shadow import classify, conflict_kind, conflict_parts, ris_conflicts
import build_v41_overlay as b


def nets(*values):
    return {ipaddress.ip_network(s) for s in values}


class ShadowTest(unittest.TestCase):
    def test_exact_host_and_ambiguity(self):
        final = nets("192.0.2.0/24")
        rows = list(classify(final, {"geo": final}, {"hydra": nets("192.0.2.10/32")},
                             final, {"moas": nets("192.0.2.128/25")}, 4))
        counts = {}
        for lo, hi, labels, decision in rows:
            counts[decision] = counts.get(decision, 0) + hi - lo + 1
        self.assertEqual(counts, {"GEOIP_ONLY": 127, "PRESERVE": 129})

    def test_weak_ipv6_covering_route_not_protected(self):
        global_net = ipaddress.ip_network("2606:4700::/32")
        broad = ipaddress.ip_network("2000::/3")
        more_specific = ipaddress.ip_network("2606:4700:1::/48")
        index = {6: {32: {global_net}}}
        self.assertEqual(conflict_kind(broad, index), "covering-or-disjoint")
        self.assertEqual(conflict_kind(global_net, index), "exact-moas")
        self.assertEqual(conflict_kind(more_specific, index), "more-specific-local-origin")
        rows = list(ris_conflicts({broad: {24785: 1}, global_net: {13335: 10, 1234: 4},
                                   more_specific: {1234: 5}}, {13335}))
        self.assertIn((broad, 24785, 1, False), rows)
        self.assertIn((global_net, 1234, 4, False), rows)
        self.assertIn((more_specific, 1234, 5, True), rows)

    def test_nested_global_more_specific_is_not_protected_by_local_aggregate(self):
        global_nets = nets("2606:4700::/32", "2606:4700:100::/48")
        local = ipaddress.ip_network("2606:4700:100::/40", strict=False)
        inner = ipaddress.ip_network("2606:4700:100::/48")
        lengths = {6: {32: nets("2606:4700::/32"), 48: {inner}}}
        kind, protected = conflict_parts(local, lengths, b.intervals(global_nets, 6), {})
        self.assertEqual(kind, "more-specific-local-origin")
        self.assertEqual(b.interval_size(protected), local.num_addresses - inner.num_addresses)
        self.assertFalse(b.intersect(protected, b.intervals({inner}, 6)))

    def test_ipv6_host_and_unattributed(self):
        final = nets("2001:db8::/126")
        rows = list(classify(final, {"geo": nets("2001:db8::/127")},
                             {"service": nets("2001:db8::1/128")}, final, {}, 6))
        counts = {}
        for lo, hi, labels, decision in rows:
            counts[decision] = counts.get(decision, 0) + hi - lo + 1
        self.assertEqual(counts, {"GEOIP_ONLY": 1, "PRESERVE": 1, "UNATTRIBUTED_REVIEW": 2})


if __name__ == "__main__":
    unittest.main()
