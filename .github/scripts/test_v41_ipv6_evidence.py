import unittest
from pathlib import Path
from ipaddress import ip_network

from v41_ipv6_evidence import classify, intervals, ris_indexes


class TestEvidence(unittest.TestCase):
    def test_intervals(self):
        net = ip_network("2001:db8:1::/64")
        cover = intervals([ip_network("2001:db8::/32")], 6)
        self.assertEqual(classify(net, [], (cover, []))[:3], ("RIS_GE_5", "none", "full"))
        self.assertEqual(classify(net, [], ([], cover))[0], "LOW_VISIBILITY")
        self.assertEqual(classify(net, cover, ([], []))[0], "IPVERSE_ONLY")
        self.assertEqual(classify(net, [], ([], []))[0], "UNOBSERVED_BOTH")
        self.assertEqual(classify(net, [], ris_indexes(Path("missing-ris.gz")))[0], "UNKNOWN")
        halves = list(net.subnets())
        self.assertEqual(classify(net, intervals(halves, 6), ([], []))[1], "full")
        self.assertEqual(classify(net, intervals(halves[:1], 6), ([], []))[1], "partial")
