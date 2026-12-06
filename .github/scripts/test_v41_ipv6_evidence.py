import unittest
from pathlib import Path
from unittest.mock import patch
from ipaddress import ip_network

from v41_ipv6_evidence import classify, intervals, ris_indexes


class TestEvidence(unittest.TestCase):
    @patch("v41_ipv6_evidence.parse_dump")
    def test_peer_threshold(self, parse):
        net = ip_network("2001:db8::/32")
        for peers, state in [(0, "UNOBSERVED_BOTH"), (1, "LOW_VISIBILITY"),
                             (4, "LOW_VISIBILITY"), (5, "RIS_GE_5")]:
            parse.return_value = ({net: {123: peers, 456: peers}}, {})
            self.assertEqual(classify(net, [], ris_indexes(Path("fixture")))[0], state)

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
