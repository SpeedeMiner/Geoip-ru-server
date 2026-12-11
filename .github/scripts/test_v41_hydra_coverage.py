import ipaddress
import tempfile
import unittest
from pathlib import Path

from build_v41_overlay import (
    encode_geoip, hydra_expected_after_policy, intervals, parse_hydra_direct_whitelist,
    hydra_quality_lines, hydra_reporting, subtract,
)


def net(*values):
    return {ipaddress.ip_network(v) for v in values}


class HydraDirectWhitelistCoverageTests(unittest.TestCase):
    def make_hydra(self, categories):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "hydra.dat"
        path.write_bytes(encode_geoip(categories))
        return path

    def test_both_categories_accepted_with_exact_provenance(self):
        path = self.make_hydra({
            "DIRECT": net("198.51.100.0/24", "2001:db8:1::/48"),
            "WHITELIST": net("203.0.113.0/24"),
            "PRIVATE": net("10.0.0.0/8"),
        })
        result = parse_hydra_direct_whitelist(path)
        self.assertEqual(set(result), {"hydra-direct", "hydra-whitelist"})
        self.assertEqual(result["hydra-direct"], net("198.51.100.0/24", "2001:db8:1::/48"))
        self.assertEqual(result["hydra-whitelist"], net("203.0.113.0/24"))

    def test_private_and_exact_blocks_win_without_discarding_unblocked_subnets(self):
        path = self.make_hydra({
            "DIRECT": net("198.51.100.0/24"),
            "WHITELIST": net("203.0.113.0/24"),
        })
        hydra = parse_hydra_direct_whitelist(path)
        final = hydra_expected_after_policy(
            hydra,
            net("198.51.100.0/25"),
            net("203.0.113.128/25"),
        )
        self.assertEqual(
            intervals(final, 4),
            intervals(net("198.51.100.128/25", "203.0.113.0/25"), 4),
        )

    def test_reporting_profiles_and_overlap_are_explicit(self):
        raw = {"hydra-direct": net("198.51.100.0/24", "2001:db8::/126"),
               "hydra-whitelist": net("198.51.100.0/25", "203.0.113.0/24")}
        private = net("198.51.100.0/25")
        blocked = net("203.0.113.0/25", "2001:db8::/127")
        legacy = hydra_expected_after_policy(raw, private, blocked)
        for reduced in (False, True):
            with self.subTest(reduced=reduced):
                active = {key: set() for key in raw} if reduced else raw
                eligible = hydra_expected_after_policy(active, private, blocked)
                report = hydra_reporting(raw, active, eligible, legacy, reduced=reduced)
                self.assertEqual(report["direct_cidrs"], 2)
                self.assertEqual(report["whitelist_cidrs"], 2)
                self.assertEqual(report["combined_raw_address_space"], {"ipv4": 512, "ipv6": 4})
                expected = {"ipv4": 0, "ipv6": 0} if reduced else {"ipv4": 256, "ipv6": 2}
                self.assertEqual(report["combined_eligible_address_space"], expected)
                self.assertEqual(report["combined_admitted_address_space"], expected)
                self.assertIs(report["added_without_block_exemption"], not reduced)
                lines = hydra_quality_lines(report, guarded=True)
                self.assertIn("Hydra DIRECT raw CIDRs: 2", lines)
                self.assertEqual(any("WHITELIST keeps" in line for line in lines), not reduced)
                self.assertEqual(any("advisory-only" in line for line in lines), reduced)
                reversed_raw = dict(reversed(list(raw.items())))
                self.assertEqual(report, hydra_reporting(
                    reversed_raw, active, eligible, legacy, reduced=reduced))
        # Even if the final set lacks eligible coverage, reporting cannot count it as admitted.
        report = hydra_reporting(raw, raw, legacy, set(), reduced=False)
        self.assertEqual(report["combined_admitted_address_space"], {"ipv4": 0, "ipv6": 0})

    def test_missing_whitelist_fails_closed(self):
        path = self.make_hydra({"DIRECT": net("198.51.100.0/24")})
        with self.assertRaisesRegex(ValueError, "missing"):
            parse_hydra_direct_whitelist(path)

    def test_foreign_country_category_does_not_contribute(self):
        path = self.make_hydra({
            "DIRECT": net("198.51.100.0/24"),
            "WHITELIST": net("203.0.113.0/24"),
            "DE": net("192.0.2.0/24", "2001:db8:1::/48"),
        })
        self.assertEqual(hydra_expected_after_policy(parse_hydra_direct_whitelist(path), set(), set()),
                         net("198.51.100.0/24", "203.0.113.0/24"))

    def test_default_route_fails_closed(self):
        path = self.make_hydra({
            "DIRECT": net("0.0.0.0/0"),
            "WHITELIST": net("203.0.113.0/24"),
        })
        with self.assertRaisesRegex(ValueError, "default route"):
            parse_hydra_direct_whitelist(path)


if __name__ == "__main__":
    unittest.main()
