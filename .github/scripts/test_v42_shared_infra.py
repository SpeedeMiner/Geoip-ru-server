import ipaddress
import tempfile
import unittest
from pathlib import Path

import build_v41_overlay as b
from v41_corporate_priority import compute_masks
from v42_shared_infra import classification_rows, partition


def nets(*values):
    return {ipaddress.ip_network(value) for value in values}


class SharedClassificationTests(unittest.TestCase):
    def test_shared_outside_core_not_admitted_inside_core_classified(self):
        policy = {
            65001: {"class": "SHARED_INFRA", "group": "shared", "note": "classification"},
            65002: {"class": "SHARED_INFRA", "group": "cloud", "note": "cloud; LOCAL_CLOUD"},
            65003: {"class": "CORE_CORPORATE", "group": "core", "note": "first-party"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text(
                "192.0.2.0/24 # AS65001[shared]\n"
                "198.51.100.0/24 # AS65001[shared]\n"
                "203.0.113.0/24 # AS65001[shared],AS65004[RIR-RU]\n"
                "2001:db8:1::/48 # AS65002[cloud]\n"
                "2001:db8:2::/48 # AS65003[core]\n"
                "2001:db8:3::/48 # AS65001[shared][STATIC-DIRECT]\n")
            evidence = partition(path, policy, {65004}, nets("2001:db8:3::/48"))
        evidence["policy"] = policy
        regional_resource = nets("198.51.100.0/24")
        hard = nets("198.51.100.1/32", "2001:db8:1::1/128")
        private = nets("203.0.113.128/25")
        protection = compute_masks(evidence["core"], set(), private, hard, hard, set(), evidence["cloud"])
        direct = b.subtract_networks(evidence["admitted"] | regional_resource,
                                     private, protection["mandatory"] | protection["external_effective"])
        self.assertFalse(b.intersect(b.intervals(direct, 4), b.intervals(nets("192.0.2.0/24"), 4)))
        self.assertEqual(b.intervals(b.subtract_networks(regional_resource, hard), 4),
                         b.intersect(b.intervals(direct, 4), b.intervals(regional_resource, 4)))
        self.assertFalse(b.subtract(b.intervals(nets("203.0.113.0/25"), 4), b.intervals(direct, 4)))
        self.assertFalse(b.intersect(b.intervals(direct, 6), b.intervals(hard, 6)))
        self.assertFalse(b.subtract(b.intervals(b.subtract_networks(evidence["cloud"], hard), 6), b.intervals(direct, 6)))
        self.assertFalse(b.subtract(b.intervals(evidence["core"] | evidence["static"], 6), b.intervals(direct, 6)))
        rows = classification_rows(evidence, direct)
        self.assertTrue(rows)
        self.assertEqual({row["asn_list"] for row in rows}, {"AS65001"})
        classified = {ipaddress.ip_network(row["prefix"]) for row in rows}
        expected = b.subtract_networks(regional_resource | nets("203.0.113.0/24", "2001:db8:3::/48"), hard, private)
        for version in (4, 6):
            self.assertEqual(b.intervals(classified, version), b.intervals(expected, version))

    def test_empty_static_partition_keeps_origin_and_safety_requirements(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text("192.0.2.0/24 # AS65004[RIR-RU]\n", encoding="utf-8")
            evidence = partition(path, {}, {65004}, set())
            self.assertEqual(evidence["static"], set())
            private = nets("192.0.2.128/25")
            hard = nets("192.0.2.1/32")
            direct = b.subtract_networks(evidence["admitted"], private, hard)
            self.assertEqual(b.addr_counts(direct), {"ipv4": 127, "ipv6": 0})
            self.assertFalse(b.intersect(b.intervals(direct, 4), b.intervals(private | hard, 4)))
            path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                partition(path, {}, {65004}, set())

    def test_verified_service_overlay_registry_valid_and_includes_ddos_guard_iqweb(self):
        from datetime import date
        from v42_service_overlay import DEFAULT_PATH, read_overlay_registry

        records = read_overlay_registry(DEFAULT_PATH, as_of=date(2026, 12, 8))
        self.assertIn(59692, records)
        self.assertEqual(records[59692]["country"], "AE")


if __name__ == "__main__":
    unittest.main()
