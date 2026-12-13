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


    def test_eligible_asn_union_computed_once_for_multiple_prefixes(self):
        class CountingSet(set):
            union_calls = 0

            def __or__(self, other):
                self.union_calls += 1
                return super().__or__(other)

        regional = CountingSet({65004})
        policy = {65003: {"class": "CORE_CORPORATE", "note": "first-party"}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text(
                "192.0.2.0/24 # AS65004\n"
                "198.51.100.0/24 # AS65003\n"
                "2001:db8::/48 # AS65004,AS65003,AS65099\n",
                encoding="utf-8",
            )
            result = partition(path, policy, regional, set())
        self.assertEqual(result["regional"], nets("192.0.2.0/24", "2001:db8::/48"))
        self.assertEqual(result["core"], nets("198.51.100.0/24", "2001:db8::/48"))
        self.assertEqual(result["admitted"], result["selected"])
        self.assertEqual(regional.union_calls, 1)
        self.assertEqual(regional, {65004})
        self.assertEqual(set(policy), {65003})

    def test_unknown_origins_fail_closed_unless_exact_static_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            for prefix in ("192.0.2.1/32", "2001:db8::1/128"):
                with self.subTest(prefix=prefix):
                    path.write_text(f"{prefix} # AS65099,AS65100\n", encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "unattributed selected origin"):
                        partition(path, {}, set(), set())
                    result = partition(path, {}, set(), nets(prefix))
                    self.assertEqual(result["admitted"], nets(prefix))
                    self.assertEqual(result["ordinary_shared"], {})
                    self.assertFalse(result["regional"] | result["core"] | result["cloud"])

    def test_policy_only_shared_origin_remains_classification_only(self):
        policy = {65001: {"class": "SHARED_INFRA", "note": "classification"}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text("2001:db8::/48 # AS65001,AS65099\n", encoding="utf-8")
            result = partition(path, policy, set(), set())
        self.assertEqual(result["ordinary_shared"], {65001: nets("2001:db8::/48")})
        self.assertEqual(result["selected"], nets("2001:db8::/48"))
        self.assertEqual(result["admitted"], set())

    def test_empty_static_set_does_not_remove_independent_selected_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            path.write_text("192.0.2.0/24 # AS65004[RIR-RU]\n", encoding="utf-8")
            result = partition(path, {}, {65004}, set())
            self.assertEqual(result["static"], set())
            self.assertEqual(result["admitted"], nets("192.0.2.0/24"))
            with self.assertRaisesRegex(ValueError, "missing reviewed static pin"):
                partition(path, {}, {65004}, nets("198.51.100.0/24"))
            path.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "selected-origin evidence empty"):
                partition(path, {}, {65004}, set())

    def test_static_pin_cannot_override_private_or_mandatory_hard(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.txt"
            pins = nets("192.0.2.0/24", "2001:db8::/48")
            path.write_text("192.0.2.0/24 # AS65001[STATIC-DIRECT]\n2001:db8::/48 # AS65001[STATIC-DIRECT]\n",
                            encoding="utf-8")
            selected = partition(path, {}, set(), pins)["admitted"]
            private = nets("192.0.2.0/25", "2001:db8::/49")
            hard = nets("192.0.2.128/26", "2001:db8:0:8000::/50")
            masks = compute_masks(set(), set(), private, hard, hard, set(), set())
            final = b.subtract_networks(selected, private, masks["mandatory"] | masks["external_effective"])
            self.assertEqual(final, nets("192.0.2.192/26", "2001:db8:0:c000::/50"))
            for version in (4, 6):
                self.assertFalse(b.intersect(b.intervals(final, version), b.intervals(private | hard, version)))

    def test_verified_service_overlay_registry_valid_and_includes_ddos_guard_iqweb(self):
        from datetime import date
        from v42_service_overlay import DEFAULT_PATH, read_overlay_registry

        records = read_overlay_registry(DEFAULT_PATH, as_of=date(2026, 12, 8))
        self.assertIn(59692, records)
        self.assertEqual(records[59692]["country"], "AE")


if __name__ == "__main__":
    unittest.main()
