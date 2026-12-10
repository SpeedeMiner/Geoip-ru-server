"""Synthetic shadow discovery and exact interval value regression tests."""
from contextlib import redirect_stdout
import io
import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import v42_asn_audit as audit
from build_v41_overlay import encode_geoip
from v42_asn_research import IntervalSet, measure_shadow_value, read_shadow_hard_exclusions


def nets(*prefixes):
    return IntervalSet([ipaddress.ip_network(prefix) for prefix in prefixes])


def coverage(ru=None, private=None, hard=None):
    return {"ru": ru, "private": private, "hard": hard}


def observation(asn, *prefixes, source="independent:bgp"):
    return {"asn": asn, "source": source, "prefixes": list(prefixes)}


class IncrementalDiscoveryTests(unittest.TestCase):
    def test_independent_rir_seed_outside_handles_and_known_asn_new_prefix(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "delegated-test"
            path.write_text(
                "ripencc|RU|asn|64501|2|20261201|allocated\n"
                "apnic|KZ|asn|64503|1|20261201|assigned\n"
                "ripencc|DE|asn|64504|1|20261201|allocated\n"
                "ripencc|RU|asn|64505|1|20261201|reserved\n",
                encoding="utf-8",
            )
            seeds = audit.read_incremental_rir_seeds([path])
            self.assertEqual(set(seeds), {64501, 64502, 64503})
            replies = {
                64501: ["198.51.100.0/25", "198.51.100.128/25"],
                64502: ["2001:db8:1::/48"],
                64503: [],
            }

            def fetch(url, timeout):
                self.assertGreater(timeout, 0)
                asn = int(url.split("resource=AS")[1])
                return json.dumps({"data": {"prefixes": [
                    {"prefix": prefix} for prefix in replies[asn]
                ]}}).encode()

            client = audit.BoundedHttpClient(fetcher=fetch, min_interval=0)
            rows, cursor, errors = audit.fetch_incremental_observations(seeds, client, offset=0, limit=2)
            self.assertEqual(cursor, 2)
            self.assertFalse(errors)
            self.assertTrue(all(row["prefixes"] == [] for row in rows if row["source"].startswith("rir-")))
            known = {64501}
            report = audit.discover_incremental_prefixes(
                rows, known_asns=known, global_guard_asns=frozenset(),
                coverage_sets=coverage(nets("198.51.100.0/25"), nets(), nets()),
            )
            self.assertEqual(known, {64501})
            queued = {(row["asn"], row["prefix"]) for row in report["expansion_review_queue"]}
            self.assertEqual(queued, {(64501, "198.51.100.128/25"), (64502, "2001:db8:1::/48")})
            self.assertEqual(report["mode"], "advisory/shadow")
            self.assertFalse(report["automatic_admission"])
            self.assertFalse(report["production_registry_mutation"])
            self.assertNotIn("AUTO_APPROVED", json.dumps(report))

    def test_exact_dual_stack_status_and_union_of_exclusions(self):
        sets = coverage(
            nets("198.51.100.0/25", "2001:db8::/127"),
            nets("198.51.100.128/26", "2001:db8::2/128"),
            nets("198.51.100.0/26", "198.51.100.160/27", "2001:db8::2/128"),
        )
        result = measure_shadow_value(["198.51.100.0/24", "198.51.100.0/25", "2001:db8::/126"], sets)
        self.assertEqual(result["coverage_status"], "PARTIAL")
        self.assertEqual(result["net_new_v4_ips"], 128)
        self.assertEqual(result["private_overlap_v4_ips"], 64)
        self.assertEqual(result["hard_exclusion_overlap_v4_ips"], 96)
        self.assertEqual(result["useful_net_new_v4_ips"], 64)
        self.assertEqual(result["net_new_v6_ips"], "2")
        self.assertEqual(result["private_overlap_v6_ips"], "1")
        self.assertEqual(result["hard_exclusion_overlap_v6_ips"], "1")
        self.assertEqual(result["useful_net_new_v6_ips"], "1")
        self.assertTrue(result["expansion_pr_eligible"])

    def test_all_statuses_and_ipv6_only_gain(self):
        sets = coverage(nets("198.51.100.0/24"), nets(), nets())
        cases = [
            (["198.51.100.0/24"], sets, "FULL", False),
            (["192.0.2.0/24"], sets, "NONE", True),
            (["198.51.100.0/24", "2001:db8::/48"], sets, "PARTIAL", True),
            (["192.0.2.0/24"], coverage(None, nets(), nets()), "UNKNOWN", False),
            ([], sets, "UNKNOWN", False),
        ]
        for prefixes, inputs, status, eligible in cases:
            with self.subTest(status=status, prefixes=prefixes):
                value = measure_shadow_value(prefixes, inputs)
                self.assertEqual(value["coverage_status"], status)
                self.assertEqual(value["expansion_pr_eligible"], eligible)
        mixed = measure_shadow_value(cases[2][0], sets)
        self.assertEqual(mixed["useful_net_new_v4_ips"], 0)
        self.assertEqual(mixed["useful_net_new_v6_ips"], str(1 << 80))
        unknown = measure_shadow_value(cases[3][0], cases[3][1])
        self.assertIsNone(unknown["net_new_v4_ips"])
        self.assertIsNone(unknown["useful_net_new_v6_ips"])

    def test_exclusions_missing_zero_gain_and_repeated_covered_route(self):
        row = observation(64501, "192.0.2.0/24")
        for sets in (
            coverage(nets(), nets(), nets("192.0.2.0/24")),
            coverage(nets(), nets("192.0.2.0/24"), nets()),
            coverage(nets(), nets(), None),
            coverage(nets("192.0.2.0/24"), nets(), nets()),
        ):
            with self.subTest(sets=sets):
                report = audit.discover_incremental_prefixes(
                    [row, row], known_asns={64501}, global_guard_asns=frozenset(), coverage_sets=sets,
                )
                self.assertEqual(len(report["candidates"]), 1)
                self.assertFalse(report["expansion_review_queue"])
        self.assertEqual(report["candidates"][0]["net_new_v4_ips"], 0)
        self.assertEqual(report["candidates"][0]["useful_net_new_v4_ips"], 0)
        self.assertEqual(report["candidates"][0]["coverage_status"], "FULL")

    def test_guard_and_invalid_input(self):
        sets = coverage(nets(), nets(), nets())
        guarded = audit.discover_incremental_prefixes(
            [observation(64501, "192.0.2.0/24")], known_asns=set(),
            global_guard_asns=frozenset({64501}), coverage_sets=sets,
        )
        self.assertFalse(guarded["expansion_review_queue"])
        for row in (observation(0, "192.0.2.0/24"), observation(1, "0.0.0.0/0"),
                    observation(1, "192.0.2.1/24"), observation(1, "bad")):
            with self.subTest(row=row), self.assertRaises(ValueError):
                audit.discover_incremental_prefixes(
                    [row], known_asns=set(), global_guard_asns=frozenset(), coverage_sets=sets,
                )

    def test_shadow_rejects_state_output_and_missing_mask(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            state = root / "state.json"
            original = b'{"candidates": {}}'
            state.write_bytes(original)
            seeds = root / "seeds.json"
            seeds.write_text("[]", encoding="utf-8")
            with patch("v42_asn_audit.save_research_state") as save:
                with self.assertRaises(SystemExit):
                    audit.main(["--incremental-seeds", str(seeds), "--research-state", str(state)])
                save.assert_not_called()
            self.assertEqual(state.read_bytes(), original)
            self.assertIsNone(read_shadow_hard_exclusions(root / "missing"))
            mask = root / "hard.txt"
            mask.write_text("192.0.2.0/24\nmalformed\n", encoding="utf-8")
            self.assertIsNone(read_shadow_hard_exclusions(mask))
            mask.write_text("# complete test mask\n192.0.2.0/24\n", encoding="utf-8")
            self.assertEqual(read_shadow_hard_exclusions(mask).total_ips(4), 256)

    def test_successful_shadow_cli_never_calls_state_or_registry_writers(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            dat, hard, seeds = (root / name for name in ("base.dat", "hard.txt", "seeds.json"))
            dat.write_bytes(encode_geoip({
                "RU": {ipaddress.ip_network("198.51.100.0/25"), ipaddress.ip_network("2001:db8::/48")},
                "PRIVATE": {ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("fc00::/7")},
            }))
            hard.write_text("192.0.2.0/24\n", encoding="utf-8")
            seeds.write_text(json.dumps([observation(64501, "198.51.100.128/25")]), encoding="utf-8")
            before = {path.name: path.read_bytes() for path in root.iterdir()}
            out = io.StringIO()
            with (
                patch("v42_asn_audit.read_company_registry", return_value={64501: {}}),
                patch("v42_asn_audit.read_overlay_registry", return_value={}),
                patch("v42_asn_audit.load_global_guard_asns", return_value=frozenset()),
                patch("v42_asn_audit.run_asn_audit") as legacy,
                patch("v42_asn_audit.save_research_state") as save,
                patch("v42_asn_audit._atomic_write") as write,
                redirect_stdout(out),
            ):
                self.assertEqual(audit.main([
                    "--incremental-seeds", str(seeds), "--dat", str(dat),
                    "--hard-exclusions-exact", str(hard),
                ]), 0)
                legacy.assert_not_called()
                save.assert_not_called()
                write.assert_not_called()
            self.assertEqual(before, {path.name: path.read_bytes() for path in root.iterdir()})
            report = json.loads(out.getvalue())
            self.assertEqual(len(report["expansion_review_queue"]), 1)
            self.assertEqual(report["expansion_review_queue"][0]["candidate_kind"], "KNOWN_ASN_PREFIX")
            self.assertEqual(report["expansion_review_queue"][0]["useful_net_new_v4_ips"], 128)
            self.assertFalse(report["automatic_admission"])

    def test_unavailable_route_source_is_not_none_coverage(self):
        def fetch(url, timeout):
            return b'{"data": {}}'

        client = audit.BoundedHttpClient(fetcher=fetch, min_interval=0)
        rows, cursor, errors = audit.fetch_incremental_observations(
            {64501: {"rir-delegated:ripencc:RU"}}, client, offset=0, limit=1,
        )
        self.assertIsNone(cursor)
        self.assertTrue(errors)
        report = audit.discover_incremental_prefixes(
            rows, known_asns=set(), global_guard_asns=frozenset(),
            coverage_sets=coverage(nets(), nets(), nets()),
        )
        self.assertEqual(report["asn_summaries"][0]["coverage_status"], "UNKNOWN")
        self.assertFalse(report["expansion_review_queue"])


if __name__ == "__main__":
    unittest.main()
