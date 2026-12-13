"""Offline, synthetic Wave 11 regression tests; no network or repo writes."""
import contextlib
import io
import ipaddress as ip
import json
import tempfile
import unittest
from pathlib import Path

import audit_v42_wave11_ipverse_ipv6 as audit


def nets(*values):
    return {ip.ip_network(v) for v in values}


class Wave11Tests(unittest.TestCase):
    def setUp(self):
        self.now = audit.utc("2026-12-11T12:00:00Z")

    def test_freshness_boundary_stale_future_unknown(self):
        cases = [("2026-12-10T12:00:00Z", "FRESH"),
                 ("2026-12-10T11:59:59.999999Z", "STALE"),
                 ("2026-12-11T12:00:00.000001Z", "FUTURE"), (None, "UNKNOWN")]
        for stamp, expected in cases:
            with self.subTest(stamp=stamp):
                self.assertEqual(audit.freshness(audit.utc(stamp) if stamp else None, self.now, 24)["status"], expected)
        with self.assertRaises(ValueError):
            audit.utc("2026-12-11T12:00:00")
        with self.assertRaises(ValueError):
            audit.freshness(None, self.now, 0)

    def test_discrepancy_exact_prefix_vs_interval_ipv4(self):
        left = nets("192.0.2.0/24", "198.51.100.0/24")
        right = nets("192.0.2.0/25", "203.0.113.0/24")
        diff = audit.discrepancy(left, right, 4)
        self.assertEqual(diff["exact_prefixes_missing"], 2)
        self.assertEqual(diff["fully_uncovered_prefixes"], 1)
        self.assertEqual(diff["interval_difference"], {"addresses": "384", "canonical_cidrs": 2})
        self.assertEqual(audit.discrepancy(right, left, 4)["interval_difference"]["addresses"], "256")

    def test_discrepancy_ipv6_and_fraction(self):
        left = nets("2001:db8::/32")
        right = nets("2001:db8:100::/40")
        diff = audit.discrepancy(left, right, 6)
        self.assertEqual(diff["exact_prefixes_missing"], 1)
        self.assertEqual(diff["fully_uncovered_prefixes"], 0)
        self.assertEqual(diff["interval_difference"]["addresses"], str(2**96 - 2**88))
        self.assertEqual(diff["interval_difference"]["eq48"], "65280")
        self.assertEqual(audit.measure(audit.indexes(nets("2001:db8::1/128"), 6), 6)["eq64"], "1/18446744073709551616")

    def test_partition_partial_supernet_conservation(self):
        direct = audit.indexes(nets("2001:db8::/32"), 6)
        bgp = audit.indexes(nets("2001:db8:100::/40"), 6)
        parts = audit.partition(direct, direct, bgp, bgp)
        obs, rem, other = (parts[k] for k in ("BGP_OBSERVED_RU", "RIR_RESIDUAL_UNANNOUNCED", "OVERLAY_AND_OTHER"))
        self.assertEqual(audit.size(obs), 2**88)
        self.assertEqual(audit.size(rem), 2**96 - 2**88)
        self.assertEqual(audit.measure(rem, 6)["canonical_cidrs"], 8)
        self.assertEqual(other, [])
        self.assertEqual(audit.intersect(obs, rem), [])
        self.assertEqual(audit.union(obs + rem + other), direct)

    def test_foreign_observation_is_not_unannounced(self):
        direct = audit.indexes(nets("2001:db8::/32", "2001:db9::/48"), 6)
        rir = audit.indexes(nets("2001:db8::/32"), 6)
        foreign = audit.indexes(nets("2001:db8:100::/40"), 6)
        parts = audit.partition(direct, rir, [], foreign)
        self.assertEqual(audit.size(parts["RIR_RESIDUAL_UNANNOUNCED"]), 2**96 - 2**88)
        self.assertEqual(audit.size(parts["OVERLAY_AND_OTHER"]), 2**88 + 2**80)
        with self.assertRaises(ValueError):
            audit.partition(direct, rir, foreign, [])

    def test_exclusive_and_missing_independent(self):
        direct = nets("192.0.2.0/24", "2001:db8::/32")
        selected = {n: {64500} for n in direct}
        rir = [("RU", ip.ip_network("192.0.2.0/25"), "test", "allocated")]
        other = nets("192.0.2.128/26", "2001:db8:100::/40")
        for af, expected in [(4, 64), (6, 2**96 - 2**88)]:
            result = audit.report_family(af, direct, rir, selected, direct, {64500}, {}, other, {}, None, {}, self.now)
            self.assertEqual(result["conditional_raw_exclusive"]["addresses"], str(expected))
            self.assertIsNone(result["policy_marginal_contribution"])
            self.assertIsNone(result["independent_partition"])
        result = audit.report_family(4, direct, rir, selected, direct, {64500}, {}, None, {}, None, {}, self.now)
        self.assertIsNone(result["conditional_raw_exclusive"])
        self.assertEqual(result["selected_direct_outside_regional_rir_upper_bound"]["addresses"], "128")

    def test_independent_comparison_and_moas(self):
        direct = nets("192.0.2.0/24", "2001:db8::/32")
        selected = {n: {64500} for n in direct}
        current = {ip.ip_network("192.0.2.0/24"): {64501: 5, 64502: 1},
                   ip.ip_network("203.0.113.0/24"): {64500: 6},
                   ip.ip_network("2001:db8:100::/40"): {64500: 5},
                   ip.ip_network("::/0"): {64500: 99},
                   ip.ip_network("2001:db9::/48"): {64500: 0}}
        out = audit.report_family(4, direct, [], selected, direct, {64500, 64501}, {"RIS": current}, None, {}, None, {}, self.now)
        comp = out["independent_collectors"]["RIS"]
        self.assertEqual(comp["ru_bgp_not_in_ipverse_ru"]["interval_difference"]["addresses"], "256")
        self.assertEqual(comp["exact_prefix_ru_origin_set_changed"], 1)
        self.assertEqual(comp["ru_moas_with_non_ru_or_ambiguous_origin"], 1)
        out = audit.report_family(6, direct, [], selected, direct, {64500}, {"RIS": current}, None, {}, None, {}, self.now)
        self.assertEqual(out["independent_partition"]["BGP_OBSERVED_RU"]["addresses"], str(2**88))

    def test_peer_threshold_is_per_origin_and_per_collector(self):
        net = ip.ip_network("192.0.2.0/24")
        routes = {net: {64500: 3, 64501: 5, 0: 4}}
        self.assertEqual(audit.visible(routes, 4, 5), {net: {64501}})
        collectors = {"one": routes, "two": {net: {64500: 3}}}
        out = audit.report_family(4, {net}, [], {net: {64500}}, {net}, {64500}, collectors,
                                  None, {}, None, {}, self.now, min_origin_peers=5)
        self.assertEqual(set(out["independent_collectors"]), {"one"})
        self.assertEqual(out["independent_partition"]["BGP_OBSERVED_RU"]["addresses"], "0")

    def test_cli_peer_sensitivity_and_family_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stamp = "2026-12-11T12:00:00Z"
            args = ["--as-of", stamp]
            for key, text in {
                "direct-cidrs": "2001:db8::/32\n",
                "ipverse-selected": "2001:db8::/32 # AS64500[RIR-RU]\n",
                "ipverse-global": "2001:db8::/32\n",
                "ru-asns": "AS64500\n",
                "rir-tsv": "country\tprefix\tregistry\tstatus\nRU\t2001:db8::/32\tripencc\tallocated\n",
            }.items():
                path = root / key
                path.write_text(text, encoding="utf-8")
                args.extend(["--" + key, str(path)])
            tsv = root / "collector.tsv"
            tsv.write_text("prefix\torigin_asn\tpeers\n2001::/16\t64500\t4\n2001:db8::/32\t64500\t5\n",
                           encoding="utf-8")
            args.extend(["--collector", "RIS", stamp, str(tsv)])

            def run(name, *extra, floor=1):
                js, md = root / f"{name}.json", root / f"{name}.md"
                self.assertEqual(audit.main([*args, *extra, "--min-bgp-v6", str(floor), "--json-out", str(js), "--md-out", str(md)]), 0)
                return json.loads(js.read_bytes()), md.read_bytes()

            default, markdown = run("default")
            self.assertEqual((default, markdown), run("one", "--min-origin-peers", "1"))
            self.assertNotIn("min_origin_peers", default)
            strict, markdown = run("five", "--min-origin-peers", "5")
            self.assertEqual(strict["min_origin_peers"], 5)
            self.assertIn(b"Minimum peers per collector prefix/origin: 5", markdown)
            self.assertEqual(strict["input_sha256"], default["input_sha256"])
            for report, count, delta in ((default, 2, 2**112 - 2**96), (strict, 1, 0)):
                self.assertEqual(report["collector_health"]["RIS"]["ipv6_visible_prefixes"], count)
                comp = report["families"]["IPv6"]["independent_collectors"]["RIS"]
                self.assertEqual(comp["ru_bgp_not_in_ipverse_ru"]["interval_difference"]["addresses"], str(delta))
            thin, _ = run("thin", "--min-origin-peers", "5", floor=2)
            self.assertIsNone(thin["families"]["IPv6"]["independent_partition"])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                run("invalid", "--min-origin-peers", "0")
            self.assertEqual(exc.exception.code, 2)

    def test_panel_and_protected_overlap(self):
        direct = nets("2001:db8::/32")
        bgp = nets("2001:db8:100::/40")
        panel = []
        for label, prefix in [("DIRECT", "2001:db8:200::/48"), ("PROXY", "2001:db8:300::/48"),
                              ("OBSERVE", "2001:db8:100::/48")]:
            net = ip.ip_network(prefix)
            panel.append({"net": net, "ranges": [audit.interval(net)], "expected_route": label})
        rir = [("RU", next(iter(direct)), "test", "allocated")]
        selected = {n: {64500} for n in bgp}
        out = audit.report_family(6, direct, rir, selected, bgp, {64500}, {}, None,
                                  {"CORE": nets("2001:db8:200::/48")}, panel, {}, self.now)
        result = out["ipverse_proxy_residual_panel"]
        self.assertEqual(result["DIRECT"]["rows_intersected"], 1)
        self.assertEqual(result["PROXY"]["rows_intersected"], 1)
        self.assertEqual(result["OBSERVE"]["rows_intersected"], 0)
        self.assertEqual(out["ipverse_proxy_residual_protected"]["CORE"]["eq48"], "1")
        details = out["ipverse_proxy_residual_details"]
        self.assertEqual(details["partially_observed_rows_with_residual"], 1)
        self.assertEqual(details["groups"]["age:UNKNOWN"]["eq48"], "65280")

    def test_delegated_age_and_opaque_holder(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "delegated"
            path.write_text("ripencc|RU|ipv6|2001:db8::|32|20260101|allocated|opaque-1\n", encoding="utf-8")
            metadata = audit.delegated_metadata([path])
            direct = audit.indexes(nets("2001:db8::/32"), 6)
            rows = [("RU", ip.ip_network("2001:db8::/32"), "ripencc", "allocated")]
            details = audit.residual_details(rows, direct, direct, [], metadata, self.now.date())
            self.assertEqual(details["groups"]["age:0-365d"]["eq48"], "65536")
            self.assertNotIn("opaque-1", audit.render_json(details))
            self.assertFalse(details["holder_identity_verified"])

    def test_selected_static_and_bad_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected"
            path.write_text("192.0.2.0/24 # AS64500[RIR-RU]\n198.51.100.0/24 # AS64501[X][STATIC-DIRECT]\n", encoding="utf-8")
            self.assertEqual(audit.read_selected(path), {ip.ip_network("192.0.2.0/24"): {64500}})
            path.write_text("192.0.2.0/24\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.read_selected(path)

    def test_cli_offline_deterministic_and_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = {"direct-cidrs": "192.0.2.0/24\n2001:db8::/32\n",
                      "ipverse-selected": "192.0.2.0/24 # AS64500[RIR-RU]\n2001:db8:100::/40 # AS64500[RIR-RU]\n",
                      "ipverse-global": "192.0.2.0/24\n2001:db8:100::/40\n",
                      "ru-asns": "AS64500\n", "rir-tsv": "country\tprefix\tregistry\tstatus\nRU\t2001:db8::/32\tripencc\tallocated\n"}
            args = ["--as-of", "2026-12-11T12:00:00Z"]
            for key, text in inputs.items():
                path = root / key
                path.write_text(text, encoding="utf-8")
                args.extend(["--" + key, str(path)])
            outputs = []
            for n in range(2):
                js, md = root / f"{n}.json", root / f"{n}.md"
                self.assertEqual(audit.main(args + ["--json-out", str(js), "--md-out", str(md)]), 0)
                outputs.append((js.read_bytes(), md.read_bytes()))
            self.assertEqual(outputs[0], outputs[1])
            report = json.loads(outputs[0][0])
            self.assertEqual(report["freshness"]["status"], "UNKNOWN")
            self.assertIsNone(report["families"]["IPv6"]["independent_partition"])
            self.assertFalse(report["allows_auto_removal"])
            self.assertNotIn(b"2001:db8", outputs[0][0])
            self.assertNotIn(b"2001:db8", outputs[0][1])


if __name__ == "__main__":
    unittest.main()
