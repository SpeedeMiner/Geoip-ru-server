#!/usr/bin/env python3
"""Network-free tests for the advisory ROV engine."""
from __future__ import annotations

import io
import ipaddress
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

from v42_rpki_rov import (
    discovery_routes,
    format_json,
    format_markdown,
    load_snapshot,
    main,
    report_routes,
)

NOW = "2026-12-11T12:00:00Z"
GENERATED = "2026-12-11T11:00:00Z"


def vrp(prefix, asn=64496, maximum=None):
    return {
        "prefix": prefix,
        "asn": asn,
        "maxLength": ipaddress.ip_network(prefix).prefixlen if maximum is None else maximum,
    }


class RovTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "vrps.json"

    def snapshot(self, rows, metadata=None, **kwargs):
        if metadata is None:
            metadata = {"generatedTime": GENERATED}
        self.path.write_text(json.dumps({"metadata": metadata, "roas": rows}), encoding="utf-8")
        return load_snapshot(self.path, as_of=NOW, **kwargs)

    def test_dual_stack_exact_and_more_specific(self):
        snap = self.snapshot([
            vrp("192.0.2.0/24", "AS64496", 26),
            vrp("2001:db8::/32", 64496, 48),
        ])
        for prefix, asn, expected in [
            ("192.0.2.0/24", 64496, "VALID"),
            ("192.0.2.64/26", 64496, "VALID"),
            ("192.0.2.0/27", 64496, "INVALID_LENGTH"),
            ("192.0.2.0/27", 64497, "INVALID_ASN"),
            ("192.0.2.0/25", 64497, "INVALID_ASN"),
            ("192.0.3.0/24", 64496, "NOT_FOUND"),
            ("192.0.2.0/23", 64496, "NOT_FOUND"),
            ("2001:db8::/32", 64496, "VALID"),
            ("2001:db8:ffff::/48", "AS64496", "VALID"),
            ("2001:db8:ffff::/49", 64496, "INVALID_LENGTH"),
            ("2001:db8::/48", 64497, "INVALID_ASN"),
            ("2001:db9::/32", 64496, "NOT_FOUND"),
            ("2001:db8::/31", 64496, "NOT_FOUND"),
        ]:
            with self.subTest(prefix=prefix, asn=asn):
                self.assertEqual(snap.validate(prefix, asn).status, expected)

    def test_multiple_covering_vrps_and_as0(self):
        for parent, child, route, maximum in [
            ("192.0.0.0/16", "192.0.2.0/24", "192.0.2.0/25", 25),
            ("2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::/49", 49),
        ]:
            rows = [vrp(parent, 0, maximum), vrp(parent, 64497, maximum), vrp(child, 64496)]
            with self.subTest(route=route):
                self.assertEqual(self.snapshot(rows).validate(route, 64496).status, "INVALID_LENGTH")
                self.assertEqual(self.snapshot(rows[:1]).validate(route, 64496).status, "INVALID_ASN")
                self.assertEqual(self.snapshot(rows[:2]).validate(route, 64496).status, "INVALID_ASN")
                for extra in [vrp(parent, 64496, maximum), vrp(child, 64496, maximum)]:
                    self.assertEqual(self.snapshot(rows + [extra]).validate(route, 64496).status, "VALID")
                    self.assertEqual(self.snapshot(list(reversed(rows + [extra]))).validate(route, 64496).status, "VALID")
                self.assertEqual(self.snapshot([vrp(parent, 0), vrp(child, 64496, maximum)]).validate(route, 64496).status, "VALID")

    def test_default_routes_and_host_lengths(self):
        snap = self.snapshot([vrp("0.0.0.0/0", 4294967295, 32), vrp("::/0", 64496, 128)])
        for prefix, asn in [
            ("0.0.0.0/0", 4294967295), ("255.255.255.255/32", 4294967295),
            ("::/0", 64496), ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 64496),
        ]:
            self.assertEqual(snap.validate(prefix, asn).status, "VALID")
        self.assertEqual(snap.validate("::/0", 4294967295).status, "INVALID_ASN")

    def test_moas_aggregates(self):
        snap = self.snapshot([vrp("192.0.2.0/24"), vrp("2001:db8::/32", 64496, 48)])
        for prefix in ("192.0.2.0/24", "2001:db8:1::/48"):
            result = snap.validate_moas(prefix, [64497, "AS64496", 64496])
            self.assertEqual(result["status"], "MIXED_VALID_INVALID")
            self.assertEqual([(x["origin_asn"], x["status"]) for x in result["origins"]],
                             [(64496, "VALID"), (64497, "INVALID_ASN")])
            self.assertEqual(snap.validate_moas(prefix, [64496])["status"], "ALL_VALID")
            self.assertEqual(snap.validate_moas(prefix, [64497, 64498])["status"], "ALL_INVALID")
            self.assertEqual(snap.validate_moas(prefix, [64496, 0])["status"], "UNKNOWN")
            self.assertEqual(snap.validate_moas(prefix, [])["status"], "UNKNOWN")
        self.assertEqual(snap.validate_moas("198.51.100.0/24", [64496, 64497])["status"], "NO_ROA")

    def test_missing_corrupt_empty_and_stale(self):
        missing = load_snapshot(None, as_of=NOW)
        self.assertEqual(missing.reason, "SNAPSHOT_MISSING")
        self.assertEqual(load_snapshot(self.path, as_of=NOW).reason, "SNAPSHOT_MISSING")
        for bad in (b"{broken", b"[]", b'{"roas":[]}', b'{"roas":[],"roas":[]}'):
            self.path.write_bytes(bad)
            self.assertEqual(load_snapshot(self.path, as_of=NOW).reason, "SNAPSHOT_MALFORMED")
        rows = [vrp("192.0.2.0/24"), vrp("2001:db8::/32")]
        for snap in [
            missing,
            self.snapshot(rows, {"generatedTime": "2026-12-09T00:00:00Z"}),
            self.snapshot(rows, {"generatedTime": "2026-12-11T12:00:01Z"}),
            self.snapshot(rows, {"generatedTime": "2026-12-11T11:00:00"}),
            self.snapshot(rows, {}),
            self.snapshot([]),
            self.snapshot(rows, {"generatedTime": GENERATED, "generated": 0}),
            self.snapshot(rows, ttl_seconds=3599),
        ]:
            for prefix in ("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32", "2001:db9::/32"):
                self.assertEqual(snap.validate(prefix, 64496).status, "UNKNOWN")
        self.assertEqual(self.snapshot(rows, ttl_seconds=3600).validate("192.0.2.0/24", 64496).status, "VALID")

    def test_malformed_row_invalidates_whole_snapshot(self):
        good = [vrp("192.0.2.0/24"), vrp("2001:db8::/32")]
        bad_rows = [
            vrp("198.51.100.0/24", maximum=23),
            vrp("198.51.100.0/24", maximum=33),
            vrp("2001:db8:1::/48", maximum=47),
            vrp("2001:db8:1::/48", maximum=129),
            vrp("198.51.100.0/24", maximum=True),
            vrp("198.51.100.0/24", maximum="24"),
            vrp("198.51.100.0/24", asn=4294967296),
            vrp("198.51.100.0/24", asn=False),
            {"prefix": "198.51.100.1/24", "asn": 64496, "maxLength": 24},
            {"prefix": "198.51.100.0/24", "asn": 64496},
            None,
        ]
        for row in bad_rows:
            with self.subTest(row=row):
                snap = self.snapshot(good + [row])
                self.assertEqual(snap.reason, "SNAPSHOT_MALFORMED")
                self.assertEqual(snap.validate("192.0.2.0/24", 64496).status, "UNKNOWN")
                self.assertEqual(snap.validate("2001:db8::/32", 64496).status, "UNKNOWN")

    def test_af_integrity_and_duplicates(self):
        row4 = vrp("192.0.2.0/24")
        row6 = vrp("2001:db8::/32")
        snap = self.snapshot([row4])
        self.assertEqual(snap.validate("2001:db8::/32", 64496).status, "UNKNOWN")
        self.assertEqual(snap.validate("198.51.100.0/24", 64496).status, "NOT_FOUND")
        snap = self.snapshot([row6])
        self.assertEqual(snap.validate("192.0.2.0/24", 64496).status, "UNKNOWN")
        snap = self.snapshot([row4, row6, row6], min_ipv6=2)
        self.assertEqual(snap.count_ipv6, 1)
        self.assertEqual(snap.validate("2001:db8::/32", 64496).status, "UNKNOWN")
        self.assertEqual(snap.validate("192.0.2.0/24", 64496).status, "VALID")
        for kwargs in ({"min_ipv4": 0}, {"min_ipv6": -1}, {"ttl_seconds": 0}):
            with self.assertRaises(ValueError):
                self.snapshot([row4], **kwargs)

    def test_supported_generation_metadata_and_expiry(self):
        from datetime import datetime

        stamp = int(datetime.fromisoformat(GENERATED).timestamp())
        rows = [vrp("192.0.2.0/24", "AS64496")]
        for metadata in [
            {"generated": stamp, "generatedTime": GENERATED},
            {"buildtime": GENERATED},
            {"generated": stamp},
        ]:
            self.assertEqual(self.snapshot(rows, metadata).validate("192.0.2.0/24", 64496).status, "VALID")
        self.assertEqual(self.snapshot([{**rows[0], "expires": stamp + 7200}]).status, "READY")
        self.assertEqual(self.snapshot([{**rows[0], "expires": stamp + 3600}]).reason, "VRP_EXPIRED")

    def test_invalid_queries(self):
        snap = self.snapshot([vrp("192.0.2.0/24")])
        for prefix, asn in [
            ("192.0.2.1/24", 64496), ("192.0.2.1", 64496), ("invalid", 64496),
            ("192.0.2.0/24", 0), ("192.0.2.0/24", False), ("192.0.2.0/24", 4294967296),
        ]:
            self.assertEqual(snap.validate(prefix, asn).status, "UNKNOWN")

    def test_contract_and_deterministic_outputs(self):
        snap = self.snapshot([vrp("192.0.2.0/24"), vrp("2001:db8::/32")])
        result = snap.validate("192.0.2.0/24", 64496)
        with self.assertRaises(FrozenInstanceError):
            result.proves_geolocation = True
        with self.assertRaises(FrozenInstanceError):
            result.allows_auto_admission = True
        routes = [
            {"prefix": "192.0.2.0/24", "origins": [64497, 64496]},
            {"prefix": "2001:db8::/32", "origins": [64496]},
            {"prefix": "192.0.2.0/24", "origins": ["AS64496"]},
        ]
        one = report_routes(snap, routes)
        two = report_routes(snap, list(reversed(routes)))
        self.assertEqual(format_json(one), format_json(two))
        self.assertEqual(format_markdown(one), format_markdown(two))
        for obj in [one, one["snapshot"], *one["routes"], *one["routes"][0]["origins"]]:
            self.assertEqual(obj["purpose"], "ORIGIN_AUTHORIZATION_ONLY")
            self.assertIs(obj["proves_geolocation"], False)
            self.assertIs(obj["allows_auto_admission"], False)
        one["proves_geolocation"] = True
        self.assertIs(report_routes(snap, routes)["proves_geolocation"], False)

    def test_synthetic_index_against_reference_without_full_scan(self):
        rows = []
        for i in range(4096):
            rows.append(vrp(str(ipaddress.IPv4Network((i << 8, 24))), 64496 + i % 7, 28))
            rows.append(vrp(str(ipaddress.IPv6Network(((0x20010DB8 << 96) | (i << 80), 48))), 64496 + i % 7, 64))
        snap = self.snapshot(rows)
        self.assertEqual((snap.count_ipv4, snap.count_ipv6), (4096, 4096))
        # Every query must probe only its AF/ancestor length buckets, regardless
        # of the thousands of unrelated entries. Guard against a hidden scan.
        class NoScan(dict):
            def __iter__(self):
                raise AssertionError("unexpected scan of network bucket")

            def items(self):
                raise AssertionError("unexpected scan of network bucket")

            def values(self):
                raise AssertionError("unexpected scan of network bucket")

        for family in snap._index.values():
            for length, bucket in family.items():
                family[length] = NoScan(bucket)
        for row in rows:
            self.assertEqual(snap.validate(row["prefix"], row["asn"]).status, "VALID")
            self.assertEqual(snap.validate(row["prefix"], 64511).status, "INVALID_ASN")

    def test_discovery_sidecar_all_pairs_and_no_selection_change(self):
        snap = self.snapshot([vrp("192.0.2.0/24"), vrp("2001:db8::/32", 64497, 48)])
        research = {"discovery": {"candidates": [
            {
                "asn": 64496,
                "active_ipv4_prefixes": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
                "active_ipv6_prefixes": ["2001:db8:1::/48"],
                "lifecycle_status": "AUTO_APPROVED",
                "decision_record": {"evidence_checks": {"prefix_usage_verified": True}},
            },
            {
                "asn": 64497,
                "active_ipv4_prefixes": ["192.0.2.0/24"],
                "active_ipv6_prefixes": ["2001:db8:1::/48"],
                "lifecycle_status": "EVIDENCE_INSUFFICIENT",
            },
        ]}}
        original = json.dumps(research, sort_keys=True)
        routes = discovery_routes(research)
        self.assertEqual(len(routes), 6)
        result = report_routes(snap, routes)
        groups = {row["prefix"]: row for row in result["routes"]}
        self.assertEqual(groups["192.0.2.0/24"]["status"], "MIXED_VALID_INVALID")
        self.assertEqual(groups["2001:db8:1::/48"]["status"], "MIXED_VALID_INVALID")
        self.assertEqual(groups["203.0.113.0/24"]["status"], "NO_ROA")
        self.assertEqual(json.dumps(research, sort_keys=True), original)
        path = Path(self.tmp.name) / "research.json"
        path.write_text(original, encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--as-of", NOW, "--research-report", str(path)]), 0)
        self.assertTrue(all(row["status"] == "UNKNOWN" for row in json.loads(out.getvalue())["routes"]))
        self.assertEqual(path.read_text(encoding="utf-8"), original)
        research["discovery"]["candidates"][0]["active_ipv6_prefixes"] = ["192.0.2.0/24"]
        with self.assertRaises(ValueError):
            discovery_routes(research)

    def test_cli_offline_and_unknown(self):
        routes = Path(self.tmp.name) / "routes.json"
        routes.write_text(json.dumps([{"prefix": "2001:db8::/32", "origins": [64496]}]), encoding="utf-8")
        args = ["--as-of", NOW, "--routes", str(routes)]
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["routes"][0]["status"], "UNKNOWN")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(args + ["--format", "markdown"]), 0)
            self.assertIn("allows_auto_admission: false", out.getvalue())


if __name__ == "__main__":
    unittest.main()
