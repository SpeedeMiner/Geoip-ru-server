"""Offline fixtures for the Cheburcheck advisory adapter."""
from datetime import datetime, timedelta, timezone
import json
import unittest
from urllib.error import HTTPError
from unittest.mock import patch

from v42_public_cheburcheck import collect, fetch_json, MAX_BODY

NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
TARGET = "example.org"
RAW = json.dumps([{"id": "service", "target": TARGET}])
STATUS = {"domain_count": 1200000, "v4_count": 350000,
          "last_update": NOW.isoformat(), "version": "1.6.3"}
CHECK = {"id": "never-export-context", "target": TARGET,
         "target_type": "Домен", "blocked": False, "ips": ["1.1.1.1"],
         "geo": {"location": "never-export-geo"}}


class TestCheburcheck(unittest.TestCase):
    def run_fixture(self, raw=RAW, target="service", status=STATUS, check=CHECK,
                    approval="yes"):
        calls = []

        def fetch(path, params=None):
            calls.append((path, params))
            result = status if path == "/status" else check
            if isinstance(result, Exception):
                raise result
            return result

        report = collect(raw, target, approval=approval, now=NOW, fetch=fetch)
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertFalse(report["attested"])
        self.assertFalse(report["eligible_for_signed_quorum"])
        self.assertEqual(report["reachability"], "UNKNOWN")
        return report, calls

    def test_list_lookup_is_not_reachability(self):
        for blocked in (True, False):
            report, calls = self.run_fixture(check={**CHECK, "blocked": blocked})
            self.assertEqual(calls, [("/status", None), ("/check", {"target": TARGET})])
            self.assertEqual(report["status"], "OBSERVED")
            evidence = report["observation"]
            self.assertEqual(evidence["source"], "CHEBURCHECK")
            self.assertEqual(evidence["evidence_type"], "LIST_LOOKUP")
            self.assertEqual(evidence["target_type"], "DOMAIN_LEVEL")
            self.assertEqual(evidence["blocked_list_match"], blocked)
            self.assertIsNone(evidence["destination_ip"])
            self.assertIsNone(evidence["measurement_id"])
            self.assertIsNone(evidence["measurement_time"])
            self.assertNotIn("never-export", json.dumps(report))
            self.assertNotIn("1.1.1.1", json.dumps(report))

    def test_status_only(self):
        report, calls = self.run_fixture(raw="", target="", approval="")
        self.assertEqual(calls, [("/status", None)])
        self.assertEqual(report["status"], "SKIPPED")
        self.assertEqual(report["api_status"], "OK")

    def test_no_approval_or_target_no_target_requests(self):
        for raw, target, approval in [(RAW, "unknown", "yes"),
                                      ("[]", "service", "yes"),
                                      (RAW, "service", "")]:
            report, calls = self.run_fixture(raw=raw, target=target, approval=approval)
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "SKIPPED")

    def test_invalid_inventory_fails_closed(self):
        for target in ("127.0.0.1", "10.0.0.0/8", "AS13335",
                       "https://example.org", "a.local", "example.org:443"):
            raw = json.dumps([{"id": "service", "target": target}])
            report, calls = self.run_fixture(raw=raw)
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "UNKNOWN")
        for raw in ("{", " " * 8193, json.dumps([{"id": "service", "target": TARGET}] * 2)):
            report, calls = self.run_fixture(raw=raw)
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "UNKNOWN")

    def test_stale_future_and_invalid_status(self):
        for value in (None, {}, {**STATUS, "v4_count": True},
                      {**STATUS, "last_update": (NOW - timedelta(hours=49)).isoformat()},
                      {**STATUS, "last_update": (NOW + timedelta(seconds=1)).isoformat()},
                      {**STATUS, "last_update": "2026-12-11T12:00:00"}):
            report, calls = self.run_fixture(status=value)
            self.assertEqual(calls, [("/status", None)])
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertIsNone(report["observation"])

    def test_wrong_target_type_or_schema(self):
        for check in (None, {}, {**CHECK, "target": "other.org"},
                      {**CHECK, "target_type": "ASN"}, {**CHECK, "blocked": "false"}):
            report, _ = self.run_fixture(check=check)
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertIsNone(report["observation"])

    def test_errors_and_rate_limit(self):
        for code, reason in [(429, "RATE_LIMIT"), (503, "API_ERROR"), (401, "API_ERROR")]:
            error = HTTPError("https://ignored.invalid", code, "raw", {}, None)
            report, calls = self.run_fixture(status=error)
            self.assertEqual(len(calls), 1)
            self.assertEqual(report["reason"], reason)
            self.assertIsNone(report["observation"])
        report, _ = self.run_fixture(check=TimeoutError())
        self.assertEqual(report["status"], "UNKNOWN")

    def test_exact_ip_is_only_list_match(self):
        raw = json.dumps([{"id": "service", "target": "1.1.1.1"}])
        report, _ = self.run_fixture(raw=raw, check={
            "target": "1.1.1.1", "target_type": "IPv4-адрес", "blocked": True})
        self.assertEqual(report["status"], "OBSERVED")
        self.assertEqual(report["observation"]["destination_ip"], "1.1.1.1")
        self.assertEqual(report["reachability"], "UNKNOWN")

    @patch("v42_public_cheburcheck.request.build_opener")
    def test_transport_does_not_permit_scanners(self, build):
        for path in ("/probe/id", "/credits", "/feedback/id/true", "https://other.org"):
            with self.assertRaises(ValueError):
                fetch_json(path)
        build.assert_not_called()

    @patch("v42_public_cheburcheck.request.build_opener")
    def test_response_limit(self, build):
        response = build.return_value.open.return_value.__enter__.return_value
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        response.headers.get.return_value = "identity"
        response.read.return_value = b"x" * (MAX_BODY + 1)
        with self.assertRaises(ValueError):
            fetch_json("/status")
        response.read.assert_called_once_with(MAX_BODY + 1)
