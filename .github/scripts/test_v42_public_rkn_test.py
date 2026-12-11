"""Offline fixtures for the RKN Test public diagnostic adapter."""
from datetime import datetime, timezone
import copy
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from v42_public_rkn_test import collect, fetch_json, MAX_BODY

NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
DOMAIN = "example.org"
RAW = json.dumps([{"id": "service", "domain": DOMAIN}])
RESPONSE = {
    "success": True, "domain": DOMAIN, "status": "available", "cached": False,
    "checked_at": "2026-12-11 12:00:00",
    "checks": {
        "dpi": {"blocked": False, "http_code": 200,
                "response_time": 1250, "response_size": 1256},
        "registry": {"in_registry": False, "source": "rublacklist.net"},
        "ip": {"address": "93.184.216.34", "blocked": False},
    },
}


class TestRknTest(unittest.TestCase):
    def fixture(self, raw=RAW, target="service", approval="yes", response=RESPONSE):
        calls = []

        def fetch(domain):
            calls.append(domain)
            if isinstance(response, Exception):
                raise response
            return response

        report = collect(raw, target, approval=approval, now=NOW, fetch=fetch)
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertEqual(report["reachability"], "UNKNOWN")
        self.assertFalse(report["attested"])
        self.assertFalse(report["eligible_for_signed_quorum"])
        self.assertEqual(report["independent_vantage_count"], 0)
        return report, calls

    def test_reported_domain_observation_is_unverified(self):
        report, calls = self.fixture()
        self.assertEqual(calls, [DOMAIN])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["reason"], "UNVERIFIED_MEASUREMENT_TIME")
        obs = report["observation"]
        self.assertEqual(obs["source"], "RKN_TEST")
        self.assertEqual(obs["target_type"], "DOMAIN_LEVEL")
        self.assertEqual(obs["reported_status"], "available")
        self.assertEqual(obs["reported_ip"], "93.184.216.34")
        self.assertIsNone(obs["destination_ip"])
        self.assertIsNone(obs["measurement_time"])
        self.assertIsNone(obs["measurement_id"])
        self.assertIsNone(obs["access_asn"])
        self.assertEqual(obs["reported_checked_at"], RESPONSE["checked_at"])
        self.assertEqual(obs["http_code"], 200)
        self.assertEqual(obs["tcp"], "UNKNOWN")

    def test_cached_is_not_new_measurement(self):
        report, calls = self.fixture(response={**RESPONSE, "cached": True})
        self.assertEqual(calls, [DOMAIN])
        self.assertEqual(report["reason"], "CACHED_UNVERIFIED")
        self.assertTrue(report["observation"]["cached"])
        self.assertFalse(report["observation"]["new_independent_measurement"])

    def test_status_variants_and_registry_lineage(self):
        for status, dpi, ip in [("blocked", True, False), ("partial", False, True)]:
            response = copy.deepcopy(RESPONSE)
            response["status"] = status
            response["checks"]["dpi"]["blocked"] = dpi
            response["checks"]["ip"]["blocked"] = ip
            report, _ = self.fixture(response=response)
            self.assertEqual(report["observation"]["reported_status"], status)
            self.assertEqual(report["observation"]["registry_source"], "rublacklist.net")

    def test_missing_opt_in_or_unknown_target(self):
        for raw, target, approval in [(RAW, "", "yes"), (RAW, "unknown", "yes"),
                                      ("[]", "service", "yes"), (RAW, "service", "")]:
            report, calls = self.fixture(raw=raw, target=target, approval=approval)
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "SKIPPED")

    def test_invalid_inventory(self):
        for domain in ("127.0.0.1", "1.1.1.1", "https://example.org",
                       "example.org:443", "a.local", "a.test", "*.example.org", "AS13335"):
            raw = json.dumps([{"id": "service", "domain": domain}])
            report, calls = self.fixture(raw=raw)
            self.assertEqual(calls, [])
            self.assertEqual(report["reason"], "INVALID_INVENTORY")
        for raw in ("{", " " * 8193, json.dumps([{"id": "service", "domain": DOMAIN}] * 2)):
            report, calls = self.fixture(raw=raw)
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "UNKNOWN")

    def test_wrong_target_or_invalid_response(self):
        for response in (None, {}, {**RESPONSE, "domain": "other.org"},
                         {**RESPONSE, "cached": 0}, {**RESPONSE, "success": "true"},
                         {**RESPONSE, "checked_at": "2026-02-30 12:00:00"},
                         {**RESPONSE, "status": "new-status"}):
            report, _ = self.fixture(response=response)
            self.assertIsNone(report["observation"])
            self.assertEqual(report["status"], "UNKNOWN")

    def test_contradiction_and_private_ip(self):
        for key, field, value in [("dpi", "blocked", True),
                                  ("ip", "address", "127.0.0.1"),
                                  ("ip", "blocked", "false"),
                                  ("dpi", "http_code", True),
                                  ("dpi", "response_size", -1)]:
            response = copy.deepcopy(RESPONSE)
            response["checks"][key][field] = value
            report, _ = self.fixture(response=response)
            self.assertIsNone(report["observation"])
            self.assertEqual(report["status"], "UNKNOWN")

    def test_rate_limit_error_and_no_retry(self):
        for response, reason in [
            ({"success": False, "error": "Rate limit exceeded"}, "RATE_LIMIT"),
            ({"success": False, "error": "private message"}, "API_ERROR"),
            ({**RESPONSE, "status": "error"}, "API_ERROR"),
            (HTTPError("https://ignored.invalid", 429, "raw", {}, None), "RATE_LIMIT"),
            (HTTPError("https://ignored.invalid", 401, "raw", {}, None), "API_ERROR"),
            (TimeoutError(), "API_ERROR"),
        ]:
            report, calls = self.fixture(response=response)
            self.assertEqual(calls, [DOMAIN])
            self.assertEqual(report["reason"], reason)
            self.assertIsNone(report["observation"])
            self.assertNotIn("private message", json.dumps(report))

    @patch("v42_public_rkn_test.request.build_opener")
    def test_transport_fixed_endpoint_and_size(self, build):
        for domain in ("https://other.org", "127.0.0.1", "example.org/path"):
            with self.assertRaises(ValueError):
                fetch_json(domain)
        build.assert_not_called()
        response = build.return_value.open.return_value.__enter__.return_value
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        response.headers.get.return_value = "identity"
        response.read.return_value = b"x" * (MAX_BODY + 1)
        with self.assertRaises(ValueError):
            fetch_json(DOMAIN)
        response.read.assert_called_once_with(MAX_BODY + 1)
        req = build.return_value.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://rkn-test.ru/api/check?domain=example.org")
        self.assertEqual(req.get_method(), "GET")

    def test_raw_response_fields_not_retained(self):
        report, _ = self.fixture(response={**RESPONSE, "debug": "secret-raw"})
        self.assertNotIn("secret-raw", json.dumps(report))
