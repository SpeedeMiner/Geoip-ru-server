"""Synthetic offline fixtures; no external API or production data."""
from datetime import datetime, timedelta, timezone
from email.message import Message
from http.client import IncompleteRead
import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from v42_public_reachability_sources import LIMIT, MAX_BODY, NoRedirect, collect, fetch_ooni

NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
URL = "https://example.org/"
APPROVAL = "CC-BY-NC-SA-4.0"
TARGET = {"id": "service", "url": URL,
          "networks": [{"country": "RU", "asn": 12389}]}
RAW = json.dumps([TARGET])


def row(uid="test-1", **overrides):
    return {
        "measurement_uid": uid, "probe_asn": "AS12389", "probe_cc": "RU",
        "test_name": "web_connectivity", "input": URL,
        "measurement_start_time": NOW.isoformat(), "anomaly": False,
        "confirmed": False, "failure": False,
        "measurement_url": "https://untrusted.invalid/ignored",
        "probe_ip": "never-export", "scores": {"raw": "never-export"},
        **overrides,
    }


def page(*rows, **metadata):
    return {"results": list(rows),
            "metadata": {"limit": LIMIT, "offset": 0, "next_url": None, **metadata}}


class TestExternalPublicReachability(unittest.TestCase):
    def run_fixture(self, response, raw=RAW, target="service", approval=APPROVAL):
        calls = []

        def fetch(params):
            calls.append(params)
            if isinstance(response, Exception):
                raise response
            return response

        report = collect(raw, target, approval=approval, now=NOW, fetch=fetch)
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertFalse(report["attested"])
        self.assertFalse(report["eligible_for_signed_quorum"])
        return report, calls

    def test_bounded_domain_metadata(self):
        report, calls = self.run_fixture(page(row()))
        self.assertEqual(report["status"], "OBSERVED")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], {
            "input": URL, "probe_cc": "RU", "probe_asn": "AS12389",
            "test_name": "web_connectivity", "since": "2026-12-09T12:00:00",
            "until": "2026-12-11T12:00:00", "limit": LIMIT, "offset": 0,
            "order_by": "measurement_start_time", "order": "desc",
        })
        observation = report["observations"][0]
        self.assertEqual(observation["upstream_source"], "OONI_PROBE")
        self.assertEqual(observation["measurement_id"], "test-1")
        self.assertEqual(observation["target_type"], "DOMAIN_LEVEL")
        self.assertIsNone(observation["destination_ip"])
        self.assertEqual(observation["reported_asn"], 12389)
        self.assertEqual(observation["reported_country"], "RU")
        self.assertEqual(observation["outcome"], "NO_ANOMALY_REPORTED")
        self.assertEqual(observation["confidence"], "REPORTED_DOMAIN_METADATA")
        for layer in ("tcp", "tls", "http", "dns"):
            self.assertEqual(observation[layer], "UNKNOWN")
        self.assertNotIn("never-export", json.dumps(report))
        self.assertNotIn("untrusted.invalid", json.dumps(report))

    def test_empty_unapproved_and_license_disabled_never_fetch(self):
        for raw, target, approval in [
            ("", "service", APPROVAL), ("[]", "service", APPROVAL),
            (RAW, "other", APPROVAL), (RAW, "service", ""),
        ]:
            with self.subTest(raw=raw, target=target, approval=approval):
                report, calls = self.run_fixture(page(row()), raw, target, approval)
                self.assertEqual(report["status"], "SKIPPED")
                self.assertEqual(calls, [])

    def test_invalid_inventory_never_fetch(self):
        for raw in [
            "{", '[{"id":"service","id":"other"}]',
            json.dumps([TARGET, TARGET]),
            json.dumps([{**TARGET, "url": "https://127.0.0.1/"}]),
            json.dumps([{**TARGET, "url": "https://example.org/?token=x"}]),
            json.dumps([{**TARGET, "url": "https://example.org:443/"}]),
            json.dumps([{**TARGET, "networks": [{"country": "RU", "asn": True}]}]),
            json.dumps([{**TARGET, "networks": TARGET["networks"] * 5}]),
            " " * 8193,
        ]:
            with self.subTest(raw=raw[:100]):
                report, calls = self.run_fixture(page(row()), raw)
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertEqual(calls, [])

    def test_reject_wrong_or_missing_provenance(self):
        for invalid in [
            row(probe_asn="AS0"), row(probe_asn="AS12390"), row(probe_cc="DE"),
            row(input="https://other.example.org/"), row(test_name="dnscheck"),
            row(measurement_uid=""), row(measurement_uid="../bad"),
            row(anomaly="false"), row(confirmed=True), row(failure=None),
            {key: value for key, value in row().items() if key != "measurement_uid"},
        ]:
            with self.subTest(invalid=invalid):
                report, _ = self.run_fixture(page(invalid))
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertEqual(report["observations"], [])

    def test_freshness_boundary(self):
        for age, expected in [
            (timedelta(hours=48), "OBSERVED"),
            (timedelta(hours=48, seconds=1), "UNKNOWN"),
            (timedelta(seconds=-1), "UNKNOWN"),
        ]:
            report, _ = self.run_fixture(page(row(
                measurement_start_time=(NOW - age).isoformat())))
            self.assertEqual(report["status"], expected)
        report, _ = self.run_fixture(page(row(
            measurement_start_time="2026-12-11T11:00:00")))
        self.assertEqual(report["status"], "UNKNOWN")

    def test_duplicate_upstream_id_and_conflict(self):
        report, _ = self.run_fixture(page(row(), row()))
        self.assertEqual(report["status"], "OBSERVED")
        self.assertEqual(len(report["observations"]), 1)
        report, _ = self.run_fixture(page(row(), row(anomaly=True)))
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["observations"], [])
        report, _ = self.run_fixture(page(row(), row("test-2", anomaly=True)))
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(len(report["observations"]), 2)

    def test_failure_missing_schema_and_truncation(self):
        for response in [None, {}, page(), page(*[row(str(i)) for i in range(LIMIT + 1)]),
                         {"results": [row()], "metadata": {}}, page(row(), limit=100),
                         page(row(), next_url="https://untrusted.invalid/"),
                         page(row(failure=True))]:
            with self.subTest(response=response):
                report, calls = self.run_fixture(response)
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertEqual(len(calls), 1)

    def test_rate_limit_stops_all_queries(self):
        raw = json.dumps([{**TARGET, "networks": [
            *TARGET["networks"], {"country": "DE", "asn": 3320}]}])
        for code, reason in [(429, "RATE_LIMIT"), (503, "API_ERROR")]:
            report, calls = self.run_fixture(
                HTTPError("https://ignored.invalid", code, "raw", {}, None), raw)
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertEqual(report["queries"][0]["reason"], reason)
            self.assertEqual(len(calls), 1)
            self.assertEqual(report["observations"], [])
        for error in [TimeoutError(), IncompleteRead(b"raw"), ValueError("raw")]:
            report, _ = self.run_fixture(error)
            self.assertEqual(report["status"], "UNKNOWN")

    def test_distinct_asn_is_not_attested_quorum(self):
        raw = json.dumps([{**TARGET, "networks": [
            *TARGET["networks"], {"country": "DE", "asn": 3320}]}])
        calls = []

        def fetch(params):
            calls.append(params)
            return page(row("test-" + params["probe_cc"],
                            probe_cc=params["probe_cc"], probe_asn=params["probe_asn"]))

        report = collect(raw, "service", approval=APPROVAL, now=NOW, fetch=fetch)
        self.assertEqual(report["status"], "OBSERVED")
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(report["observations"]), 2)
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertFalse(report["eligible_for_signed_quorum"])
        self.assertFalse(report["attested"])


    def test_mixed_network_outcomes_preserve_observations_without_consensus(self):
        raw = json.dumps([{**TARGET, "networks": [
            *TARGET["networks"], {"country": "DE", "asn": 3320}]}])
        for anomalous_country in ("RU", "DE"):
            with self.subTest(anomalous_country=anomalous_country):
                def fetch(params):
                    cc = params["probe_cc"]
                    return page(row("mixed-" + cc, probe_cc=cc,
                                    probe_asn=params["probe_asn"],
                                    anomaly=cc == anomalous_country))

                report = collect(raw, "service", approval=APPROVAL, now=NOW, fetch=fetch)
                self.assertEqual(report["status"], "UNKNOWN")
                self.assertEqual(report["reason"], "MIXED_NETWORK_OUTCOMES")
                self.assertEqual(report["sources"]["OONI"], "UNKNOWN")
                self.assertEqual(len(report["observations"]), 2)
                self.assertEqual({obs["outcome"] for obs in report["observations"]},
                                 {"ANOMALY_REPORTED", "NO_ANOMALY_REPORTED"})
                self.assertTrue(all(q["status"] == "OBSERVED" for q in report["queries"]))
                self.assertEqual(report["routing_verdict"], "UNKNOWN")
                self.assertFalse(report["eligible_for_signed_quorum"])
                self.assertFalse(report["attested"])

    def test_cross_query_identity_conflict(self):
        raw = json.dumps([{**TARGET, "networks": [
            *TARGET["networks"], {"country": "DE", "asn": 3320}]}])

        def fetch(params):
            return page(row(probe_cc=params["probe_cc"], probe_asn=params["probe_asn"]))

        report = collect(raw, "service", approval=APPROVAL, now=NOW, fetch=fetch)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["observations"], [])

    def test_maximum_query_and_row_budgets(self):
        raw = json.dumps([{**TARGET, "networks": [
            {"country": "RU", "asn": asn} for asn in (12389, 8359, 8402, 3216)]}])
        calls = []

        def fetch(params):
            calls.append(params)
            return page(*[row(params["probe_asn"] + "-" + str(i),
                              probe_asn=params["probe_asn"]) for i in range(LIMIT)])

        report = collect(raw, "service", approval=APPROVAL, now=NOW, fetch=fetch)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(len(calls), 4)
        self.assertEqual(len(report["observations"]), 4 * LIMIT)
        self.assertTrue(all(query["reason"] == "PAGE_LIMIT" for query in report["queries"]))

    @staticmethod
    def response(raw, *, status=200, content_type="application/json", encoding="identity"):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = status
        response.headers = Message()
        response.headers["Content-Type"] = content_type
        response.headers["Content-Encoding"] = encoding
        response.read.return_value = raw
        return response

    @patch("v42_public_reachability_sources.request.build_opener")
    def test_http_transport_is_fixed_read_only(self, build):
        opener = build.return_value
        response = self.response(b'{"results":[]}')
        opener.open.return_value = response
        self.assertEqual(fetch_ooni({"input": URL}), {"results": []})
        req = opener.open.call_args.args[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        parts = urlsplit(req.full_url)
        self.assertEqual((parts.scheme, parts.netloc, parts.path),
                         ("https", "api.ooni.org", "/api/v1/measurements"))
        self.assertEqual(parse_qs(parts.query), {"input": [URL]})
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 8)
        self.assertEqual(build.call_args.args[0].proxies, {})
        self.assertIsInstance(build.call_args.args[1], NoRedirect)
        self.assertIsNone(build.call_args.args[1].redirect_request(
            None, None, 302, "", {}, "https://untrusted.invalid"))
        response.read.assert_called_once_with(MAX_BODY + 1)

    @patch("v42_public_reachability_sources.request.build_opener")
    def test_http_transport_rejects_unbounded_or_changed_response(self, build):
        opener = build.return_value
        for response in [
            self.response(b"x" * (MAX_BODY + 1)),
            self.response(b"{}", content_type="text/html"),
            self.response(b"{}", encoding="gzip"),
            self.response(b"{}", status=206),
            self.response(b'{"results":[],"results":[]}'),
            self.response(b'{"x":NaN}'),
        ]:
            with self.subTest(response=response):
                opener.open.return_value = response
                with self.assertRaises(ValueError):
                    fetch_ooni({"input": URL})


if __name__ == "__main__":
    unittest.main()
