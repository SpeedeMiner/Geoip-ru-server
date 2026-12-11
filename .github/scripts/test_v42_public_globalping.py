"""Offline regression tests: no public API calls."""
from datetime import datetime, timedelta, timezone
from http.client import IncompleteRead
import json
import unittest
from urllib.error import HTTPError

from v42_public_globalping import collect, collect_extended, normalize, select_locations

TARGET = {"id": "service", "ip": "1.1.1.1", "prefix": "1.1.1.1/32", "port": 443}
RAW = json.dumps([TARGET])


def probe(country, asn, network, tags=None):
    return {"version": "0.20.0", "location": {
        "continent": "EU", "region": "Europe", "country": country, "state": None,
        "city": "Test city", "asn": asn, "network": network, "latitude": 0.0, "longitude": 0.0},
        "tags": ["eyeball-network"] if tags is None else tags, "resolvers": ["private"]}


PROBES = [probe("RU", 1, "First"), probe("RU", 1, "First"),
          probe("RU", 2, "Second"), probe("RU", 3, "SECOND"),
          probe("RU", 4, "DC", ["datacenter-network"]), probe("DE", 5, "Foreign", [])]


def fixture():
    rows = []
    for p in (PROBES[0], PROBES[2], PROBES[-1]):
        received = int(p["location"]["country"] == "DE")
        rtt = 12.5 if received else None
        rows.append({"probe": {**p["location"], "tags": list(p["tags"]),
                               "resolvers": list(p["resolvers"])},
                     "result": {"status": "finished", "resolvedAddress": TARGET["ip"],
                                "resolvedHostname": TARGET["ip"],
                                "stats": {"total": 1, "rcv": received, "drop": 1 - received,
                                          "loss": 100 * (1 - received),
                                          "min": rtt, "avg": rtt, "max": rtt},
                                "timings": [{"rtt": rtt}] if received else [],
                                "rawOutput": "never publish this"}})
    now = datetime.now(timezone.utc).isoformat()
    return {"id": "test-id", "target": TARGET["ip"], "type": "ping", "status": "finished",
            "createdAt": now, "updatedAt": now,
            "measurementOptions": {"protocol": "TCP", "port": 443, "packets": 1},
            "probesCount": 3, "results": rows}


class TestPublicGlobalping(unittest.TestCase):
    def test_select_distinct_networks(self):
        self.assertEqual(select_locations(PROBES), [
            {"country": "RU", "asn": 1, "limit": 1, "tags": ["eyeball-network"]},
            {"country": "RU", "asn": 2, "limit": 1, "tags": ["eyeball-network"]},
            {"country": "DE", "asn": 5, "limit": 1}])
        self.assertEqual(select_locations(PROBES[:2] + PROBES[-1:]), [])
        self.assertEqual(select_locations(PROBES[:-1]), [])
        self.assertEqual(len(select_locations(PROBES + [probe("RU", n, str(n))
                                                       for n in range(10, 20)])), 4)

    def run_fixture(self, response, inventory=PROBES, *, created_count=3):
        calls = []

        def transport(path, payload=None, **kwargs):
            calls.append((path, payload, kwargs))
            if path == "/probes":
                return inventory, None
            if path == "/measurements":
                return {"id": "test-id", "probesCount": created_count}, None
            return response, "etag"

        result = collect(RAW, "service", transport=transport, sleep=lambda _: None)
        self.assertFalse(result["attested"])
        self.assertFalse(result["eligible_for_signed_quorum"])
        self.assertEqual(result["routing_verdict"], "UNKNOWN")
        return result, calls

    def test_complete_is_only_observation(self):
        result, calls = self.run_fixture(fixture())
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual([r["outcome"] for r in result["observations"]],
                         ["NO_TCP_REPLY_OBSERVED", "NO_TCP_REPLY_OBSERVED", "TCP_REPLY_OBSERVED"])
        self.assertEqual(calls[1][1]["measurementOptions"],
                         {"protocol": "TCP", "port": 443, "packets": 1})
        self.assertEqual(len(calls), 3)
        self.assertNotIn("rawOutput", json.dumps(result))

    def test_unauthorized_never_calls_api(self):
        def forbidden(*args, **kwargs):
            self.fail("network call before target authorization")

        cases = [("", "service"), (RAW, "other"),
                 (json.dumps([{**TARGET, "port": 80}]), "service"),
                 (json.dumps([{**TARGET, "ip": "127.0.0.1", "prefix": "127.0.0.1/32"}]), "service"),
                 (json.dumps([{**TARGET, "ip": "::1", "prefix": "::1/128"}]), "service"),
                 (json.dumps([TARGET] * 7), "service"), (" " * 8193, "service")]
        for raw, ident in cases:
            with self.subTest(raw=raw[:80], ident=ident):
                result = collect(raw, ident, transport=forbidden)
                self.assertIn(result["status"], ("UNKNOWN", "SKIPPED"))
                self.assertEqual(result["routing_verdict"], "UNKNOWN")

    def test_empty_or_unapproved_inventory_is_skipped(self):
        def forbidden(*args, **kwargs):
            self.fail("network call without approved target")

        for raw, target_id in (("", "service"), ("[ ]", "service"), (RAW, "other")):
            with self.subTest(raw=raw, target_id=target_id):
                result = collect(raw, target_id, transport=forbidden)
                self.assertEqual(result["status"], "SKIPPED")
                self.assertEqual(result["routing_verdict"], "UNKNOWN")

    def test_transport_errors_and_time_budget(self):
        for error in (IncompleteRead(b""), TimeoutError(), HTTPError(
                "https://api.globalping.io", 422, "invalid", {}, None)):
            with self.subTest(error=error):
                def transport(*args, **kwargs):
                    raise error

                result = collect(RAW, "service", transport=transport)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["observations"], [])
                if isinstance(error, TimeoutError):
                    self.assertEqual(result["reason"], "TIME_BUDGET")

    def test_missing_probe_does_not_submit(self):
        result, calls = self.run_fixture(fixture(), PROBES[:1])
        self.assertEqual(result["status"], "SKIPPED")
        self.assertEqual(len(calls), 1)

    def test_bad_results_fail_closed(self):
        for change in ("target", "options", "country", "tag", "duplicate", "resolved", "stats", "count"):
            with self.subTest(change=change):
                data = fixture()
                row = data["results"][0]
                if change == "target":
                    data["target"] = "8.8.8.8"
                elif change == "options":
                    data["measurementOptions"]["port"] = 80
                elif change == "country":
                    row["probe"]["country"] = "US"
                elif change == "tag":
                    row["probe"]["tags"].append("datacenter-network")
                elif change == "duplicate":
                    data["results"][1] = row
                elif change == "resolved":
                    row["result"]["resolvedAddress"] = "8.8.8.8"
                elif change == "stats":
                    row["result"]["stats"]["total"] = 2
                elif change == "count":
                    data["probesCount"] = 4
                result, _ = self.run_fixture(data)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["observations"], [])

    def test_partial_and_failed_are_unknown(self):
        data = fixture()
        data["results"].pop()
        data["probesCount"] -= 1
        result, _ = self.run_fixture(data)
        self.assertEqual(result["status"], "UNKNOWN")
        data = fixture()
        data["results"][0]["result"] = {"status": "failed"}
        result, _ = self.run_fixture(data)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_rate_limit_no_retry(self):
        calls = []

        def transport(path, *args, **kwargs):
            calls.append(path)
            if path == "/probes":
                return PROBES, None
            raise HTTPError("https://api.globalping.io", 429, "limit", {}, None)

        result = collect(RAW, "service", transport=transport)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(calls, ["/probes", "/measurements"])

    def test_poll_limit(self):
        result, calls = self.run_fixture({"status": "in-progress"})
        self.assertEqual(result["reason"], "POLL_LIMIT")
        self.assertEqual(len(calls), 12)

    def test_create_count_budget(self):
        for count in (None, True, 0, 2, 4, 5):
            with self.subTest(count=count):
                result, calls = self.run_fixture(fixture(), created_count=count)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["reason"], "CREATE_PROBE_COUNT_MISMATCH")
                self.assertEqual(len(calls), 2)

    def test_freshness_and_incomplete_statistics(self):
        for change in ("stale", "future", "reversed", "naive", "missing", "loss", "timings", "rtt"):
            with self.subTest(change=change):
                data = fixture()
                now = datetime.now(timezone.utc)
                if change == "stale":
                    data["createdAt"] = (now - timedelta(minutes=5)).isoformat()
                elif change == "future":
                    data["updatedAt"] = (now + timedelta(minutes=5)).isoformat()
                elif change == "reversed":
                    data["updatedAt"] = (now - timedelta(seconds=30)).isoformat()
                elif change == "naive":
                    data["createdAt"] = now.replace(tzinfo=None).isoformat()
                elif change == "missing":
                    data.pop("updatedAt")
                elif change == "loss":
                    data["results"][0]["result"]["stats"]["loss"] = 0
                elif change == "timings":
                    data["results"][2]["result"]["timings"] = []
                elif change == "rtt":
                    data["results"][2]["result"]["stats"]["avg"] = -1
                result, _ = self.run_fixture(data)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["observations"], [])

    def test_normalize_wrong_id(self):
        with self.assertRaises(ValueError):
            normalize(fixture(), "wrong", TARGET, select_locations(PROBES),
                      started_at=datetime.now(timezone.utc))


class TestExtendedGlobalping(unittest.TestCase):
    def setUp(self):
        self.target = {**TARGET, "domain": "service.example.com"}
        self.raw = json.dumps([self.target])

    def service_response(self, payload, mid):
        data = fixture()
        data.update(id=mid, target=payload["target"], type=payload["type"],
                    measurementOptions=payload["measurementOptions"])
        for row in data["results"]:
            if payload["type"] == "http":
                row["result"] = {"status": "finished", "resolvedAddress": self.target["ip"],
                                 "statusCode": 403, "headers": {}, "truncated": False,
                                 "timings": {"tcp": 1, "tls": 2, "total": 5, "firstByte": 2},
                                 "tls": {"authorized": True, "protocol": "TLSv1.3",
                                         "subject": {"alt": "DNS:service.example.com"}},
                                 "rawBody": "discard"}
            else:
                qtype = payload["measurementOptions"]["query"]["type"]
                row["result"] = {"status": "finished", "statusCode": 0, "resolver": "private",
                                 "timings": {"total": 1}, "answers": [
                                     {"name": self.target["domain"] + ".", "type": qtype,
                                      "ttl": 60, "class": "IN",
                                      "value": self.target["ip"] if qtype == "A" else "2001:db8::1"}]}
        return data

    def run_extended(self, mutate=None, *, approval=None):
        posts, responses = [], {}

        def transport(path, payload=None, **kwargs):
            if path == "/probes":
                return PROBES, None
            if path == "/measurements":
                posts.append(payload)
                mid = "measurement-" + str(len(posts))
                data = fixture() if payload["type"] == "ping" else self.service_response(payload, mid)
                data["id"] = mid
                if mutate:
                    mutate(payload, data)
                responses[mid] = data
                return {"id": mid, "probesCount": 3}, None
            return responses[path.rsplit("/", 1)[1]], None

        result = collect_extended(self.raw, self.raw if approval is None else approval,
                                  "service", transport=transport, sleep=lambda _: None)
        return result, posts

    def test_layered_observations_never_routing(self):
        result, posts = self.run_extended()
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["routing_verdict"], "UNKNOWN")
        self.assertFalse(result["attested"])
        self.assertEqual(result["tests_requested"], 12)
        self.assertEqual(len(posts), 4)
        self.assertEqual(posts[1]["target"], self.target["ip"])
        self.assertEqual(posts[1]["measurementOptions"]["request"]["host"], self.target["domain"])
        self.assertEqual([x["scope"] for x in result["service_measurements"]],
                         ["EXACT_IP", "DOMAIN_LEVEL", "DOMAIN_LEVEL"])
        self.assertEqual(result["service_measurements"][0]["observations"][0]["http_status"], 403)
        self.assertTrue(result["service_measurements"][1]["observations"][0]["approved_ipv4_present"])
        self.assertEqual(result["ipv6_transport"], "NOT_TESTED")
        self.assertNotIn("rawBody", json.dumps(result))
        self.assertNotIn("resolver", json.dumps(result))

    def test_separate_approval_and_missing_hostname(self):
        for approval in ("[]", json.dumps([{**self.target, "domain": "other.example.com"}]), RAW):
            result, posts = self.run_extended(approval=approval)
            self.assertEqual(result["status"], "SKIPPED")
            self.assertEqual(posts, [])

    def test_mismatch_and_unsupported_options(self):
        for case in ("ip", "host", "redirect_option", "partial"):
            def mutate(payload, data):
                if payload["type"] != "http":
                    return
                if case == "ip":
                    data["results"][0]["result"]["resolvedAddress"] = "8.8.8.8"
                elif case == "host":
                    data["measurementOptions"] = {"request": {"host": "wrong.example.com"}}
                elif case == "redirect_option":
                    data["measurementOptions"] = {**data["measurementOptions"], "followRedirects": True}
                else:
                    data["results"].pop()
                    data["probesCount"] -= 1

            result, _ = self.run_extended(mutate)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["routing_verdict"], "UNKNOWN")

    def test_redirect_and_certificate_error_are_distinct(self):
        def mutate(payload, data):
            if payload["type"] == "http":
                row = data["results"][0]["result"]
                row.update(statusCode=302, headers={"location": "http://127.0.0.1/"})
                data["results"][1]["result"]["tls"]["subject"]["alt"] = "DNS:wrong.example.com"

        result, posts = self.run_extended(mutate)
        observations = result["service_measurements"][0]["observations"]
        self.assertEqual(observations[0]["outcome"], "HTTP_REDIRECT_OBSERVED")
        self.assertEqual(observations[1]["outcome"], "CERTIFICATE_ERROR")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertNotIn("127.0.0.1", json.dumps(result))
        self.assertEqual(len(posts), 4)

    def test_dns_failure_and_tls_failure_are_not_ip_verdicts(self):
        def mutate(payload, data):
            if payload["type"] == "http":
                data["results"][0]["result"] = {"status": "failed", "failureSource": "target",
                                                "timings": {"tcp": 1, "tls": None, "total": 2}}
            elif payload["measurementOptions"].get("query") == {"type": "A"}:
                data["results"][0]["result"].update(statusCode=3, answers=[])

        result, _ = self.run_extended(mutate)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["service_measurements"][0]["observations"][0]["outcome"],
                         "TLS_FAILURE_OR_TIMEOUT")
        self.assertEqual(result["service_measurements"][1]["observations"][0]["outcome"], "DNS_FAILURE")
        self.assertEqual(result["routing_verdict"], "UNKNOWN")

    def test_extended_rate_limit_stops_all_submissions(self):
        posts = []

        def transport(path, payload=None, **kwargs):
            if path == "/probes":
                return PROBES, None
            if path == "/measurements":
                posts.append(payload)
                if len(posts) > 1:
                    raise HTTPError("https://api.globalping.io", 429, "rate limit", {}, None)
                return {"id": "test-id", "probesCount": 3}, None
            return fixture(), None

        result = collect_extended(self.raw, self.raw, "service", transport=transport, sleep=lambda _: None)
        self.assertEqual(len(posts), 2)
        self.assertEqual(result["tests_requested"], 6)
        self.assertEqual(result["reason"], "RATE_LIMIT")
        self.assertEqual(result["status"], "UNKNOWN")



    def test_api_omits_defaults(self):
        def mutate(payload, data):
            if payload["type"] == "http":
                data["measurementOptions"] = {"port": 443, "request": {"host": self.target["domain"]}}
            elif payload["measurementOptions"].get("query") == {"type": "A"}:
                data.pop("measurementOptions")

        result, _ = self.run_extended(mutate)
        self.assertEqual(result["status"], "OBSERVED")

    def test_dns_divergence_is_unknown(self):
        def mutate(payload, data):
            if payload["measurementOptions"].get("query") == {"type": "A"}:
                data["results"][0]["result"]["answers"][0]["value"] = "8.8.8.8"

        result, _ = self.run_extended(mutate)
        self.assertEqual(result["reason"], "DNS_IP_DIVERGENCE")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["service_measurements"][1]["observations"][0]["approved_ipv4_present"])

    def test_timeout_and_internal_probe_failure(self):
        def mutate(payload, data):
            if payload["type"] == "http":
                data["results"][0]["result"] = {"status": "failed", "failureSource": "target",
                                                "timings": {"total": 5000}}
                data["results"][1]["result"] = {"status": "failed", "failureSource": "internal"}

        result, _ = self.run_extended(mutate)
        rows = result["service_measurements"][0]["observations"]
        self.assertEqual(rows[0]["outcome"], "TIMEOUT_SUSPECTED")
        self.assertEqual(rows[1]["outcome"], "API_PROBE_ERROR")
        self.assertEqual(result["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
