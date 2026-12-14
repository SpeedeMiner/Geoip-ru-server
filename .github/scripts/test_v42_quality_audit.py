#!/usr/bin/env python3
"""Pinned-fixture regression tests for v42 quality control automation."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import tempfile
import unittest
import urllib.error
from datetime import date
from pathlib import Path

from v42_asn_audit import (
    BoundedHttpClient,
    discover_candidate_asns,
    monitor_existing_asns,
)
from v42_dns_bgp_audit import (
    DEFAULT_DOMAINS_PATH,
    IntervalIndex,
    doh_resolve,
    read_control_domains,
    run_dns_bgp_audit,
)
from v42_review_schedule import DATA_DIR, audit_review_dates


def _mock_fetcher(responses: dict[str, dict | Exception]):
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, val in responses.items():
            if needle in url:
                if isinstance(val, Exception):
                    raise val
                return json.dumps(val).encode("utf-8")
        raise urllib.error.URLError(f"Unmocked URL: {url}")

    return fetch


class ReviewScheduleTests(unittest.TestCase):
    def test_real_repo_review_schedule_is_deterministic_and_non_mutating(self):
        r1 = audit_review_dates(DATA_DIR, as_of=date(2026, 12, 8))
        r2 = audit_review_dates(DATA_DIR, as_of=date(2026, 12, 8))
        self.assertEqual(r1, r2)
        self.assertEqual(r1["status"], "ADVISORY")
        self.assertEqual(r1["reviewed_operator_prefixes"]["cap"], 121)
        legacy_items = [i for i in r1["actionable_items"] if i["file"] == "v41-legacy-retention.tsv"]
        self.assertEqual(len(legacy_items), 6)
        self.assertTrue(all(i["status"] == "DUE_SOON" and i["advisory_only"] for i in legacy_items))

    def test_overdue_detection_and_yandex_turkey_future_date(self):
        r_feb = audit_review_dates(DATA_DIR, as_of=date(2027, 2, 16))
        self.assertEqual(r_feb["status"], "REVIEW_DUE")
        turkey = [i for i in r_feb["actionable_items"] if i["file"] == "v41-static-overrides.tsv"]
        self.assertEqual(len(turkey), 2)
        self.assertTrue(all(i["status"] == "OVERDUE" for i in turkey))


class AsnMonitoringAndDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.company_reg = {
            65001: {"group": "TestCorp", "entity": "Test Corp LLC (ORG-TC1-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
            65002: {"group": "TestCorp2", "entity": "Test Corp 2", "evidence": "https://rdap.db.ripe.net/autnum/65002"},
        }
        self.company_pol = {
            65001: {"class": "CORE_CORPORATE", "group": "TestCorp", "note": "core"},
            65002: {"class": "SHARED_INFRA", "group": "TestCorp2", "note": "shared"},
        }
        self.overlay = {
            59692: {"asn": "AS59692", "service": "DDoS-Guard", "country": "AE"},
        }

    def test_monitoring_detects_owner_country_disappearance_spike_guard_and_hard_overlap(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "as-overview/data.json?resource=AS65001": {"data": {"holder": "New Hosting ISP LLC", "country": "RU", "announced": False}},
                "announced-prefixes/data.json?resource=AS65001": {"data": {"prefixes": []}},
                "as-overview/data.json?resource=AS65002": {"data": {"holder": "Test Corp 2", "country": "RU", "announced": True}},
                "announced-prefixes/data.json?resource=AS65002": {"data": {"prefixes": [{"prefix": f"198.51.{i}.0/24"} for i in range(30)]}},
                "as-overview/data.json?resource=AS59692": {"data": {"holder": "DDoS-Guard", "country": "KZ", "announced": True}},
                "announced-prefixes/data.json?resource=AS59692": {"data": {"prefixes": [{"prefix": "186.2.163.0/24"}]}},
            }),
        )
        prev = {
            "monitored_asns": [
                {"asn": 65001, "snapshot": {"holder": "Old Corp", "country": "RU", "ipv4_prefixes": ["192.0.2.0/24"], "ipv6_prefixes": []}},
                {"asn": 65002, "snapshot": {"holder": "Test Corp 2", "country": "RU", "ipv4_prefixes": ["198.51.0.0/24"], "ipv6_prefixes": []}},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            hard = Path(tmp) / "hard.txt"
            hard.write_text("186.2.163.0/24\n", encoding="utf-8")
            report = monitor_existing_asns(
                company_registry=self.company_reg,
                company_policy=self.company_pol,
                overlay_registry=self.overlay,
                global_guard_asns=frozenset({714, 65002}),
                client=client,
                previous_report=prev,
                hard_exclusions_path=hard,
            )
        by_asn = {item["asn"]: item for item in report["monitored_asns"]}
        f65001 = {f["type"] for f in by_asn[65001]["findings"]}
        self.assertIn("BGP_ANNOUNCEMENTS_DISAPPEARED", f65001)
        self.assertIn("OWNER_CHANGED", f65001)
        self.assertIn("POSSIBLE_MIXED_HOSTING", f65001)

        f65002 = {f["type"] for f in by_asn[65002]["findings"]}
        self.assertIn("GLOBAL_GUARD_OVERLAP", f65002)
        self.assertIn("ANOMALOUS_ROUTE_SPIKE", f65002)

        f59692 = {f["type"] for f in by_asn[59692]["findings"]}
        self.assertIn("COUNTRY_CHANGED_SIGNAL", f59692)
        self.assertIn("HARD_EXCLUSION_OVERLAP", f59692)

    def test_monitoring_detects_new_prefixes_and_moas_on_as59692(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "as-overview/data.json?resource=AS59692": {"data": {"holder": "DDoS-Guard", "country": "AE", "announced": True}},
                "announced-prefixes/data.json?resource=AS59692": {
                    "data": {"prefixes": [{"prefix": "186.2.163.0/24"}, {"prefix": "198.51.100.0/24"}]}
                },
                "prefix-overview/data.json?resource=198.51.100.0%2F24": {
                    "data": {"asns": [{"asn": 59692}, {"asn": 64500}]}
                },
            }),
        )
        prev = {
            "monitored_asns": [
                {"asn": 59692, "snapshot": {"holder": "DDoS-Guard", "country": "AE", "ipv4_prefixes": ["186.2.163.0/24"], "ipv6_prefixes": []}},
            ]
        }
        report = monitor_existing_asns(
            company_registry={},
            company_policy={},
            overlay_registry={59692: {"asn": "AS59692", "service": "DDoS-Guard", "country": "AE", "excluded_prefixes": "-"}},
            global_guard_asns=frozenset({714}),
            client=client,
            previous_report=prev,
        )
        self.assertEqual(report["baseline_status"], "FOUND")
        findings = {f["type"]: f for f in report["monitored_asns"][0]["findings"]}
        self.assertIn("NEW_PREFIXES_DETECTED", findings)
        self.assertEqual(findings["NEW_PREFIXES_DETECTED"]["signal_kind"], "CONFIRMED_CHANGE")
        self.assertIn("MOAS_OR_ORIGIN_CHANGE", findings)

    def test_discovery_rotates_cursor_across_runs(self):
        reg = {
            65001: {"group": "G1", "entity": "Org1 (ORG-A1-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
            65002: {"group": "G2", "entity": "Org2 (ORG-B2-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65002"},
            65003: {"group": "G3", "entity": "Org3 (ORG-C3-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65003"},
        }
        seen_queries: list[str] = []

        def fetch(url: str, _timeout: float) -> bytes:
            seen_queries.append(url)
            return json.dumps({"objects": {"object": []}}).encode("utf-8")

        client = BoundedHttpClient(min_interval=0.0, max_retries=0, fetcher=fetch)
        d1 = discover_candidate_asns(company_registry=reg, overlay_registry={}, global_guard_asns=frozenset({714}), client=client, max_queries=2)
        self.assertEqual((d1["start_cursor"], d1["next_cursor"], d1["baseline_status"]), (0, 2, "MISSING_OR_EXPIRED"))
        d2 = discover_candidate_asns(company_registry=reg, overlay_registry={}, global_guard_asns=frozenset({714}), client=client, previous_report={"discovery": d1}, max_queries=2)
        self.assertEqual((d2["start_cursor"], d2["next_cursor"], d2["baseline_status"]), (2, 1, "FOUND"))
        self.assertTrue(any("ORG-C3-RIPE" in u for u in seen_queries[2:]))

    def test_discovery_resolves_group_handles_via_whois_when_no_inline_handles(self):
        reg = {
            65001: {"group": "GroupAlpha", "entity": "Alpha LLC", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
            65002: {"group": "GroupBeta", "entity": "Beta LLC", "evidence": "https://rdap.db.ripe.net/autnum/65002"},
        }
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "whois/data.json?resource=AS65001": {
                    "data": {"records": [[{"key": "org", "value": "ORG-ALPHA-RIPE"}, {"key": "mnt-by", "value": "ALPHA-MNT"}]]}
                },
                "query-string=ORG-ALPHA-RIPE": {
                    "objects": {"object": [{"primary-key": {"attribute": [{"value": "AS65200"}]}, "attributes": {"attribute": []}}]}
                },
                "query-string=ALPHA-MNT": {"objects": {"object": []}},
                "as-overview/data.json?resource=AS65200": {"data": {"holder": "Alpha Sub LLC", "country": "RU", "announced": True}},
                "announced-prefixes/data.json?resource=AS65200": {"data": {"prefixes": [{"prefix": "203.0.113.0/24"}]}},
            }),
        )
        d1 = discover_candidate_asns(company_registry=reg, overlay_registry={}, global_guard_asns=frozenset({714}), client=client, max_queries=2)
        self.assertEqual((d1["total_handles"], d1["start_cursor"], d1["next_cursor"]), (2, 0, 1))
        self.assertEqual(d1["candidates_total"], 1)
        self.assertEqual(d1["candidates"][0]["asn"], 65200)

    def test_whois_rotates_members_across_persisted_group_cycles(self):
        from v42_state_sync import merge_research_states

        registry = {asn: {"group": "A", "entity": "Example", "evidence": ""} for asn in (65002, 65001)}
        replies = {}
        for i in (1, 2):
            org = f"ORG-A{i}-RIPE"
            replies[f"resource=AS6500{i}"] = {"data": {"records": [[{"key": "org", "value": org}]]}}
            key = {"attribute": [{"value": f"AS6520{i}"}]}
            replies[f"query-string={org}"] = {"objects": {"object": [{"primary-key": key}]}}
        requests = []
        respond = _mock_fetcher(replies)

        def fetch(url, timeout):
            requests.append(url)
            return respond(url, timeout)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "research.json"
            previous = {"discovery_cursor": 0, "candidates": {}}
            path.write_text(json.dumps(previous))
            for _ in range(2):
                requests.clear()
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=2, max_research=0, research_state_path=path,
                )
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(len(requests), 2)  # One WHOIS and one inverse lookup.
                previous = merge_research_states(json.loads(path.read_text()), previous)
                path.write_text(json.dumps(previous))
            self.assertEqual(set(previous["candidates"]), {"65201", "65202"})

    def test_whois_wrap_inside_slice_uses_next_member_without_extra_queries(self):
        registry = {asn: {"group": group, "entity": "Example", "evidence": ""}
                    for asn, group in [(65001, "A"), (65002, "A"), (65003, "B"), (65004, "C")]}
        visits = []

        def fetch(url, timeout):
            visits.append(int(url.split("resource=AS")[1]))
            return b'{"data":{"records":[]}}'

        previous = None
        for _ in range(3):
            report = discover_candidate_asns(
                company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                max_queries=4, max_research=0, previous_report=previous,
            )
            previous = {"discovery": report}
        self.assertEqual(visits, [65001, 65003, 65004, 65002, 65001, 65003])

    def test_whois_full_roster_before_revisiting_any_seed(self):
        registry = {
            asn: {"group": group, "entity": group, "evidence": ""}
            for asn, group in [(65001, "A"), (65002, "A"), (65003, "A"),
                               (65004, "B"), (65005, "C")]
        }
        visits = []

        def fetch(url, timeout):
            visits.append(int(url.split("resource=AS")[1]))
            return b'{"data":{"records":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "research.json"
            for _ in range(3):
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=4, max_research=0, research_state_path=path,
                )
                self.assertEqual(report["whois_seed_count"], 5)
            self.assertEqual(visits, [65001, 65004, 65005, 65002, 65003, 65001])

    def test_mixed_inline_does_not_drop_other_groups_pending_whois(self):
        registry = {
            asn: {"group": group, "entity": group, "evidence": ""}
            for asn, group in [(65001, "A"), (65002, "B")]
        }
        inverse = []

        def fetch(url, timeout):
            if "resource=AS" in url:
                if url.endswith("65001"):
                    return b'{"data":{"records":[[{"key":"mnt-by","value":"A-MNT"},{"key":"org","value":"ORG-A-RIPE"}]]}}'
                return b'{"data":{"records":[]}}'
            inverse.append(url.split("query-string=")[1])
            return b'{"objects":{"object":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "research.json"
            def run():
                return discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=1, max_research=0, research_state_path=path,
                )

            first = run()
            self.assertEqual(first["deferred_handles"], 1)
            self.assertIsNotNone(first["oldest_pending_at"])
            registry[65002]["entity"] = "B (ORG-B-RIPE)"
            second = run()
            self.assertIn("ORG-A-RIPE", inverse)
            self.assertEqual(second["whois_seed_count"], 1)
            self.assertEqual(json.loads(path.read_text())["handle_states"]["ORG-A-RIPE"]["status"], "completed")
            for _ in range(3):
                run()
            self.assertIn("ORG-B-RIPE", inverse)

    def test_whois_interrupted_inverse_lookup_does_not_rotate_member(self):
        from v42_asn_audit import AuditBudgetExpired

        registry = {asn: {"group": "A", "entity": "Example", "evidence": ""} for asn in (65001, 65002)}
        visits = []

        def fetch(url, timeout):
            if "resource=AS" in url:
                visits.append(int(url.split("resource=AS")[1]))
                return b'{"data":{"records":[[{"key":"org","value":"ORG-A1-RIPE"}]]}}'
            if len(visits) == 1:
                raise AuditBudgetExpired
            return b'{"objects":{"object":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            for status in ("PARTIAL_BUDGET", "PASS", "PASS"):
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=2, max_research=0, research_state_path=Path(tmp) / "research.json",
                )
                self.assertEqual(report["status"], status)
        self.assertEqual(visits, [65001, 65001, 65002])

    def test_whois_overflow_survives_group_rotation_and_stale_state_merge(self):
        from v42_state_sync import merge_research_states

        registry = {asn: {"group": group, "entity": group, "evidence": ""}
                    for asn, group in [(65001, "A"), (65002, "B")]}
        visits = []

        def fetch(url, timeout):
            if "resource=AS" in url:
                group = "A" if url.endswith("65001") else "B"
                fields = [{"key": "mnt-by", "value": group + m} for m in ("1-MNT", "2-MNT")]
                fields.append({"key": "org", "value": f"ORG-{group}-RIPE"})
                return json.dumps({"data": {"records": [fields]}}).encode()
            handle = url.split("query-string=")[1]
            visits.append(handle)
            if handle == "ORG-A-RIPE":
                return b'{"objects":{"object":[{"primary-key":{"attribute":[{"value":"AS65201"}]}}]}}'
            return b'{"objects":{"object":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "research.json"
            for i in range(3):
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=2, max_research=0, research_state_path=path,
                )
                self.assertEqual(report["queried_handles"], 2)
                state = json.loads(path.read_text())
                if i == 0:
                    self.assertEqual(report["deferred_handles"], 1)
                    stale = state
                elif i == 1:
                    self.assertEqual(state["candidates"]["65201"]["presumed_group"], "A")
                    merged = merge_research_states(state, stale)
                    self.assertEqual(merged["handle_states"]["ORG-A-RIPE"]["status"], "completed")
                    path.write_text(json.dumps(merged))
            self.assertEqual(len(set(visits)), 6)

    def test_whois_new_work_shares_budget_with_backlog(self):
        from v42_asn_audit import _whois_inverse_queue

        pending = {
            h: {"groups": ["A"], "status": "deferred", "updated_at": when}
            for h, when in [("A-MNT", "2026-12-02"), ("B-MNT", "2026-12-01")]
        }
        history = {**pending, "C-MNT": {"status": "permanently_skipped"}}
        resolved = {h: {"B"} for h in ("B-MNT", "C-MNT", "ORG-X", "ORG-Y")}
        resolved.update({"A-MNT": {"A"}, "B-MNT": {"A", "B"}})
        queue = _whois_inverse_queue(resolved, pending, history, max_queries=2)
        self.assertEqual([h for h, _, _ in queue], ["ORG-X", "B-MNT", "A-MNT", "ORG-Y"])
        self.assertEqual(queue[1][1], {"A", "B"})

    def test_whois_failure_cannot_monopolize_single_inverse_slot(self):
        visits = []

        def fetch(url, timeout):
            if "resource=AS" in url:
                return b'{"data":{"records":[[{"key":"mnt-by","value":"A-MNT"},{"key":"org","value":"ORG-X"}]]}}'
            handle = url.split("query-string=")[1]
            visits.append(handle)
            if handle == "A-MNT":
                raise urllib.error.URLError("offline")
            return b'{"objects":{"object":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            for _ in range(4):
                report = discover_candidate_asns(
                    company_registry={65001: {"group": "A", "entity": "A", "evidence": ""}},
                    overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=1, max_research=0, research_state_path=Path(tmp) / "research.json",
                )
                self.assertEqual(report["queried_handles"], 1)
            self.assertEqual(visits, ["A-MNT", "ORG-X", "A-MNT", "ORG-X"])

    def test_legacy_whois_retry_waits_for_confirmation_after_outage(self):
        from v42_state_sync import merge_research_states

        registry = {65001: {"group": "A", "entity": "A", "evidence": ""}}
        legacy = {"handle": "ORG-A1-RIPE", "groups": ["A"], "attempts": 2, "version": 3, "status": "retry"}
        stale = {"candidates": {}, "handle_states": {legacy["handle"]: legacy}, "retry_handles": [legacy]}
        replies = iter([TimeoutError(), [], [{"key": "org", "value": legacy["handle"]}]])
        inverse = []

        def fetch(url, timeout):
            if "resource=AS" in url:
                result = next(replies)
                if isinstance(result, Exception):
                    raise result
                return json.dumps({"data": {"records": [result]}}).encode()
            inverse.append(url.split("query-string=")[1])
            return b'{"objects":{"object":[]}}'

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text(json.dumps(stale))
            for expected in (0, 0, 1):
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    research_state_path=path, max_queries=2, max_research=0,
                )
                self.assertEqual(report["queried_handles"], expected)
                saved = json.loads(path.read_text())
                if not expected:
                    self.assertEqual([item["attempts"] for item in saved["retry_handles"]], [2])
                    self.assertEqual(report["awaiting_whois_confirmation"], 1)
                path.write_text(json.dumps(merge_research_states(stale, saved)))
            self.assertEqual(inverse, [legacy["handle"]])
            self.assertEqual(json.loads(path.read_text())["retry_handles"], [])

    def test_legacy_retry_only_retires_after_checking_both_group_members(self):
        registry = {asn: {"group": "A", "entity": "A", "evidence": ""} for asn in (65001, 65002)}
        legacy = {"handle": "ORG-OLD", "groups": ["A"]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text(json.dumps({"candidates": {}, "retry_handles": [legacy]}))
            for expected in ("retry", "superseded"):
                fetch = _mock_fetcher({
                    "resource=AS": {"data": {"records": [[{"key": "org", "value": "ORG-NEW"}]]}},
                    "query-string=ORG-NEW": {"objects": {"object": []}},
                })
                report = discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    research_state_path=path, max_queries=2, max_research=0,
                )
                self.assertEqual(report["queried_handles"], 1)
                self.assertEqual(json.loads(path.read_text())["handle_states"]["ORG-OLD"]["status"], expected)

    def test_whois_pending_requires_current_seed_and_group(self):
        for change in ("remove", "replace", "move", "withdraw", "offline", "shared", "empty", "inline"):
            with self.subTest(change=change):
                self._check_whois_change(change)

    def _check_whois_change(self, change):
        from v42_state_sync import merge_research_states

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "research.json"
            visits = []
            registry = {65001: {"group": "A", "entity": "Example", "evidence": ""}}
            if change == "shared":
                registry[65002] = {**registry[65001], "group": "B"}

            def fetch(url, timeout):
                if "resource=AS" in url:
                    if path.exists():
                        if change == "empty":
                            return b'{"data":{"records":[]}}'
                        if change == "offline":
                            raise urllib.error.URLError("temporary")
                        if change != "shared":
                            return b'{"data":{"records":[[{"key":"org","value":"ORG-NEW"}]]}}'
                    records = [{"key": "mnt-by", "value": f"A{i}-MNT"} for i in range(4)]
                    records.append({"key": "org", "value": "ORG-OLD"})
                    return json.dumps({"data": {"records": [records]}}).encode()
                visits.append(url.split("query-string=")[1])
                return b'{"objects":{"object":[]}}'

            def run():
                return discover_candidate_asns(
                    company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                    client=BoundedHttpClient(min_interval=0, max_retries=0, fetcher=fetch),
                    max_queries=4, max_research=0, research_state_path=path,
                )

            self.assertEqual(run()["deferred_handles"], 1)
            stale = json.loads(path.read_text())
            if change in {"remove", "shared"}:
                del registry[65001]
            elif change == "replace":
                registry[65003] = registry.pop(65001)
            elif change == "inline":
                registry[65001]["entity"] = "Org (ORG-NEW-RIPE)"
            elif change == "move":
                registry[65003] = dict(registry[65001])
                registry[65001]["group"] = "C"
            visits.clear()
            self.assertEqual(run()["deferred_handles"], int(change == "shared"))
            merged = merge_research_states(stale, json.loads(path.read_text()))
            entry = merged["handle_states"]["ORG-OLD"]
            if change in {"offline", "shared", "empty"}:
                self.assertIn("ORG-OLD", visits)
                self.assertEqual(entry["groups"], ["B" if change == "shared" else "A"])
            else:
                self.assertNotIn("ORG-OLD", visits)
                self.assertEqual(entry["status"], "superseded")
                self.assertFalse(merged["retry_handles"])

    def test_discovery_finds_candidate_deduplicates_and_skips_guard(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "search.json": {
                    "objects": {
                        "object": [
                            {"primary-key": {"attribute": [{"value": "AS65001"}]}, "attributes": {"attribute": []}},
                            {"primary-key": {"attribute": [{"value": "AS714"}]}, "attributes": {"attribute": []}},
                            {"primary-key": {"attribute": [{"value": "AS65100"}]}, "attributes": {"attribute": [{"name": "as-name", "value": "TEST-NEW-AS"}]}},
                        ]
                    }
                },
                "as-overview/data.json?resource=AS65100": {"data": {"holder": "Test Subsidiary LLC", "country": "RU", "announced": True}},
                "announced-prefixes/data.json?resource=AS65100": {"data": {"prefixes": [{"prefix": "203.0.113.0/24"}]}},
            }),
        )
        d1 = discover_candidate_asns(
            company_registry=self.company_reg,
            overlay_registry=self.overlay,
            global_guard_asns=frozenset({714}),
            client=client,
        )
        self.assertEqual(d1["candidates_total"], 1)
        cand = d1["candidates"][0]
        self.assertEqual(cand["asn"], 65100)
        self.assertEqual(cand["dedup_status"], "NEW")
        self.assertTrue(cand["manual_review_required"])
        self.assertEqual(cand["potential_coverage_gain"], 256)

        d2 = discover_candidate_asns(
            company_registry=self.company_reg,
            overlay_registry=self.overlay,
            global_guard_asns=frozenset({714}),
            client=client,
            previous_report={"discovery": d1},
        )
        self.assertEqual(d2["new_or_changed"], 0)
        self.assertEqual(d2["candidates"][0]["dedup_status"], "UNCHANGED")

    def test_api_unavailability_never_reports_pass(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({"stat.ripe.net": TimeoutError("timed out"), "rest.db.ripe.net": TimeoutError("timed out")}),
        )
        mon = monitor_existing_asns(
            company_registry=self.company_reg,
            company_policy=self.company_pol,
            overlay_registry=self.overlay,
            global_guard_asns=frozenset({714}),
            client=client,
        )
        self.assertEqual(mon["status"], "SOURCE_UNAVAILABLE")
        disc = discover_candidate_asns(
            company_registry=self.company_reg,
            overlay_registry=self.overlay,
            global_guard_asns=frozenset({714}),
            client=client,
        )
        self.assertEqual(disc["status"], "SOURCE_UNAVAILABLE")


class DnsBgpAuditTests(unittest.TestCase):
    def test_control_domains_file_valid_and_covers_categories(self):
        rows = read_control_domains(DEFAULT_DOMAINS_PATH)
        cats = {r["category"] for r in rows}
        for required in ("bank", "gov", "marketplace", "retail", "cloud", "ru_cdn", "anti_ddos", "video", "logistics", "auth", "api", "static", "foreign_control", "global_cdn_cloud", "telegram_policy"):
            self.assertIn(required, cats)

    def test_metrics_and_telegram_policy_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            dom_path = Path(tmp) / "domains.tsv"
            dom_path.write_text(
                "domain\tcategory\texpected_policy\tnotes\n"
                "sberbank.ru\tbank\tDIRECT_REQUIRED\tbank\n"
                "missed.ru\tcloud\tDIRECT_REQUIRED\tmissed\n"
                "github.com\tforeign_control\tPROXY_REQUIRED\tforeign\n"
                "leak.com\tglobal_cdn_cloud\tPROXY_REQUIRED\tfp\n"
                "telegram.org\ttelegram_policy\tDOMAIN_POLICY\ttelegram\n",
                encoding="utf-8",
            )
            ru_index = IntervalIndex([
                ipaddress.ip_network("185.157.96.0/24"),
                ipaddress.ip_network("198.51.100.0/24"),
                ipaddress.ip_network("2001:db8:1::/48"),
            ])
            dns_map = {
                "sberbank.ru": {"A": ["185.157.96.1"], "AAAA": ["2001:db8:1::1"], "CNAME": [], "errors": []},
                "missed.ru": {"A": ["203.0.113.5"], "AAAA": [], "CNAME": [], "errors": []},
                "github.com": {"A": ["140.82.121.4"], "AAAA": ["2606:50c0::1"], "CNAME": [], "errors": []},
                "leak.com": {"A": ["198.51.100.9"], "AAAA": [], "CNAME": [], "errors": []},
                "telegram.org": {"A": ["149.154.167.99"], "AAAA": ["2001:67c:4e8::1"], "CNAME": [], "errors": []},
            }
            report = run_dns_bgp_audit(
                domains_path=dom_path,
                ru_index=ru_index,
                resolver=lambda d: dns_map[d],
                asn_lookup=lambda _ip: {"prefix": "0.0.0.0/0", "asns": ["AS65001"]},
            )
            v4 = report["metrics"]["ipv4"]
            v6 = report["metrics"]["ipv6"]
            # Telegram is POLICY_SKIPPED, not FN!
            self.assertEqual((v4["TP"], v4["TN"], v4["FP"], v4["FN"]), (1, 1, 1, 1))
            self.assertEqual(v4["recall"], 0.5)
            self.assertEqual(v4["precision"], 0.5)
            self.assertEqual((v6["TP"], v6["TN"], v6["FP"], v6["FN"], v6["UNKNOWN"]), (1, 1, 0, 0, 2))
            self.assertEqual(v6["recall"], 1.0)
            self.assertEqual(report["baseline_status"], "MISSING_OR_EXPIRED")

    def test_doh_statuses_distinguish_no_aaaa_nxdomain_servfail(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "name=ok.ru&type=A": {"Status": 0, "Answer": [{"type": 1, "data": "185.157.96.1"}]},
                "name=ok.ru&type=AAAA": {"Status": 0, "Answer": []},
                "name=nx.ru&type=A": {"Status": 3},
                "name=nx.ru&type=AAAA": {"Status": 3},
                "name=sf.ru&type=A": {"Status": 2},
                "name=sf.ru&type=AAAA": {"Status": 2},
            }),
        )
        r_ok = doh_resolve(client, "ok.ru")
        self.assertEqual(r_ok["statuses"], {"A": "OK", "AAAA": "NO_AAAA"})
        r_nx = doh_resolve(client, "nx.ru")
        self.assertEqual(r_nx["statuses"], {"A": "NXDOMAIN", "AAAA": "NXDOMAIN"})
        r_sf = doh_resolve(client, "sf.ru")
        self.assertEqual(r_sf["statuses"], {"A": "SERVFAIL", "AAAA": "SERVFAIL"})
        self.assertEqual(len(r_sf["errors"]), 2)

    def test_production_registries_unmodified_by_audits(self):
        tracked = [
            DATA_DIR / "geoip_RU_company_asns.tsv",
            DATA_DIR / "geoip_RU_company_asn_policy.tsv",
            DATA_DIR / "v42-verified-service-overlay.tsv",
        ]
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked}
        audit_review_dates(DATA_DIR, as_of=date(2026, 12, 8))
        after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked}
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
