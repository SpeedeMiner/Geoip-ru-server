#!/usr/bin/env python3
"""Stage C regression tests: automated review schedule, legacy retention, and Yandex Turkey."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from test_v41_reviewed_unreachable import KIND, NOW, host_proof, observation, prefix_proof
from test_v42_rf_evidence_inbox import fixtures as rf_fixtures, SNAPSHOT as RF_SNAPSHOT
from v42_asn_audit import BoundedHttpClient
from v42_asn_research import IntervalSet, SourceUnavailableError
from v42_review_schedule import (
    DATE_SPECS,
    REGISTRY_POLICIES,
    audit_review_dates,
    investigate_static_override_entry,
    investigate_reachable_cdn_entry,
    investigate_reviewed_unreachable_entry,
    _build_proposed_action_item,
    load_review_state,
    main as review_main,
)

REPO_DATA = Path(__file__).resolve().parent.parent / "data"


def _mock_client(responses: dict[str, dict | Exception]) -> BoundedHttpClient:
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, payload in responses.items():
            if needle in url:
                if isinstance(payload, Exception):
                    raise payload
                return json.dumps(payload).encode("utf-8")
        return json.dumps({"data": {}}).encode("utf-8")

    return BoundedHttpClient(min_interval=0.0, max_retries=0, fetcher=fetch)


SNAPSHOT = {"release_sha": "a" * 40, "manifest_sha256": "b" * 64}


def cdn_probe(now=NOW, ip="8.8.8.8"):
    return {**observation(ip, now=now), **SNAPSHOT, "provider": "RU-CDN",
            "schema": "v42-cdn-review-v1", "outcome": "SERVICE_REACHABLE",
            "provider_evidence": "https://example.test/provider", "provider_issuer": "provider-authority",
            "provider_sha256": "a" * 64, "provider_ip": ip, "domain": "cdn.example.test",
            "reachable": True, "dns_answers": [ip], "dns_matches_target": True,
            "tcp": "TCP_OK", "tls": "TLS_OK", "http": "HTTP_OK", "http_status": 204,
            "retired_confirmed": False}


def bgp_client(data):
    return _mock_client({"prefix-overview/data.json": {"data": data}})


class TypedReviewEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.client = bgp_client({"asns": [{"asn": 65001}], "announced": True})

    def cdn(self, proof, client=None, snapshot=SNAPSHOT, address="8.8.8.8"):
        return investigate_reachable_cdn_entry(address=address, provider="RU-CDN",
                                               client=self.client if client is None else client,
                                               regional_probe=proof, snapshot=snapshot, now=NOW)

    def unreachable(self, cidr, proof, client=None):
        return investigate_reviewed_unreachable_entry(cidr=cidr, kind=KIND,
                                                      client=self.client if client is None else client,
                                                      regional_probe=proof, now=NOW)

    def assert_recheck(self, result):
        self.assertEqual(result["decision"], "EVIDENCE_INSUFFICIENT")
        self.assertEqual(result["recommended_action"], "SCHEDULE_REGIONAL_RECHECK")
        self.assertNotIn("recommended_next_review", result)
        self.assertNotIn(result["status"], {"CONFIRMED", "IP_BLOCK_CONFIRMED", "RETIRED"})

    def test_cdn_typed_positive_both_families(self):
        for ip in ("8.8.8.8", "2001:4860:4860::8888"):
            self.assertEqual(self.cdn(cdn_probe(ip=ip), address=ip)["status"], "CONFIRMED")

    def test_cdn_boolean_flags_are_not_truthiness(self):
        for field in ("reachable", "dns_matches_target", "egress_verified", "control_ok", "retired_confirmed"):
            for value in ("false", "False", "FALSE", "0", "", "garbage", "true", 0, 1, None, [], {}):
                with self.subTest(field=field, value=value):
                    self.assert_recheck(self.cdn({**cdn_probe(), field: value}))
        self.assert_recheck(self.cdn({**cdn_probe(), "reachable": False}))
        self.assert_recheck(self.cdn({**cdn_probe(), "retired_confirmed": True}))

    def test_cdn_missing_or_invalid_fields_and_snapshot(self):
        good = cdn_probe()
        for field in good.keys() - {"retired_confirmed"}:
            broken = {k: v for k, v in good.items() if k != field}
            with self.subTest(field=field):
                self.assert_recheck(self.cdn(broken))
        for field, value in (("provider", "other"), ("provider", ""), ("ip", "8.8.4.4"), ("af", "4"),
                             ("provider_ip", "8.8.4.4"), ("provider_issuer", good["issuer"]),
                             ("provider_sha256", good["sha256"]), ("outcome", "IP_LAYER_DENIED"),
                             ("egress_ip", "2001:4860:4860::1"), ("egress_country", "DE"),
                             ("af", 6), ("checked_at", "bad"), ("checked_at", "2026-11-16T12:00:00"),
                             ("checked_at", (NOW + timedelta(seconds=1)).isoformat()),
                             ("checked_at", (NOW - timedelta(days=14, seconds=1)).isoformat()),
                             ("release_sha", "c" * 40), ("manifest_sha256", "c" * 64),
                             ("domain", "https://example.test"), ("dns_answers", ["8.8.4.4"]),
                             ("provider_evidence", good["evidence_url"]), ("http_status", 403),
                             ("http_status", 429), ("http_status", "204"), ("tcp", "TCP_TIMEOUT")):
            with self.subTest(field=field, value=value):
                self.assert_recheck(self.cdn({**good, field: value}))
        self.assert_recheck(self.cdn(good, snapshot=None))
        self.assertEqual(self.cdn({**good, "checked_at": (NOW - timedelta(days=14)).isoformat()})["status"], "CONFIRMED")

    def test_bgp_unknown_and_withdrawn_do_not_confirm_ip_block_or_retire_cdn(self):
        cidr = "192.0.2.1/32"
        cases = [({}, "BGP_UNKNOWN"), ({"asns": []}, "BGP_UNKNOWN"),
                 ({"announced": False}, "BGP_UNKNOWN"),
                 ({"asns": [], "announced": "false"}, "BGP_UNKNOWN"),
                 ({"asns": [{"asn": 1}], "announced": False}, "BGP_UNKNOWN"),
                 ({"asns": [{"asn": "1"}], "announced": True}, "BGP_UNKNOWN"),
                 ({"asns": [], "announced": False}, "WITHDRAWN")]
        for data, state in cases:
            for result in (self.unreachable(cidr, host_proof(cidr), bgp_client(data)),
                           self.cdn({**cdn_probe(), "retired_confirmed": True}, bgp_client(data))):
                with self.subTest(data=data):
                    self.assert_recheck(result)
                    self.assertEqual(result["bgp_state"], state)
                    self.assertEqual(result["status"], state)
        class FailingClient:
            def get_json(self, url):
                raise SourceUnavailableError("503")
        for client in (None, FailingClient()):
            result = investigate_reviewed_unreachable_entry(cidr=cidr, kind=KIND, client=client,
                                                           regional_probe=host_proof(cidr), now=NOW)
            self.assert_recheck(result)
            self.assertEqual(result["bgp_state"], "BGP_UNKNOWN")

    def test_ip_layer_quorum_exact_scope_and_contradictions(self):
        for host, prefix in (("192.0.2.1/32", "192.0.2.0/24"), ("2001:db8::1/128", "2001:db8::/48")):
            proof = host_proof(host)
            self.assertEqual(self.unreachable(host, proof)["status"], "IP_BLOCK_CONFIRMED")
            self.assertEqual(self.unreachable(prefix, prefix_proof(prefix))["status"], "IP_BLOCK_CONFIRMED")
            self.assert_recheck(self.unreachable(prefix, {**proof, "cidr": prefix}))
            self.assert_recheck(self.unreachable(prefix, {**proof, "cidr": prefix, "scope": "PREFIX"}))
            for broken in (None, {"checked_at": NOW.isoformat()}, {"reachable": False},
                           {**proof, "observations": proof["observations"][:1]},
                           {**proof, "observations": [proof["observations"][0]] * 2}):
                self.assert_recheck(self.unreachable(host, broken))
            for field, value in (("reachable", "false"), ("reachable", True), ("tcp", "TCP_TIMEOUT"),
                                 ("http_status", 403), ("http_status", 429), ("outcome", "TIMEOUT"),
                                 ("control_ok", False), ("ip", "8.8.4.4")):
                broken = copy.deepcopy(proof)
                broken["observations"][1][field] = value
                self.assert_recheck(self.unreachable(host, broken))
            missing = copy.deepcopy(proof)
            del missing["observations"][0]["reachable"]
            self.assert_recheck(self.unreachable(host, missing))

    def test_qualified_renewal_carries_fresh_scope_and_verification_date(self):
        from v41_reviewed_unreachable import record_network

        cidr = "192.0.2.1/32"
        # The exact 14-day boundary accepted at review must also validate in the builder.
        proof = host_proof(cidr, NOW - timedelta(days=14))
        result = self.unreachable(cidr, proof)
        action = _build_proposed_action_item(filename="v41-reviewed-unreachable.tsv", date_col="review_after",
                                            row={"cidr": cidr, "kind": KIND}, entry_label=cidr, inv=result)
        self.assertIsNotNone(action)
        proposed = action["proposed_record"]
        self.assertEqual(proposed["verified_on"], NOW.date().isoformat())
        self.assertEqual(str(record_network(cidr, proposed)), cidr)
        cdn = self.cdn(cdn_probe())
        action = _build_proposed_action_item(filename="v41-reviewed-reachable-cdn.tsv", date_col="review_after",
                                            row={"address": "8.8.8.8", "provider": "RU-CDN"},
                                            entry_label="8.8.8.8", inv=cdn)
        self.assertEqual(action["proposed_record"]["verified_on"], NOW.date().isoformat())
        self.assertEqual(action["proposed_record"]["ru_asn"], "AS65001")

    def test_unqualified_decisions_never_emit_maintenance_action(self):
        for filename, result in (
            ("v41-reviewed-unreachable.tsv", self.unreachable("192.0.2.1/32", {"reachable": False})),
            ("v41-reviewed-reachable-cdn.tsv", self.cdn({"reachable": "false"})),
        ):
            self.assertIsNone(_build_proposed_action_item(filename=filename, date_col="review_after",
                                                         row={}, entry_label="test", inv=result))


class ReviewScheduleStageCTests(unittest.TestCase):
    def test_all_dated_registries_have_explicit_policies(self):
        for filename, *_ in DATE_SPECS:
            self.assertIn(filename, REGISTRY_POLICIES)
            pol = REGISTRY_POLICIES[filename]
            self.assertTrue(pol["evidence_required"])
            self.assertTrue(pol["mandatory_checks"])

    def test_legacy_retention_completes_once_and_does_not_repeat_overdue_warnings(self):
        client = _mock_client({
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 17561}], "announced": True}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "SC"}]}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            for fname in (
                *(spec[0] for spec in DATE_SPECS),
                "geoip_RU_company_asns.tsv",
                "v41-global-infrastructure-asns.tsv",
            ):
                shutil.copy2(REPO_DATA / fname, data_dir / fname)
            state_path = Path(tmp) / "review_state.json"

            # First run on 2026-12-18 (overdue) investigates all 6 and records HISTORICAL_REVIEW_COMPLETED
            r1 = audit_review_dates(
                data_dir,
                as_of=date(2026, 12, 18),
                review_state_path=state_path,
                client=client,
            )
            self.assertEqual(r1["counts"]["HISTORICAL_COMPLETED"], 6)
            self.assertEqual(r1["counts"]["OVERDUE"], 0)
            self.assertEqual(r1["status"], "PASS")
            st = load_review_state(state_path)
            self.assertEqual(len(st["entries"]), 6)

            # Second run does NOT re-emit overdue warnings for completed historical entries
            r2 = audit_review_dates(
                data_dir,
                as_of=date(2027, 1, 10),
                review_state_path=state_path,
                client=None,
            )
            self.assertEqual(r2["counts"]["HISTORICAL_COMPLETED"], 6)
            self.assertEqual(r2["counts"]["OVERDUE"], 0)
            self.assertEqual(r2["status"], "PASS")

    def test_yandex_turkey_retain_and_renew_and_insufficient_evidence(self):
        now = datetime(2027, 2, 3, 12, 0, tzinfo=timezone.utc)
        dat_set = IntervalSet([ipaddress.ip_network("45.148.65.0/24"), ipaddress.ip_network("2a14:48c6::/48")])

        # Confirmed AS212066 with AE RIR country -> RETAIN_AND_RENEW
        client_ok = _mock_client({
            "as-overview/data.json?resource=AS212066": {"data": {"holder": "YANDEX-TR", "announced": True}},
            "announced-prefixes/data.json?resource=AS212066": {"data": {"prefixes": [{"prefix": "45.148.65.0/24"}]}},
            "rir-stats-country/data.json?resource=AS212066": {"data": {"located_resources": [{"location": "AE"}]}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 212066}]}},
        })
        res_ok = investigate_static_override_entry(
            cidr="45.148.65.0/24",
            asn_str="AS212066",
            client=client_ok,
            dat_ru_set=dat_set,
            company_registry={212066: {"group": "Yandex", "entity": "Yandex Turkey", "evidence": ""}},
            global_guard_asns=frozenset({714}),
            now=now,
        )
        self.assertEqual(res_ok["decision"], "RETAIN_AND_RENEW")
        self.assertEqual(res_ok["dat_covered_ips"], 256)

        # Insufficient evidence / source unavailable -> preserves override (EVIDENCE_INSUFFICIENT)
        class FailingClient(BoundedHttpClient):
            def get_json(self, url: str):
                raise SourceUnavailableError("503 unavailable")

        res_fail = investigate_static_override_entry(
            cidr="45.148.65.0/24",
            asn_str="AS212066",
            client=FailingClient(min_interval=0.0, max_retries=0),
            dat_ru_set=dat_set,
            company_registry={212066: {"group": "Yandex", "entity": "Yandex Turkey", "evidence": ""}},
            global_guard_asns=frozenset({714}),
            now=now,
        )
        self.assertEqual(res_fail["decision"], "EVIDENCE_INSUFFICIENT")



class SignedInboxCLITests(unittest.TestCase):
    def test_cli_reports_signed_quorum_without_maintenance_or_registry_changes(self):
        keys, rows, inventory = rf_fixtures(now=datetime.now(timezone.utc))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            # No active reviewed rows and no production writes are needed for inbox review.
            registry = data / "v41-reviewed-unreachable.tsv"
            registry.write_text("cidr\tkind\tevidence\tverified_on\treview_after\n")
            original = registry.read_bytes()
            report = root / "review.json"
            actions = root / "actions.json"
            argv = ["--data-dir", str(data), "--no-investigate", "--json-out", str(report),
                    "--actions-out", str(actions), "--rf-release-sha", RF_SNAPSHOT["release_sha"],
                    "--rf-manifest-sha256", RF_SNAPSHOT["manifest_sha256"]]
            env = {"V42_RF_EVIDENCE_KEYS": json.dumps(keys),
                   "V42_RF_EVIDENCE_INBOX": "", "V42_APPROVED_PROBE_TARGETS": json.dumps(inventory)}
            with patch.dict(os.environ, env):
                self.assertEqual(review_main(argv), 0)
                baseline = json.loads(actions.read_text())
                self.assertEqual(json.loads(report.read_text())["rf_evidence_inbox"]["status"], "SKIPPED")
            env["V42_RF_EVIDENCE_INBOX"] = json.dumps(rows)
            with patch.dict(os.environ, env):
                self.assertEqual(review_main(argv), 0)
            result = json.loads(report.read_text())
            self.assertEqual(result["rf_evidence_inbox"]["status"], "REVIEW_RECOMMENDED")
            self.assertEqual(json.loads(actions.read_text()), baseline)
            self.assertEqual(registry.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
