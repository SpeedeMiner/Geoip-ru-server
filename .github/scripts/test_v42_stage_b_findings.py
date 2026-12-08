#!/usr/bin/env python3
"""Stage B regression tests: persistent findings lifecycle, deduplication, and automated investigation."""
from __future__ import annotations

import ipaddress
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from v42_asn_audit import BoundedHttpClient
from v42_asn_research import IntervalSet
from v42_findings import (
    investigate_bgp_disappearance,
    investigate_hard_exclusion_overlap,
    load_findings_state,
    reconcile_findings,
)


def _mock_client(responses: dict[str, dict]) -> BoundedHttpClient:
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, payload in responses.items():
            if needle in url:
                return json.dumps(payload).encode("utf-8")
        return json.dumps({"data": {}}).encode("utf-8")

    return BoundedHttpClient(min_interval=0.0, max_retries=0, fetcher=fetch)


class FindingsLifecycleAndInvestigationTests(unittest.TestCase):
    def test_expected_hard_overlap_vs_actual_policy_violation(self):
        hard = [ipaddress.ip_network("45.144.220.204/32")]
        # Expected: hard-excluded /32 is NOT in final DAT
        res_ok = investigate_hard_exclusion_overlap(
            asn=9123,
            policy_class="SHARED_INFRA",
            announced_prefixes=["45.144.220.0/24"],
            hard_nets=hard,
            dat_ru_set=IntervalSet([]),
        )
        self.assertEqual(res_ok["sub_status"], "EXPECTED_POLICY_OVERLAP")
        self.assertEqual(res_ok["lifecycle"], "EXPECTED")
        self.assertEqual(res_ok["leaked_hard_ips"], 0)

        # Violation: hard-excluded /32 leaked into final DAT under SHARED_INFRA
        res_bad = investigate_hard_exclusion_overlap(
            asn=9123,
            policy_class="SHARED_INFRA",
            announced_prefixes=["45.144.220.0/24"],
            hard_nets=hard,
            dat_ru_set=IntervalSet([ipaddress.ip_network("45.144.220.0/24")]),
        )
        self.assertEqual(res_bad["sub_status"], "POLICY_VIOLATION")
        self.assertEqual(res_bad["lifecycle"], "POLICY_VIOLATION")
        self.assertEqual(res_bad["severity"], "HIGH")
        self.assertEqual(res_bad["leaked_hard_ips"], 1)

        # Mandatory reviewed-rkn-ip-record CANNOT be overridden by CORE_CORPORATE
        res_mand_core = investigate_hard_exclusion_overlap(
            asn=65001,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["45.144.220.0/24"],
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("45.144.220.0/24")]),
            exclusion_layers={"mandatory_hard": hard},
        )
        self.assertEqual(res_mand_core["sub_status"], "POLICY_VIOLATION")
        self.assertEqual(res_mand_core["lifecycle"], "POLICY_VIOLATION")

        # Protected CORE_CORPORATE priority over external_subnet (antifilter-subnet.lst)
        res_prot = investigate_hard_exclusion_overlap(
            asn=65001,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["45.144.220.0/24"],
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("45.144.220.0/24")]),
            exclusion_layers={"external_subnet": hard},
        )
        self.assertEqual(res_prot["sub_status"], "EXPECTED_PROTECTED_OVERLAP")
        self.assertEqual(res_prot["lifecycle"], "EXPECTED")

    def test_bgp_disappearance_temporary_and_origin_migration(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        # Temporary disappearance with no migration
        client_unann = _mock_client({
            "as-overview/data.json?resource=AS49053": {"data": {"holder": "WILDBERRIES-AS", "announced": False}},
            "announced-prefixes/data.json?resource=AS49053": {"data": {"prefixes": []}},
            "prefix-overview/data.json": {"data": {"asns": []}},
        })
        r1 = investigate_bgp_disappearance(
            asn=49053,
            prev_snapshot={"holder": "WILDBERRIES-AS", "ipv4_prefixes": ["193.0.1.0/24"]},
            current_snapshot={"holder": "WILDBERRIES-AS", "ipv4_prefixes": [], "ipv6_prefixes": []},
            client=client_unann,
            attempts=0,
            now=now,
        )
        self.assertEqual(r1["sub_status"], "TEMPORARILY_UNOBSERVED")
        self.assertEqual(r1["lifecycle"], "RECHECK_PENDING")

        # Origin migration detected
        client_migrated = _mock_client({
            "as-overview/data.json?resource=AS58112": {"data": {"holder": "SBER-AS", "announced": False}},
            "announced-prefixes/data.json?resource=AS58112": {"data": {"prefixes": []}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 12389}]}},
        })
        r2 = investigate_bgp_disappearance(
            asn=58112,
            prev_snapshot={"holder": "SBER-AS", "ipv4_prefixes": ["195.0.0.0/24"]},
            current_snapshot={"holder": "SBER-AS", "ipv4_prefixes": [], "ipv6_prefixes": []},
            client=client_migrated,
            attempts=0,
            now=now,
        )
        self.assertEqual(r2["sub_status"], "MIGRATION_DETECTED")
        self.assertEqual(r2["lifecycle"], "CONFIRMED")
        self.assertEqual(r2["severity"], "HIGH")

    def test_deduplication_mixed_hosting_and_reopen_on_change(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        client = _mock_client({
            "as-overview/data.json?resource=AS202611": {"data": {"holder": "YCTL Yandex.Telecom LLC", "announced": True}},
            "announced-prefixes/data.json?resource=AS202611": {"data": {"prefixes": [{"prefix": "5.255.255.0/24"}]}},
            "rir-stats-country/data.json?resource=AS202611": {"data": {"located_resources": [{"location": "RU"}]}},
            "peeringdb.com/api/net?asn=202611": {"data": [{"info_type": "Enterprise", "name": "Yandex"}]},
        })
        mon = {
            "status": "REVIEW_REQUIRED",
            "monitored_asns": [
                {
                    "asn": 202611,
                    "group": "Yandex",
                    "policy_class": "CORE_CORPORATE",
                    "snapshot": {"holder": "YCTL Yandex.Telecom LLC", "ipv4_prefixes": ["5.255.255.0/24"], "ipv6_prefixes": []},
                    "findings": [{"type": "POSSIBLE_MIXED_HOSTING", "risk": "MEDIUM", "evidence": "holder matches telecom keyword"}],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            f_path = Path(tmp) / "findings.json"
            f_state = load_findings_state(f_path)
            s1 = reconcile_findings(
                monitoring_report=mon,
                findings_state=f_state,
                client=client,
                coverage_sets={"ru": IntervalSet([]), "private": IntervalSet([]), "hard": IntervalSet([]), "admission": IntervalSet([])},
                now=now,
            )
            self.assertEqual(s1["new_findings"], 1)
            self.assertEqual(s1["expected_findings"], 1)
            self.assertEqual(f_state["findings"]["AS202611:POSSIBLE_MIXED_HOSTING"]["status"], "EXPECTED")

            # Identical repeat does NOT create a new issue or change status
            s2 = reconcile_findings(
                monitoring_report=mon,
                findings_state=f_state,
                client=client,
                coverage_sets={"ru": IntervalSet([]), "private": IntervalSet([]), "hard": IntervalSet([]), "admission": IntervalSet([])},
                now=now + timedelta(days=1),
            )
            self.assertEqual(s2["new_findings"], 0)
            self.assertEqual(s2["changed_findings"], 0)
            self.assertEqual(s2["findings_total"], 1)

            # Change in holder/prefixes re-opens for recheck
            mon["monitored_asns"][0]["snapshot"]["ipv4_prefixes"].append("5.255.254.0/24")
            s3 = reconcile_findings(
                monitoring_report=mon,
                findings_state=f_state,
                client=client,
                coverage_sets={"ru": IntervalSet([]), "private": IntervalSet([]), "hard": IntervalSet([]), "admission": IntervalSet([])},
                now=now + timedelta(days=2),
            )
            self.assertEqual(s3["changed_findings"], 1)


if __name__ == "__main__":
    unittest.main()
