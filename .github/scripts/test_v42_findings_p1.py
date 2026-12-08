#!/usr/bin/env python3
"""PR B regression tests for GeoIP v42 findings lifecycle, hard exclusions, mixed hosting, and BGP disappearance."""
from __future__ import annotations

import ipaddress
import json
import unittest
from datetime import datetime, timedelta, timezone

from v42_asn_audit import BoundedHttpClient
from v42_asn_research import AuditBudgetExpired, IntervalSet, SourceUnavailableError
from v42_findings import (
    FINDINGS_RULES_VERSION,
    investigate_bgp_disappearance,
    investigate_hard_exclusion_overlap,
    investigate_possible_mixed_hosting,
    load_findings_state,
    reconcile_findings,
    run_due_findings_recheck,
    select_due_findings,
)


def _mock_client(responses: dict[str, Any], *, fail_on: dict[str, Exception] | None = None) -> BoundedHttpClient:
    fail_on = fail_on or {}

    class FakeClient(BoundedHttpClient):
        def get_json(self, url: str):
            for needle, exc in fail_on.items():
                if needle in url:
                    raise exc
            for needle, payload in responses.items():
                if needle in url:
                    return payload
            return {"data": {}}

    return FakeClient(min_interval=0.0, max_retries=0)


def _cov(ru_cidrs: list[str] | None = None) -> dict[str, IntervalSet]:
    ru = IntervalSet([ipaddress.ip_network(c) for c in (ru_cidrs or [])])
    return {"ru": ru, "private": IntervalSet([]), "hard": IntervalSet([]), "admission": IntervalSet([])}


class HardExclusionOverlapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    def test_mandatory_hard_exclusion_in_core_is_policy_violation_with_publish_gate(self):
        layers = {
            "mandatory_hard": [ipaddress.ip_network("195.0.0.10/32")],
            "telegram": [ipaddress.ip_network("195.0.0.11/32")],
            "private": [ipaddress.ip_network("195.0.0.12/32")],
        }
        res = investigate_hard_exclusion_overlap(
            asn=65001,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["195.0.0.0/24"],
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("195.0.0.0/24")]),
            exclusion_layers=layers,
            now=self.now,
        )
        self.assertEqual(res["sub_status"], "POLICY_VIOLATION")
        self.assertEqual(res["lifecycle"], "POLICY_VIOLATION")
        self.assertEqual(res["leaked_violation_ips"], 3)
        self.assertEqual(res["publish_gate"], "BLOCK_NEW_PUBLICATION")
        self.assertTrue(res["preserve_published_release"])
        self.assertFalse(res["auto_delete_release"])
        self.assertTrue(res["corrective_pr_ready"])
        self.assertEqual(res["incident"]["asn"], 65001)

    def test_permitted_protected_overlaps_for_core_local_cloud_and_resolver_only(self):
        ext = [ipaddress.ip_network("195.1.0.0/24")]
        adm = [ipaddress.ip_network("195.2.0.0/24")]
        res_only = [ipaddress.ip_network("195.3.0.0/24")]
        dat = IntervalSet(ext + adm + res_only)

        # CORE_CORPORATE protects external_subnet and admission_exclusion
        r_core = investigate_hard_exclusion_overlap(
            asn=65002,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["195.1.0.0/24", "195.2.0.0/24"],
            hard_nets=[],
            dat_ru_set=dat,
            exclusion_layers={"external_subnet": ext, "admission_exclusion": adm},
            now=self.now,
        )
        self.assertEqual(r_core["sub_status"], "EXPECTED_PROTECTED_OVERLAP")
        self.assertEqual(r_core["leaked_violation_ips"], 0)
        self.assertEqual(r_core["protected_in_dat_ips"], 512)

        # LOCAL_CLOUD protects external_subnet, but NOT admission_exclusion
        r_lc = investigate_hard_exclusion_overlap(
            asn=65003,
            policy_class="SHARED_INFRA",
            policy_note="LOCAL_CLOUD",
            announced_prefixes=["195.1.0.0/24"],
            hard_nets=[],
            dat_ru_set=dat,
            exclusion_layers={"external_subnet": ext},
            now=self.now,
        )
        self.assertEqual(r_lc["sub_status"], "EXPECTED_PROTECTED_OVERLAP")
        r_lc_adm = investigate_hard_exclusion_overlap(
            asn=65003,
            policy_class="SHARED_INFRA",
            policy_note="LOCAL_CLOUD",
            announced_prefixes=["195.2.0.0/24"],
            hard_nets=[],
            dat_ru_set=dat,
            exclusion_layers={"admission_exclusion": adm},
            now=self.now,
        )
        self.assertEqual(r_lc_adm["sub_status"], "POLICY_VIOLATION")

        # resolver_only in DAT under SHARED_INFRA is EXPECTED_PROTECTED_OVERLAP
        r_res = investigate_hard_exclusion_overlap(
            asn=65004,
            policy_class="SHARED_INFRA",
            announced_prefixes=["195.3.0.0/24"],
            hard_nets=[],
            dat_ru_set=dat,
            exclusion_layers={"resolver_only": res_only},
            now=self.now,
        )
        self.assertEqual(r_res["sub_status"], "EXPECTED_PROTECTED_OVERLAP")

    def test_partial_cidr_overlap_no_outside_counting_and_no_double_counting(self):
        # Hard exclusion is /22 (1024 IPs), ASN only announces /24 (256 IPs).
        # DAT contains 198.51.101.0/24 (inside /22, OUTSIDE ASN's /24!) and NOT 198.51.100.0/24.
        # Exact ASN ∩ hard ∩ DAT MUST be 0!
        res = investigate_hard_exclusion_overlap(
            asn=65005,
            policy_class="SHARED_INFRA",
            announced_prefixes=["198.51.100.0/24", "198.51.100.0/25"],  # overlapping announced prefixes
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("198.51.101.0/24")]),
            exclusion_layers={
                "mandatory_hard": [ipaddress.ip_network("198.51.100.0/22"), ipaddress.ip_network("198.51.100.0/24")],
            },
            now=self.now,
        )
        self.assertEqual(res["sub_status"], "EXPECTED_POLICY_OVERLAP")
        self.assertEqual(res["leaked_violation_ips"], 0)
        self.assertEqual(res["evidence_snapshot"]["overlap_ips_v4"], 256)

        # Now put 198.51.100.0/25 in DAT -> must count exactly 128 IPs, not 256 or 1024
        res_leak = investigate_hard_exclusion_overlap(
            asn=65005,
            policy_class="SHARED_INFRA",
            announced_prefixes=["198.51.100.0/24", "198.51.100.0/25"],
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("198.51.100.0/25"), ipaddress.ip_network("198.51.101.0/24")]),
            exclusion_layers={
                "mandatory_hard": [ipaddress.ip_network("198.51.100.0/22"), ipaddress.ip_network("198.51.100.0/24")],
            },
            now=self.now,
        )
        self.assertEqual(res_leak["sub_status"], "POLICY_VIOLATION")
        self.assertEqual(res_leak["leaked_violation_ips"], 128)

    def test_ipv6_overlap_and_source_unavailable(self):
        v6_hard = [ipaddress.ip_network("2001:db8:0:1::/64")]
        res_v6 = investigate_hard_exclusion_overlap(
            asn=65006,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["2001:db8::/48"],
            hard_nets=[],
            dat_ru_set=IntervalSet([ipaddress.ip_network("2001:db8:0:1::/64")]),
            exclusion_layers={"mandatory_hard": v6_hard},
            now=self.now,
        )
        self.assertEqual(res_v6["sub_status"], "POLICY_VIOLATION")
        self.assertEqual(res_v6["evidence_snapshot"]["leaked_violation_ips_v4"], 0)
        self.assertGreater(res_v6["evidence_snapshot"]["leaked_violation_ips_v6"], 0)

        res_unavail = investigate_hard_exclusion_overlap(
            asn=65006,
            policy_class="CORE_CORPORATE",
            announced_prefixes=["2001:db8::/48"],
            hard_nets=[],
            dat_ru_set=None,
            hard_sources_unavailable=True,
            now=self.now,
        )
        self.assertEqual(res_unavail["sub_status"], "SOURCE_UNAVAILABLE")
        self.assertEqual(res_unavail["lifecycle"], "SOURCE_UNAVAILABLE")


class FindingsLifecycleFSMTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    def test_recheck_expected_and_confirmed_on_due_date_hard_prefix_policy_and_dat_change(self):
        f_state = load_findings_state(None)
        mon = {
            "status": "REVIEW_REQUIRED",
            "monitored_asns": [
                {
                    "asn": 9123,
                    "group": "Timeweb",
                    "policy_class": "SHARED_INFRA",
                    "snapshot": {"holder": "Timeweb", "ipv4_prefixes": ["45.144.220.0/24"], "ipv6_prefixes": []},
                    "findings": [{"type": "HARD_EXCLUSION_OVERLAP", "risk": "MEDIUM", "evidence": "overlap"}],
                }
            ],
        }
        layers1 = {"mandatory_hard": [ipaddress.ip_network("45.144.220.204/32")]}
        s1 = reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            exclusion_layers=layers1,
            coverage_sets=_cov([]),
            now=self.now,
        )
        self.assertEqual(s1["expected_overlaps"], 1)
        entry = f_state["findings"]["AS9123:HARD_EXCLUSION_OVERLAP"]
        self.assertEqual(entry["status"], "EXPECTED")
        self.assertTrue(entry["next_recheck"])
        self.assertTrue(entry["recommended_action"])
        self.assertIn("evidence_snapshot", entry)

        # 1. Hard prefix changes while ASN & monitoring evidence stay identical -> must re-open and re-investigate!
        layers2 = {"mandatory_hard": [ipaddress.ip_network("45.144.220.205/32")]}
        s2 = reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            exclusion_layers=layers2,
            coverage_sets=_cov([]),
            now=self.now + timedelta(days=1),
        )
        self.assertEqual(s2["changed_findings"], 1)
        self.assertEqual(entry["attempts"], 2)

        # 2. Published DAT changes (leaks the hard IP) -> re-opens and escalates to POLICY_VIOLATION + corrective action
        s3 = reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            exclusion_layers=layers2,
            coverage_sets=_cov(["45.144.220.0/24"]),
            now=self.now + timedelta(days=2),
        )
        self.assertEqual(s3["policy_violations"], 1)
        self.assertEqual(s3["pending_corrective_pr"], 1)
        self.assertEqual(entry["status"], "POLICY_VIOLATION")
        self.assertIn("AS9123:HARD_EXCLUSION_OVERLAP", f_state["corrective_actions"])

        # 3. CONFIRMED finding due for recheck gets re-investigated when next_recheck <= now
        f_state["findings"]["AS51115:NEW_PREFIXES_DETECTED"] = {
            "key": "AS51115:NEW_PREFIXES_DETECTED",
            "asn": 51115,
            "subject": "AS51115",
            "type": "NEW_PREFIXES_DETECTED",
            "fingerprint": "stale",
            "rules_version": FINDINGS_RULES_VERSION,
            "first_seen": self.now.isoformat(),
            "last_seen": self.now.isoformat(),
            "last_researched": self.now.isoformat(),
            "severity": "MEDIUM",
            "evidence": "new prefix",
            "resolution": "old",
            "recommended_action": "REVIEW_NEW_PREFIX_COVERAGE",
            "status": "CONFIRMED",
            "next_recheck": (self.now + timedelta(days=5)).isoformat(),
            "attempts": 1,
        }
        mon["monitored_asns"].append({
            "asn": 51115,
            "group": "Qrator",
            "policy_class": "SHARED_INFRA",
            "snapshot": {"holder": "Qrator", "ipv4_prefixes": ["177.122.76.0/24"], "ipv6_prefixes": []},
            "findings": [{"type": "NEW_PREFIXES_DETECTED", "risk": "MEDIUM", "evidence": "new prefix"}],
        })
        reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            exclusion_layers=layers2,
            coverage_sets=_cov([]),
            now=self.now + timedelta(days=10),
        )
        self.assertGreaterEqual(f_state["findings"]["AS51115:NEW_PREFIXES_DETECTED"]["attempts"], 2)

    def test_production_policy_change_triggers_recheck(self):
        f_state = load_findings_state(None)
        mon = {
            "status": "REVIEW_REQUIRED",
            "monitored_asns": [{
                "asn": 65010,
                "group": "Cloud",
                "policy_class": "SHARED_INFRA",
                "snapshot": {"holder": "Cloud", "ipv4_prefixes": ["198.18.0.0/24"], "ipv6_prefixes": []},
                "findings": [{"type": "HARD_EXCLUSION_OVERLAP", "risk": "MEDIUM", "evidence": "overlap"}],
            }],
        }
        layers = {"external_subnet": [ipaddress.ip_network("198.18.0.0/24")]}
        dat = _cov(["198.18.0.0/24"])
        reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            company_policy={65010: {"class": "SHARED_INFRA", "note": "LOCAL_CLOUD"}},
            exclusion_layers=layers,
            coverage_sets=dat,
            now=self.now,
        )
        self.assertEqual(f_state["findings"]["AS65010:HARD_EXCLUSION_OVERLAP"]["sub_status"], "EXPECTED_PROTECTED_OVERLAP")

        # Remove LOCAL_CLOUD from production policy -> must detect policy change and flag POLICY_VIOLATION
        reconcile_findings(
            monitoring_report=mon,
            findings_state=f_state,
            company_policy={65010: {"class": "SHARED_INFRA", "note": ""}},
            exclusion_layers=layers,
            coverage_sets=dat,
            now=self.now + timedelta(days=1),
        )
        self.assertEqual(f_state["findings"]["AS65010:HARD_EXCLUSION_OVERLAP"]["status"], "POLICY_VIOLATION")

    def test_timeout_during_investigating_and_partial_monitoring_never_falsely_resolve(self):
        f_state = load_findings_state(None)
        f_state["findings"]["AS197695:NEW_PREFIXES_DETECTED"] = {
            "key": "AS197695:NEW_PREFIXES_DETECTED",
            "asn": 197695,
            "subject": "AS197695",
            "type": "NEW_PREFIXES_DETECTED",
            "status": "INVESTIGATING",
            "first_seen": self.now.isoformat(),
            "last_seen": self.now.isoformat(),
            "next_recheck": self.now.isoformat(),
            "attempts": 0,
        }
        f_state["findings"]["AS49053:BGP_ANNOUNCEMENTS_DISAPPEARED"] = {
            "key": "AS49053:BGP_ANNOUNCEMENTS_DISAPPEARED",
            "asn": 49053,
            "subject": "AS49053",
            "type": "BGP_ANNOUNCEMENTS_DISAPPEARED",
            "status": "RECHECK_PENDING",
            "first_seen": self.now.isoformat(),
            "last_seen": self.now.isoformat(),
            "next_recheck": self.now.isoformat(),
            "attempts": 1,
        }
        client_timeout = _mock_client({}, fail_on={"AS49053": AuditBudgetExpired("budget exhausted")})
        mon_partial = {
            "status": "PARTIAL_BUDGET",
            "monitored_asns": [{
                "asn": 49053,
                "group": "Wildberries",
                "policy_class": "CORE_CORPORATE",
                "snapshot": {"holder": "WB", "ipv4_prefixes": [], "ipv6_prefixes": []},
                "findings": [{"type": "BGP_ANNOUNCEMENTS_DISAPPEARED", "risk": "HIGH", "evidence": "0 prefixes"}],
            }],
        }
        reconcile_findings(
            monitoring_report=mon_partial,
            findings_state=f_state,
            client=client_timeout,
            now=self.now + timedelta(hours=1),
        )
        # Stale INVESTIGATING for AS197695 was NOT in partial monitoring -> must NOT become RESOLVED, must recover to RECHECK_PENDING
        self.assertEqual(f_state["findings"]["AS197695:NEW_PREFIXES_DETECTED"]["status"], "RECHECK_PENDING")
        # AS49053 hit AuditBudgetExpired during investigation -> must NOT stay in INVESTIGATING
        self.assertEqual(f_state["findings"]["AS49053:BGP_ANNOUNCEMENTS_DISAPPEARED"]["status"], "RECHECK_PENDING")

        # Even in a PASS report, if AS197695 had SOURCE_UNAVAILABLE (no snapshot), it must NOT be marked RESOLVED
        mon_unavail_asn = {
            "status": "PARTIAL_SOURCE_UNAVAILABLE",
            "monitored_asns": [{
                "asn": 197695,
                "group": "REG.RU",
                "policy_class": "SHARED_INFRA",
                "status": "SOURCE_UNAVAILABLE",
                "snapshot": None,
                "findings": [{"type": "SOURCE_UNAVAILABLE", "risk": "UNKNOWN", "evidence": "503"}],
            }],
        }
        reconcile_findings(monitoring_report=mon_unavail_asn, findings_state=f_state, now=self.now + timedelta(hours=2))
        self.assertNotEqual(f_state["findings"]["AS197695:NEW_PREFIXES_DETECTED"]["status"], "RESOLVED")


class MixedHostingAndBgpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    def test_peeringdb_content_is_not_confirmed_mixed_hosting_and_real_mixed_is_confirmed(self):
        # AS24638 Rambler with PeeringDB info_type=Content -> EXPECTED, NOT CONFIRMED!
        client_rambler = _mock_client({
            "as-overview/data.json?resource=AS24638": {"data": {"holder": "RAMBLER-TELECOM-AS Rambler Internet Holding LLC", "announced": True}},
            "announced-prefixes/data.json?resource=AS24638": {"data": {"prefixes": [{"prefix": "81.19.66.0/24"}]}},
            "rir-stats-country/data.json?resource=AS24638": {"data": {"located_resources": [{"location": "RU"}]}},
            "rdap.db.ripe.net/autnum/24638": {"name": "RAMBLER-TELECOM-AS", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Rambler Internet Holding LLC"]]]}]},
            "peeringdb.com/api/net?asn=24638": {"data": [{"info_type": "Content", "name": "Rambler", "website": "https://www.rambler.ru"}]},
        })
        r_rambler = investigate_possible_mixed_hosting(
            asn=24638,
            group_name="Rambler",
            policy_class="CORE_CORPORATE",
            client=client_rambler,
            company_registry={},
            overlay_registry={},
            global_guard_asns=frozenset(),
            coverage_sets=_cov([]),
            now=self.now,
        )
        self.assertEqual(r_rambler["lifecycle"], "EXPECTED")
        self.assertNotEqual(r_rambler["lifecycle"], "CONFIRMED")

        # Real mixed hosting: multi-source (PeeringDB Cable/DSL/ISP + WHOIS VPS/colocation) -> CONFIRMED + corrective action
        client_mixed = _mock_client({
            "as-overview/data.json?resource=AS65999": {"data": {"holder": "ACME-HOSTING VPS & Colocation LLC", "announced": True}},
            "announced-prefixes/data.json?resource=AS65999": {"data": {"prefixes": [{"prefix": "195.10.10.0/24"}]}},
            "rir-stats-country/data.json?resource=AS65999": {"data": {"located_resources": [{"location": "RU"}]}},
            "rdap.db.ripe.net/autnum/65999": {"name": "ACME-HOSTING", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "ACME Dedicated Server & Colocation LLC"]]]}]},
            "peeringdb.com/api/net?asn=65999": {"data": [{"info_type": "Cable/DSL/ISP", "name": "ACME Hosting VPS", "website": "https://acme-vps.ru"}]},
        })
        r_mixed = investigate_possible_mixed_hosting(
            asn=65999,
            group_name="Acme",
            policy_class="CORE_CORPORATE",
            client=client_mixed,
            company_registry={},
            overlay_registry={},
            global_guard_asns=frozenset(),
            coverage_sets=_cov([]),
            now=self.now,
        )
        self.assertEqual(r_mixed["lifecycle"], "CONFIRMED")
        self.assertEqual(r_mixed["recommended_action"], "RECLASSIFY_SHARED_INFRA")

        # Incomplete evidence (no PeeringDB, ambiguous Cloud Services Kazakhstan) -> EVIDENCE_INSUFFICIENT
        client_incomplete = _mock_client({
            "as-overview/data.json?resource=AS208795": {"data": {"holder": 'YANDEXCLOUDKZ "Cloud Services Kazakhstan" LLP', "announced": True}},
            "announced-prefixes/data.json?resource=AS208795": {"data": {"prefixes": [{"prefix": "195.20.20.0/24"}]}},
            "rir-stats-country/data.json?resource=AS208795": {"data": {"located_resources": [{"location": "KZ"}]}},
        })
        r_inc = investigate_possible_mixed_hosting(
            asn=208795,
            group_name="Yandex",
            policy_class="CORE_CORPORATE",
            client=client_incomplete,
            company_registry={},
            overlay_registry={},
            global_guard_asns=frozenset(),
            coverage_sets=_cov([]),
            now=self.now,
        )
        self.assertEqual(r_inc["lifecycle"], "EVIDENCE_INSUFFICIENT")

    def test_bgp_disappearance_due_recheck_routing_status_and_migration_enqueue(self):
        # 1. routing-status restores BGP -> RESOLVED
        client_restored = _mock_client({
            "as-overview/data.json?resource=AS47595": {"data": {"holder": "RUCENTER-AS", "announced": False}},
            "announced-prefixes/data.json?resource=AS47595": {"data": {"prefixes": []}},
            "routing-status/data.json?resource=AS47595": {"data": {"announced_space": {"v4": {"prefixes": 2, "ips": 512}}}},
        })
        r_res = investigate_bgp_disappearance(
            asn=47595,
            prev_snapshot={"holder": "RUCENTER-AS", "ipv4_prefixes": ["195.0.1.0/24"]},
            current_snapshot={"holder": "RUCENTER-AS", "ipv4_prefixes": [], "ipv6_prefixes": []},
            client=client_restored,
            attempts=1,
            now=self.now,
        )
        self.assertEqual(r_res["lifecycle"], "RESOLVED")
        self.assertFalse(r_res["auto_delete_asn"])

        # 2. Bounded due-recheck selects due BGP finding and enqueues migrated origin into research_state
        f_state = load_findings_state(None)
        f_state["findings"]["AS58112:BGP_ANNOUNCEMENTS_DISAPPEARED"] = {
            "key": "AS58112:BGP_ANNOUNCEMENTS_DISAPPEARED",
            "asn": 58112,
            "subject": "AS58112",
            "type": "BGP_ANNOUNCEMENTS_DISAPPEARED",
            "status": "RECHECK_PENDING",
            "next_recheck": (self.now - timedelta(hours=1)).isoformat(),
            "attempts": 1,
        }
        f_state["findings"]["AS59840:BGP_ANNOUNCEMENTS_DISAPPEARED"] = {
            "key": "AS59840:BGP_ANNOUNCEMENTS_DISAPPEARED",
            "asn": 59840,
            "subject": "AS59840",
            "type": "BGP_ANNOUNCEMENTS_DISAPPEARED",
            "status": "RECHECK_PENDING",
            "next_recheck": (self.now + timedelta(days=5)).isoformat(),
            "attempts": 1,
        }
        due = select_due_findings(f_state, now=self.now, finding_types={"BGP_ANNOUNCEMENTS_DISAPPEARED"})
        self.assertEqual(due, ["AS58112:BGP_ANNOUNCEMENTS_DISAPPEARED"])

        r_state = {"candidates": {}}
        client_mig = _mock_client({
            "as-overview/data.json?resource=AS58112": {"data": {"holder": "SBER-AS", "announced": False}},
            "announced-prefixes/data.json?resource=AS58112": {"data": {"prefixes": []}},
            "routing-status/data.json?resource=AS58112": {"data": {"announced_space": {"v4": {"prefixes": 0}}}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 65888}]}},
        })
        summary = run_due_findings_recheck(
            findings_state=f_state,
            client=client_mig,
            previous_snapshots={58112: {"holder": "SBER-AS", "ipv4_prefixes": ["195.0.0.0/24"]}},
            research_state=r_state,
            finding_types={"BGP_ANNOUNCEMENTS_DISAPPEARED"},
            now=self.now,
        )
        self.assertEqual(summary["rechecked"], 1)
        self.assertEqual(f_state["findings"]["AS58112:BGP_ANNOUNCEMENTS_DISAPPEARED"]["status"], "CONFIRMED")
        self.assertIn("65888", r_state["candidates"])
        self.assertEqual(r_state["candidates"]["65888"]["lifecycle_status"], "NEW")

    def test_due_recheck_handles_hard_exclusion_overlap_with_layers(self):
        f_state = {
            "findings": {
                "AS9123:HARD_EXCLUSION_OVERLAP": {
                    "key": "AS9123:HARD_EXCLUSION_OVERLAP",
                    "asn": 9123,
                    "subject": "AS9123",
                    "type": "HARD_EXCLUSION_OVERLAP",
                    "status": "RECHECK_PENDING",
                    "next_recheck": self.now.isoformat(),
                    "attempts": 0,
                }
            }
        }
        client = _mock_client({
            "announced-prefixes/data.json?resource=AS9123": {
                "data": {"prefixes": [{"prefix": "45.144.220.0/24"}]}
            }
        })
        hard_net = ipaddress.ip_network("45.144.220.204/32")
        cov = {"ru": IntervalSet([]), "private": IntervalSet([])}
        summary = run_due_findings_recheck(
            findings_state=f_state,
            client=client,
            company_policy={9123: {"class": "SHARED_INFRA", "note": "Shared"}},
            hard_nets=[hard_net],
            exclusion_layers={"mandatory_hard": [hard_net]},
            coverage_sets=cov,
            now=self.now,
        )
        self.assertEqual(summary["due_total"], 1)
        self.assertEqual(summary["rechecked"], 1)
        self.assertEqual(f_state["findings"]["AS9123:HARD_EXCLUSION_OVERLAP"]["status"], "EXPECTED")


if __name__ == "__main__":
    unittest.main()
