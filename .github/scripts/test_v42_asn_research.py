#!/usr/bin/env python3
"""Pinned-fixture and mocked-API regression tests for v42 automated ASN research."""
from __future__ import annotations

import ipaddress
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

from v42_asn_audit import BoundedHttpClient, discover_candidate_asns
from v42_source_independence import GEO, OWNER, make_asn_claim
from v42_asn_research import (
    IntervalSet,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
    load_research_state,
    next_recheck_timestamp,
    save_research_state,
    select_research_batch,
)


FIXTURE_TIME = "2026-12-10T12:00:00+00:00"


def bind_fixture_claims(evidence, *, independent_operator=False):
    """Bind synthetic test claims to a fixed same-AS collection."""
    evidence = dict(evidence)
    evidence["fetched_at"] = evidence.get("fetched_at", FIXTURE_TIME)
    evidence["sources"] = list(evidence.get("sources") or [])
    claims = list(evidence.get("country_signals") or [])
    for sig in claims:
        source = sig["source"]
        parent = ("ripestat:whois" if source == "ripestat:whois-as" else
                  "ripestat:prefix-whois" if source.startswith("ripestat:prefix-whois:") else
                  "peeringdb:net" if source == "peeringdb:website" else source)
        if parent not in evidence["sources"]:
            evidence["sources"].append(parent)
    if independent_operator:
        if "peeringdb:net" not in evidence["sources"]:
            evidence["sources"].append("peeringdb:net")
        if not any(sig["source"] == "peeringdb:website" for sig in claims):
            country = next(sig["country"] for sig in claims)
            claims.append({"source": "peeringdb:website", "country": country})
    number, stamp = evidence["asn"], evidence["fetched_at"]
    evidence["country_signals"] = [
        make_asn_claim(sig["source"], number, stamp, sig["country"], GEO)
        for sig in claims
    ]
    name = evidence.get("org_name")
    evidence["ownership_signals"] = []
    if name:
        if "rdap:ripe-autnum" not in evidence["sources"]:
            evidence["sources"].append("rdap:ripe-autnum")
        evidence["ownership_signals"].append(make_asn_claim("rdap:ripe-autnum", number, stamp, name, OWNER))
        if independent_operator:
            evidence["ownership_signals"].append(make_asn_claim("peeringdb:net", number, stamp, name, OWNER))
    return evidence


def approved_decision_claims(asn, stamp, name):
    """Synthetic separate RIR and operator dataset records for gate tests."""
    sources = ["rdap:ripe-autnum", "peeringdb:net"]
    return {
        "sources": sources,
        "independent_families": ["RIR_REGISTRATION", "PEERINGDB"],
        "country_signals": [
            make_asn_claim("rdap:ripe-autnum", asn, stamp, "RU", GEO),
            make_asn_claim("peeringdb:website", asn, stamp, "RU", GEO),
        ],
        "ownership_signals": [
            make_asn_claim(source, asn, stamp, name, OWNER) for source in sources
        ],
    }


def _mock_fetcher(responses: dict[str, dict | Exception | bytes]):
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, val in responses.items():
            if needle in url:
                if isinstance(val, Exception):
                    raise val
                if isinstance(val, bytes):
                    return val
                return json.dumps(val).encode("utf-8")
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    return fetch


def _empty_coverage_sets() -> dict[str, IntervalSet]:
    return {
        "ru": IntervalSet([]),
        "private": IntervalSet([ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("192.168.0.0/16")]),
        "hard": IntervalSet([ipaddress.ip_network("198.51.100.0/24")]),
        "admission": IntervalSet([ipaddress.ip_network("203.0.113.128/25")]),
    }


class AsnAffiliationAndClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.company_reg = {
            65001: {"group": "Citilink", "entity": "Citilink LLC", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
        }
        self.overlay: dict[int, dict[str, str]] = {}
        self.guard = frozenset({714})

    def test_01_confirmed_ru_corporate_asn(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "as-overview/data.json?resource=AS197489": {"data": {"holder": "VEB-AS VEB.RF", "announced": True}},
                "announced-prefixes/data.json?resource=AS197489": {"data": {"prefixes": [{"prefix": "195.218.183.0/24"}]}},
                "rir-stats-country/data.json?resource=AS197489": {"data": {"located_resources": [{"resource": "197489", "location": "RU"}]}},
                "rdap.db.ripe.net/autnum/197489": {
                    "name": "VEB-AS",
                    "entities": [
                        {
                            "handle": "ORG-SCBf2-RIPE",
                            "roles": ["registrant"],
                            "vcardArray": ["vcard", [
                                ["version", {}, "text", "4.0"],
                                ["fn", {}, "text", 'State Corporation Bank of Development "WEB.RF"'],
                                ["adr", {"label": "Moscow, Russian Federation"}, "text", ["", "", "", "", "", "", ""]],
                                ["email", {}, "text", "noc@veb.ru"],
                            ]],
                        }
                    ],
                },
                "whois/data.json?resource=AS197489": {"data": {"records": [[{"key": "org", "value": "ORG-SCBf2-RIPE"}]]}},
                "whois/data.json?resource=ORG-SCBf2-RIPE": {"data": {"records": [[{"key": "country", "value": "RU"}]]}},
                "whois/data.json?resource=195.218.183.0": {"data": {"records": [[{"key": "country", "value": "RU"}]]}},
                "peeringdb.com/api/net?asn=197489": {"data": [{"asn": 197489, "name": 'State Corporation Bank of Development "WEB.RF"', "website": "https://veb.ru", "info_type": "Enterprise"}]},
            }),
        )
        ev = collect_asn_evidence(
            197489,
            client=client,
            discovery_reasons=["Shared RIPE mnt-by handle MNT-RETNRU"],
            presumed_group="Citilink",
        )
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], ev["ipv6_prefixes"], _empty_coverage_sets())
        res = evaluate_candidate(ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res["organization_relationship"], "INDEPENDENT")
        self.assertNotEqual(res["proposed_group"], "Citilink")
        self.assertEqual(res["regional_affiliation"], "RU")
        self.assertEqual(res["ownership_confidence"], "HIGH")
        self.assertEqual(res["regional_confidence"], "HIGH")
        self.assertEqual(res["recommended_class"], "CORE_CORPORATE")
        self.assertEqual(res["lifecycle_status"], "AUTO_APPROVED")
        self.assertEqual(res["false_direct_risk"], "LOW")

    def test_02_confirmed_by_and_03_kz_asns(self):
        for asn, country, org in [(62197, "BY", "CJSC VTB Bank (Belarus)"), (65200, "KZ", "JSC Halyk Bank")]:
            ev = {
                "asn": asn,
                "holder": org,
                "org_name": org,
                "as_name": f"AS{asn}",
                "org_handle": f"ORG-{asn}-RIPE",
                "registration_country": country,
                "announced": True,
                "ipv4_prefixes": ["193.0.0.0/24"],
                "ipv6_prefixes": [],
                "country_signals": [
                    {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": country},
                    {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": country},
                ],
                "sources": ["ripestat:rir-stats-country", "ripestat:whois-org", "ripestat:announced-prefixes"],
                "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
                "discovery_reasons": ["Shared RIPE mnt-by handle TEST-MNT"],
                "presumed_group": "Citilink",
            }
            cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _empty_coverage_sets())
            res = evaluate_candidate(bind_fixture_claims(ev, independent_operator=True), coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
            self.assertEqual(res["regional_affiliation"], country)
            self.assertEqual(res["recommended_class"], "CORE_CORPORATE")
            self.assertEqual(res["lifecycle_status"], "AUTO_APPROVED")

    def test_05_matching_org_without_corporate_purpose_uses_shared_infra(self):
        ev = {
            "asn": 49612,
            "holder": "COGNITIVE-CLOUD-NET DDOS-GUARD LTD",
            "org_name": "DDOS-GUARD LTD",
            "as_name": "COGNITIVE-CLOUD-NET",
            "org_handle": "ORG-DL236-RIPE",
            "registration_country": "RU",
            "announced": True,
            "ipv4_prefixes": ["193.0.1.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
                {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            ],
            "sources": ["ripestat:rir-stats-country", "ripestat:whois-org", "ripestat:announced-prefixes"],
            "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
            "discovery_reasons": ["Shared RIPE org handle ORG-DL236-RIPE"],
            "presumed_group": "DDoS-Guard",
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _empty_coverage_sets())
        res = evaluate_candidate(ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res["organization_relationship"], "SAME_ORG")
        self.assertNotEqual(res["recommended_class"], "CORE_CORPORATE")

    def test_06_unknown_reg_country_with_sufficient_alternative_evidence(self):
        ev = {
            "asn": 65301,
            "holder": "Example Bank PJSC",
            "org_name": "Example Bank PJSC",
            "as_name": "EXBANK-AS",
            "org_handle": "ORG-EB1-RIPE",
            "registration_country": "UNKNOWN",
            "announced": True,
            "ipv4_prefixes": ["193.0.2.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "ripestat:prefix-whois:193.0.2.0/24", "family": "PREFIX_WHOIS", "country": "RU"},
                {"source": "peeringdb:website", "family": "PEERINGDB", "country": "RU"},
            ],
            "sources": ["ripestat:prefix-whois", "peeringdb:net", "ripestat:announced-prefixes"],
            "independent_families": ["PREFIX_WHOIS", "PEERINGDB", "BGP_ROUTING"],
            "discovery_reasons": [],
            "presumed_group": "",
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _empty_coverage_sets())
        res = evaluate_candidate(bind_fixture_claims(ev, independent_operator=True), coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res["registration_country"], "UNKNOWN")
        self.assertEqual(res["regional_affiliation"], "RU")
        self.assertEqual(res["regional_confidence"], "HIGH")
        self.assertEqual(res["lifecycle_status"], "AUTO_APPROVED")

    def test_07_unknown_country_without_sufficient_evidence_never_low_risk(self):
        ev = {
            "asn": 65302,
            "holder": "Mystery Network",
            "org_name": "",
            "as_name": "MYSTERY-AS",
            "org_handle": "",
            "registration_country": "UNKNOWN",
            "announced": True,
            "ipv4_prefixes": ["193.0.3.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [],
            "sources": ["ripestat:as-overview", "ripestat:announced-prefixes"],
            "independent_families": ["BGP_ROUTING"],
            "discovery_reasons": [],
            "presumed_group": "",
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _empty_coverage_sets())
        res = evaluate_candidate(ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res["regional_affiliation"], "UNKNOWN")
        self.assertEqual(res["false_direct_risk"], "UNKNOWN")
        self.assertEqual(res["lifecycle_status"], "EVIDENCE_INSUFFICIENT")

    def test_09_conflicting_sources_and_10_same_family_dedup(self):
        # Two sources from the SAME family (RIPE_DB_REGISTRATION) do NOT count as 2 independent families
        ev_single_fam = {
            "asn": 65303,
            "holder": "One Family Corp LLC",
            "org_name": "One Family Corp LLC",
            "as_name": "OFC-AS",
            "org_handle": "ORG-OFC-RIPE",
            "registration_country": "RU",
            "announced": True,
            "ipv4_prefixes": ["193.0.4.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
                {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            ],
            "sources": ["rdap:ripe-autnum", "ripestat:whois-org"],
            "independent_families": ["RIPE_DB_REGISTRATION"],
            "discovery_reasons": [],
            "presumed_group": "",
        }
        cov = compute_exact_dat_coverage(ev_single_fam["ipv4_prefixes"], [], _empty_coverage_sets())
        res_sf = evaluate_candidate(bind_fixture_claims(ev_single_fam), coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res_sf["regional_confidence"], "MEDIUM")
        self.assertEqual(res_sf["evidence_status"], "INSUFFICIENT")
        self.assertEqual(res_sf["lifecycle_status"], "EVIDENCE_INSUFFICIENT")

        # Conflicting countries
        ev_conflict = dict(ev_single_fam)
        ev_conflict["country_signals"] = [
            {"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            {"source": "ripestat:prefix-whois:193.0.4.0/24", "family": "PREFIX_WHOIS", "country": "NL"},
        ]
        ev_conflict["independent_families"] = ["RIPE_DB_REGISTRATION", "PREFIX_WHOIS"]
        res_cf = evaluate_candidate(bind_fixture_claims(ev_conflict), coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res_cf["evidence_status"], "CONFLICTING")
        self.assertEqual(res_cf["lifecycle_status"], "EVIDENCE_CONFLICTING")

    def test_f023_collector_conflict_and_stale_sources(self):
        client = BoundedHttpClient(
            min_interval=0.0, max_retries=0,
            fetcher=_mock_fetcher({
                "as-overview/data.json": {"data": {"holder": "Example Bank", "country": "RU"}},
                "announced-prefixes/data.json": {"data": {"prefixes": [{"prefix": "193.0.4.0/24"}]}},
                "rir-stats-country/data.json": {"data": {"located_resources": [
                    {"location": "RU"}, {"location": "NL"}]}},
                "rdap.db.ripe.net/autnum/": {"country": "RU", "name": "EXBANK"},
                "whois/data.json?resource=AS65303": {"data": {"records": [[
                    {"key": "country", "value": "RU"}, {"key": "country", "value": "BY"}]]}},
                "peeringdb.com/api/net": {"data": [{"asn": 65304, "name": "Example Bank", "website": "https://example.ru"}]},
            }),
        )
        evidence = collect_asn_evidence(65303, client=client,
                                       evidence_sources=["peeringdb:net", "ripe-db:inverse-org:ORG-TEST-RIPE"])
        diag = evidence["source_independence"]
        self.assertEqual(diag["regional"]["status"], "CONFLICT")
        self.assertEqual(diag["regional"]["effective_independent_count"], 0)
        self.assertNotIn("peeringdb:net", evidence["sources"])
        self.assertIn("ripe-db:inverse-org:ORG-TEST-RIPE", evidence["discovery_sources"])

    def test_f023_registration_lineage_and_claim_binding(self):
        ev = {
            "asn": 65303, "holder": "Example Bank", "org_name": "Example Bank",
            "registration_country": "RU", "ipv4_prefixes": ["193.0.4.0/24"],
            "sources": ["rdap:ripe-autnum", "ripestat:prefix-whois"],
            "country_signals": [
                {"source": "rdap:ripe-autnum", "country": "RU"},
                {"source": "ripestat:prefix-whois:193.0.4.0/24", "country": "RU"},
            ],
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _empty_coverage_sets())

        def evaluate(item):
            return evaluate_candidate(item, coverage=cov, company_registry={},
                                      overlay_registry={}, global_guard_asns=self.guard)

        correlated = evaluate(bind_fixture_claims(ev))
        diag = correlated["decision_record"]["source_independence"]
        self.assertEqual(diag["raw_source_count"], 2)
        self.assertEqual(diag["effective_independent_count"], 1)
        self.assertEqual(diag["regional"]["effective_independent_count"], 1)
        self.assertNotEqual(correlated["lifecycle_status"], "AUTO_APPROVED")
        unbound = evaluate(ev)
        self.assertEqual(unbound["regional_confidence"], "UNKNOWN")
        self.assertIn("MISSING_PROVENANCE", {
            d["collapsed_reason"] for d in unbound["decision_record"]["source_independence"]["regional"]["collapsed_sources"]
        })
        positive = evaluate(bind_fixture_claims(ev, independent_operator=True))
        self.assertEqual(positive["lifecycle_status"], "AUTO_APPROVED")
        self.assertEqual(positive["decision_record"]["source_independence"]["regional"]["effective_independent_count"], 2)
        conflict = dict(ev)
        conflict["country_signals"] = [ev["country_signals"][0],
                                       {**ev["country_signals"][1], "country": "NL"}]
        self.assertEqual(evaluate(bind_fixture_claims(conflict))["evidence_status"], "CONFLICTING")

    def test_16_17_global_guard_and_as714_rejected_and_18_inactive_asn(self):
        cov = compute_exact_dat_coverage([], [], _empty_coverage_sets())
        ev_714 = {
            "asn": 714, "holder": "Apple Inc.", "org_name": "Apple Inc.", "registration_country": "US",
            "ipv4_prefixes": [], "ipv6_prefixes": [], "country_signals": [], "sources": ["ripestat:as-overview"],
            "independent_families": ["BGP_ROUTING"],
        }
        res_714 = evaluate_candidate(ev_714, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res_714["lifecycle_status"], "REJECTED_POLICY")
        self.assertEqual(res_714["recommended_class"], "GLOBAL_GUARD_REJECT")

        ev_inactive = {
            "asn": 56852,
            "holder": "Aquaphor-AS AQUAPHOR LLC",
            "org_name": "AQUAPHOR LLC",
            "as_name": "Aquaphor-AS",
            "org_handle": "ORG-AL123-RIPE",
            "registration_country": "RU",
            "announced": False,
            "ipv4_prefixes": [],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
                {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            ],
            "sources": ["ripestat:rir-stats-country", "ripestat:whois-org", "ripestat:announced-prefixes"],
            "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
        }
        res_inact = evaluate_candidate(bind_fixture_claims(ev_inactive, independent_operator=True), coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard)
        self.assertEqual(res_inact["announcement_status"], "INACTIVE")
        self.assertEqual(res_inact["lifecycle_status"], "INACTIVE_MONITORING")


class ExactDatCoverageTests(unittest.TestCase):
    def test_20_to_29_exact_ipv4_ipv6_overlap_zero_gain_and_exclusions(self):
        sets = {
            "ru": IntervalSet([
                ipaddress.ip_network("195.218.183.0/24"),  # fully covers /24
                ipaddress.ip_network("198.51.100.0/25"),   # half of 198.51.100.0/24
                ipaddress.ip_network("2001:db8:1::/48"),   # fully covers /48
                ipaddress.ip_network("2001:db8:2::/49"),   # half of /48
            ]),
            "private": IntervalSet([ipaddress.ip_network("10.0.0.0/8")]),
            "hard": IntervalSet([ipaddress.ip_network("198.51.100.128/26")]),
            "admission": IntervalSet([]),
        }
        cov = compute_exact_dat_coverage(
            ["195.218.183.0/24", "198.51.100.0/24", "198.51.100.0/25", "192.0.2.0/24"],
            ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db9::/32"],
            sets,
        )
        # Overlapping 198.51.100.0/24 + /25 must NOT double count (256 + 256 + 256 = 768)
        self.assertEqual(cov["announced_v4_ips"], 768)
        self.assertEqual(cov["covered_v4_ips"], 256 + 128)
        self.assertEqual(cov["uncovered_v4_ips"], 128 + 256)
        self.assertEqual(cov["hard_exclusion_overlap_v4_ips"], 64)
        self.assertEqual(cov["potentially_admissible_v4_ips"], 128 + 256 - 64)
        # Exact 128-bit IPv6 integer math (no precision loss on /32 = 2^96)
        expected_ann_v6 = (1 << 80) + (1 << 80) + (1 << 96)
        expected_cov_v6 = (1 << 80) + (1 << 79)
        self.assertEqual(int(cov["announced_v6_ips"]), expected_ann_v6)
        self.assertEqual(int(cov["covered_v6_ips"]), expected_cov_v6)
        self.assertEqual(int(cov["uncovered_v6_ips"]), expected_ann_v6 - expected_cov_v6)

        # Zero gain case
        cov_zero = compute_exact_dat_coverage(["195.218.183.0/24"], ["2001:db8:1::/48"], sets)
        self.assertEqual(cov_zero["uncovered_v4_ips"], 0)
        self.assertEqual(int(cov_zero["uncovered_v6_ips"]), 0)
        self.assertTrue(cov_zero["zero_gain_protected_shift"])

    def test_exact_exclusions_union_does_not_double_count_or_subtract_covered_ru(self):
        sets = {
            "ru": IntervalSet([ipaddress.ip_network("198.51.100.0/25")]),
            "private": IntervalSet([ipaddress.ip_network("198.51.100.128/26")]),
            "hard": IntervalSet([ipaddress.ip_network("198.51.100.0/26"),
                                 ipaddress.ip_network("198.51.100.160/27")]),
            "admission": IntervalSet([ipaddress.ip_network("198.51.100.160/27")]),
        }
        value = compute_exact_dat_coverage(["198.51.100.0/24"], [], sets)
        self.assertEqual(value["uncovered_v4_ips"], 128)
        self.assertEqual(value["potentially_admissible_v4_ips"], 64)


class QueueRotationAndResilienceTests(unittest.TestCase):
    def test_30_31_32_33_43_fair_queue_over_50_and_state_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            state = load_research_state(state_path)
            now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
            # Enqueue 75 candidates including high ASN numbers
            for i in range(75):
                asn = 200000 + i * 100
                state["candidates"][str(asn)] = {
                    "asn": asn,
                    "lifecycle_status": "NEW",
                    "first_seen_at": now.isoformat(),
                    "recheck_attempts": 0,
                }
            batch1 = select_research_batch(state, max_items=50, now=now)
            self.assertEqual(len(batch1), 50)
            for asn in batch1:
                state["candidates"][str(asn)]["lifecycle_status"] = "EVIDENCE_INSUFFICIENT"
                state["candidates"][str(asn)]["next_recheck_at"] = next_recheck_timestamp(0, now=now)

            # Second run picks the remaining 25 high-numbered candidates without losing them
            batch2 = select_research_batch(state, max_items=50, now=now)
            self.assertEqual(len(batch2), 25)
            self.assertTrue(set(batch1).isdisjoint(set(batch2)))

            save_research_state(state_path, state)
            reloaded = load_research_state(state_path)
            self.assertEqual(len(reloaded["candidates"]), 75)

            # After backoff elapses, deferred candidates become eligible for recheck
            later = now + timedelta(days=2)
            batch3 = select_research_batch(reloaded, max_items=50, now=later)
            self.assertEqual(len(batch3), 50)

    def test_36_37_source_unavailable_and_malformed_json(self):
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "as-overview/data.json": b"{broken json",
                "announced-prefixes/data.json": urllib.error.URLError("timeout"),
            }),
        )
        ev = collect_asn_evidence(65400, client=client)
        self.assertTrue(ev["errors"])
        cov = compute_exact_dat_coverage([], [], _empty_coverage_sets())
        res = evaluate_candidate(ev, coverage=cov, company_registry={}, overlay_registry={}, global_guard_asns=frozenset())
        self.assertIn(res["lifecycle_status"], {"SOURCE_UNAVAILABLE", "EVIDENCE_INSUFFICIENT"})

    def test_30_discovery_enqueues_more_than_50_without_dropping(self):
        objects = [
            {"primary-key": {"attribute": [{"value": f"AS{210000 + i}"}]}, "attributes": {"attribute": [{"name": "as-name", "value": f"CORP-{i}"}]}}
            for i in range(60)
        ]
        client = BoundedHttpClient(
            min_interval=0.0,
            max_retries=0,
            fetcher=_mock_fetcher({
                "search.json": {"objects": {"object": objects}},
                "as-overview": {"data": {"holder": "Corp LLC", "announced": True}},
                "announced-prefixes": {"data": {"prefixes": []}},
            }),
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "research_state.json"
            disc = discover_candidate_asns(
                company_registry={65001: {"group": "G", "entity": "E (ORG-G1-RIPE)", "evidence": "https://example.test"}},
                overlay_registry={},
                global_guard_asns=frozenset({714}),
                client=client,
                research_state_path=state_path,
                max_research=30,
            )
            self.assertEqual(disc["queued_total"], 60)
            self.assertEqual(disc["candidates_total"], 30)
            state = load_research_state(state_path)
            self.assertEqual(len(state["candidates"]), 60)


if __name__ == "__main__":
    unittest.main()
