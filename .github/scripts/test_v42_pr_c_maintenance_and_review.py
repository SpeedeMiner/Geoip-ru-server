#!/usr/bin/env python3
"""Comprehensive deterministic regression tests for PR C (maintenance actions, 10-registry review schedule, safety & scheduling)."""
from __future__ import annotations

import csv
import ipaddress
import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

from test_v42_stage_c_review_schedule import SNAPSHOT, cdn_probe

from v42_admission_pr import publish_maintenance_pr
from v42_asn_admission import (
    DEFAULT_MAX_BATCH_ASNS,
    plan_admission_batch,
    validate_candidate_for_admission,
)
from v42_asn_audit import BoundedHttpClient, main as asn_audit_main
from test_v42_asn_research import approved_decision_claims, bind_fixture_claims
from v42_asn_research import (
    RULES_VERSION,
    IntervalSet,
    SourceUnavailableError,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
    load_research_state,
)
from v41_static_overrides import HEADER, read_overrides
from v42_maintenance_actions import (
    actions_from_findings_state,
    actions_from_review_report,
    apply_maintenance_plan,
    build_maintenance_action,
    load_maintenance_state,
    plan_maintenance_batch,
    reconcile_maintenance_state,
    resolve_asn_action_conflicts,
    validate_maintenance_action,
)
from v42_review_schedule import (
    DATE_SPECS,
    REGISTRY_INVESTIGATORS,
    audit_review_dates,
    investigate_corporate_byoip_entry,
    investigate_ipv6_exclusion_entry,
    investigate_legacy_retention_entry,
    investigate_reachable_cdn_entry,
    investigate_regional_exclusion_entry,
    investigate_reviewed_unreachable_entry,
    investigate_routing_fixture_entry,
    investigate_static_override_entry,
    investigate_temporary_retention_entry,
    investigate_verified_service_overlay_entry,
    load_review_state,
    retention_review_window,
)
from v42_state_sync import merge_maintenance_actions_states, merge_review_states

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
REPO_DATA = REPO_ROOT / ".github" / "data"
REPO_TXT = REPO_ROOT / "geoip_RU_company_asns.txt"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"


def _mock_client(responses: dict[str, dict | Exception]) -> BoundedHttpClient:
    def fetch(url: str, _timeout: float) -> bytes:
        for needle, payload in responses.items():
            if needle in url:
                if isinstance(payload, Exception):
                    raise payload
                return json.dumps(payload).encode("utf-8")
        return json.dumps({"data": {}}).encode("utf-8")

    return BoundedHttpClient(min_interval=0.0, max_retries=0, fetcher=fetch)


def _setup_full_data_dir(root: Path) -> tuple[Path, Path]:
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    for fname in (
        *(spec[0] for spec in DATE_SPECS),
        "geoip_RU_company_asns.tsv",
        "geoip_RU_company_asn_policy.tsv",
        "v41-global-infrastructure-asns.tsv",
        "v41-reviewed-operator-prefixes.tsv",
        "v41-reviewed-rkn-ip-records.tsv",
    ):
        src = REPO_DATA / fname
        if src.is_file():
            shutil.copy2(src, data_dir / fname)
    txt_path = root / "geoip_RU_company_asns.txt"
    shutil.copy2(REPO_TXT, txt_path)
    return data_dir, txt_path


def _make_approved_candidate(
    asn: int,
    *,
    rec_class: str = "CORE_CORPORATE",
    v4_prefixes: list[str] | None = None,
    v6_prefixes: list[str] | None = None,
    uncov_v4: int = 256,
    announced_v4_ips: int | None = None,
    fetched_at: str,
    coverage_missing: bool = False,
) -> dict:
    cov = {"uncovered_v4_ips": uncov_v4, "uncovered_v6_ips": "0"}
    if announced_v4_ips is not None:
        cov["announced_v4_ips"] = announced_v4_ips
    if coverage_missing:
        cov = {}
    return {
        "asn": asn,
        "organization": f"Corp {asn} LLC",
        "proposed_group": f"Corp{asn}",
        "organization_relationship": "INDEPENDENT",
        "registration_country": "RU",
        "regional_affiliation": "RU",
        "ownership_confidence": "HIGH",
        "regional_confidence": "HIGH",
        "infrastructure_confidence": "HIGH",
        "infrastructure_type": "CORPORATE" if rec_class == "CORE_CORPORATE" else "CLOUD",
        "false_direct_risk": "LOW",
        "evidence_status": "SUFFICIENT",
        "announcement_status": "ACTIVE",
        "recommended_class": rec_class,
        "lifecycle_status": "AUTO_APPROVED",
        "active_ipv4_prefixes": ["193.0.0.0/24"] if v4_prefixes is None else v4_prefixes,
        "active_ipv6_prefixes": [] if v6_prefixes is None else v6_prefixes,
        "coverage": cov,
        "decision_record": {
            **approved_decision_claims(asn, fetched_at, f"Corp {asn} LLC"),
            "fetched_at": fetched_at,
            "conflicts": [],
            "mandatory_source_errors": [],
            "rules_version": RULES_VERSION,
        },
    }


class ReviewScheduleAllTenRegistriesTests(unittest.TestCase):
    def test_temporary_retention_absolute_48h_boundary(self):
        due = date(2026, 12, 10)
        start = datetime(2026, 12, 10, tzinfo=timezone.utc)
        cases = ((-1, "ACTIVE", False), (0, "DUE", True), (172799, "DUE", True),
                 (172800, "EXPIRED", False), (172801, "EXPIRED", False))
        for seconds, expected_state, open_window in cases:
            with self.subTest(seconds=seconds):
                result = retention_review_window(due, now=start + timedelta(seconds=seconds))
                self.assertEqual(result["retention_state"], expected_state)
                self.assertEqual(result["hold_window_open"], open_window)
                self.assertFalse(result["hold_authorized"], "date-only registry does not prove prior scope or evidence validity")
                self.assertEqual(result["hold_deadline"], "2026-12-12T00:00:00+00:00")
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            retention_review_window(due, now=datetime(2026, 12, 10))

    def test_temporary_retention_repeated_outage_does_not_move_deadline(self):
        prefix = "156.224.80.0/24"
        filename = "v41-temporary-release-retention.tsv"
        client = _mock_client({"prefix-overview/data.json": SourceUnavailableError("test outage")})
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, _ = _setup_full_data_dir(Path(tmp))
            (data_dir / filename).write_text("prefix\tprevious_release\treview_on\n" + f"{prefix}\t{'a' * 40}\t2026-12-10\n", encoding="utf-8")
            state_path = Path(tmp) / "state.json"
            only_retention = tuple(spec for spec in DATE_SPECS if spec[0] == filename)
            with mock.patch("v42_review_schedule.DATE_SPECS", only_retention):
                for day, expected in ((10, "DUE"), (11, "DUE"), (12, "EXPIRED"), (13, "EXPIRED")):
                    report = audit_review_dates(data_dir, as_of=date(2026, 12, day), review_state_path=state_path, client=client, force_recheck=True)
                    entry = load_review_state(state_path)["entries"][f"{filename}:{prefix}"]
                    self.assertEqual(entry["retention_state"], expected)
                    self.assertEqual(entry["hold_started_at"], "2026-12-10T00:00:00+00:00")
                    self.assertEqual(entry["first_failed_at"], "2026-12-10T00:00:00+00:00")
                    self.assertEqual(entry["hold_deadline"], "2026-12-12T00:00:00+00:00")
                    self.assertFalse(entry["hold_authorized"])
                    self.assertEqual(report["proposed_maintenance_actions"], [])
                    self.assertNotEqual(report["status"], "PASS")
            self.assertEqual(entry["attempts"], 4)

    def test_retention_first_failure_merge_keeps_earliest_and_unknown(self):
        key = "v41-temporary-release-retention.tsv:156.224.80.0/24"

        def state(first, checked):
            entry = {"checked_at": checked, "decision": "EVIDENCE_INSUFFICIENT"}
            if first != "legacy":
                entry["first_failed_at"] = first
            return {"entries": {key: entry}}

        early = "2026-12-10T01:00:00+00:00"
        late = "2026-12-11T01:00:00+00:00"
        for other, expected in (
            (late, early), ("legacy", None), (None, None),
            ("2026-12-10T01:00:00", None), ("2026-12-10T01:00:00+01:00", None),
            ("2026-12-12T01:00:00+00:00", None),
        ):
            with self.subTest(other=other):
                for left, right in ((state(early, early), state(other, late)),
                                    (state(other, late), state(early, early))):
                    entry = merge_review_states(left, right)["entries"][key]
                    self.assertEqual(entry["first_failed_at"], expected)
                    self.assertEqual(entry["checked_at"], late)

    def test_temporary_retention_metadata_cannot_renew_or_override_guard(self):
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        client = _mock_client({
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 65001}], "announced": True}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "RU"}]}},
        })
        args = {"prefix": "156.224.80.0/24", "client": client, "dat_ru_set": None, "now": now}
        result = investigate_temporary_retention_entry(**args, global_guard_asns=frozenset())
        self.assertEqual(result["decision"], "EVIDENCE_INSUFFICIENT")
        self.assertNotIn("recommended_next_review", result)
        result = investigate_temporary_retention_entry(**args, global_guard_asns=frozenset(), fixed_input_without_retention_covered=True)
        self.assertEqual(result["decision"], "REDUNDANT_RETENTION")
        result = investigate_temporary_retention_entry(**args, global_guard_asns=frozenset({65001}), fixed_input_without_retention_covered=True)
        self.assertEqual(result["status"], "GLOBAL_GUARD_CONFLICT")
        self.assertTrue(result["requires_fixed_input_comparison"])

    def test_all_10_registries_have_real_investigators_and_execute(self):
        self.assertEqual(set(REGISTRY_INVESTIGATORS), {s[0] for s in DATE_SPECS})
        now = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)
        dat_set = IntervalSet([
            ipaddress.ip_network("45.148.65.0/24"),
            ipaddress.ip_network("77.88.8.8/32"),
            ipaddress.ip_network("198.51.100.0/24"),
        ])
        client = _mock_client({
            "as-overview/data.json": {"data": {"holder": "CORP-RU", "announced": True}},
            "announced-prefixes/data.json": {"data": {"prefixes": [{"prefix": "198.51.100.0/24"}]}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "RU"}]}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 65001}], "announced": True}},
            "whois/data.json": {"data": {"records": [[{"key": "descr", "value": "ExampleCorp"}]]}},
            "rpki-validation/data.json": {"data": {"status": "valid"}},
        })
        guard = frozenset({714})
        comp = {65001: {"group": "ExampleCorp", "entity": "ExampleCorp LLC", "evidence": ""}}

        r1 = investigate_legacy_retention_entry(prefix="156.224.80.0/24", client=client, dat_ru_set=dat_set, now=now)
        self.assertEqual(r1["decision"], "HISTORICAL_REVIEW_COMPLETED")

        r2 = investigate_temporary_retention_entry(
            prefix="198.51.100.0/24", client=client, dat_ru_set=dat_set, global_guard_asns=guard,
            fixed_input_without_retention_covered=True, now=now,
        )
        self.assertEqual(r2["decision"], "REDUNDANT_RETENTION")

        r3 = investigate_static_override_entry(
            cidr="45.148.65.0/24", asn_str="AS65001", client=client, dat_ru_set=dat_set,
            company_registry=comp, global_guard_asns=guard, now=now,
        )
        self.assertEqual(r3["decision"], "RETAIN_AND_RENEW")

        r4 = investigate_corporate_byoip_entry(
            prefix="198.51.100.0/24", company="ExampleCorp", client=client, dat_ru_set=dat_set,
            company_registry=comp, global_guard_asns=guard, now=now,
        )
        self.assertEqual(r4["decision"], "RETAIN_AND_RENEW")

        # Reachable CDN without RF probe -> EVIDENCE_INSUFFICIENT (REGIONAL_PROBE_REQUIRED)
        r5_no_probe = investigate_reachable_cdn_entry(
            address="8.8.8.8", provider="RU-CDN", client=client, regional_probe=None, now=now,
        )
        self.assertEqual(r5_no_probe["decision"], "EVIDENCE_INSUFFICIENT")
        self.assertEqual(r5_no_probe["status"], "REGIONAL_PROBE_REQUIRED")

        r5_with_probe = investigate_reachable_cdn_entry(
            address="8.8.8.8", provider="RU-CDN", client=client,
            regional_probe=cdn_probe(now), snapshot=SNAPSHOT, now=now,
        )
        self.assertEqual(r5_with_probe["decision"], "RETAIN_AND_RENEW")

        # Reviewed unreachable: announced in BGP without RF probe -> REGIONAL_PROBE_REQUIRED
        r6_no_probe = investigate_reviewed_unreachable_entry(
            cidr="198.51.100.0/24", kind="IP_LAYER_BLOCK", client=client, regional_probe=None, now=now,
        )
        self.assertEqual(r6_no_probe["status"], "REGIONAL_PROBE_REQUIRED")

        r7 = investigate_routing_fixture_entry(
            service="Yandex DNS", address="77.88.8.8", expected="DIRECT", client=client,
            dat_ru_set=dat_set, global_guard_asns=guard, now=now,
        )
        self.assertEqual(r7["decision"], "RETAIN_AND_RENEW")

        r8 = investigate_regional_exclusion_entry(
            prefix="31.204.8.0/21", origin_asn="AS209372", client=client, now=now,
        )
        self.assertEqual(r8["decision"], "UPDATE_REQUIRED")

        r9 = investigate_ipv6_exclusion_entry(
            prefix="2a0b:4e07:6300::/48", origin_asn="AS218750", client=client, now=now,
        )
        self.assertEqual(r9["decision"], "UPDATE_REQUIRED")

        r10 = investigate_verified_service_overlay_entry(
            asn_str="AS200449", service="Qrator Labs", excluded_prefixes="-",
            client=client, global_guard_asns=guard, now=now,
        )
        self.assertEqual(r10["decision"], "RETAIN_AND_RENEW")

    def test_aged_overdue_due_soon_budget_and_missing_corrupted_registry_fail_closed(self):
        client = _mock_client({
            "as-overview/data.json": {"data": {"holder": "CORP", "announced": True}},
            "announced-prefixes/data.json": {"data": {"prefixes": [{"prefix": "198.51.100.0/24"}]}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "NL"}]}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 209372}], "announced": True}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, _ = _setup_full_data_dir(Path(tmp))
            state_path = Path(tmp) / "review_state.json"

            # 1. Missing mandatory registry -> never PASS (status=INCOMPLETE)
            (data_dir / "v41-routing-fixtures.tsv").unlink()
            rep_missing = audit_review_dates(
                data_dir, as_of=date(2026, 12, 8), review_state_path=state_path, client=client, max_investigations=5,
            )
            self.assertEqual(rep_missing["status"], "INCOMPLETE")
            self.assertEqual(rep_missing["counts"]["MISSING_FILE"], 1)

            # Restore routing fixtures, corrupt temporary retention header -> INCOMPLETE
            shutil.copy2(REPO_DATA / "v41-routing-fixtures.tsv", data_dir / "v41-routing-fixtures.tsv")
            (data_dir / "v41-temporary-release-retention.tsv").write_text("bad_col\n", encoding="utf-8")
            rep_corrupt = audit_review_dates(
                data_dir, as_of=date(2026, 12, 8), review_state_path=state_path, client=client, max_investigations=5,
            )
            self.assertEqual(rep_corrupt["status"], "INCOMPLETE")
            self.assertEqual(rep_corrupt["counts"]["CORRUPTED_FILE"], 1)

            # Restore clean file and run on 2027-03-01 where AGED (>90d) items exist, with tight budget=2
            shutil.copy2(REPO_DATA / "v41-temporary-release-retention.tsv", data_dir / "v41-temporary-release-retention.tsv")
            rep_aged = audit_review_dates(
                data_dir, as_of=date(2027, 3, 1), review_state_path=state_path, client=client, max_investigations=2,
            )
            self.assertGreater(rep_aged["counts"]["AGED"], 0)
            self.assertGreater(rep_aged["counts"]["DEFERRED_BUDGET"], 0)
            self.assertEqual(len(rep_aged["investigations"]), 2)
            self.assertNotEqual(rep_aged["status"], "PASS")

    def test_no_mechanical_renewal_without_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, _ = _setup_full_data_dir(Path(tmp))
            state_path = Path(tmp) / "review_state.json"
            rep = audit_review_dates(
                data_dir, as_of=date(2027, 2, 16), review_state_path=state_path, client=None, investigate_due=False,
            )
            self.assertEqual(rep["proposed_maintenance_actions"], [])
            self.assertNotEqual(rep["status"], "PASS")



class StaticOverrideLifecycleTests(unittest.TestCase):
    def test_review_accepts_header_only_but_rejects_missing_or_corrupt(self):
        header = "\t".join(HEADER) + "\n"
        filename = "v41-static-overrides.tsv"
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, _ = _setup_full_data_dir(Path(tmp))
            path = data_dir / filename
            path.write_text(header, encoding="utf-8")
            def audit():
                report = audit_review_dates(data_dir, as_of=date(2026, 12, 12), investigate_due=False)
                return report, next(row for row in report["files"] if row["file"] == filename)
            report, row = audit()
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["rows"], 0)
            self.assertNotEqual(report["status"], "INCOMPLETE")
            for content in ("", "# comment only\n", "bad\n", header + "192.0.2.0/24\tAS123\t\t2026-11-16\t2027-01-01\n"):
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    report, row = audit()
                    self.assertEqual(row["status"], "CORRUPTED_FILE")
                    self.assertEqual(report["status"], "INCOMPLETE")
            path.unlink()
            report, row = audit()
            self.assertEqual(row["status"], "MISSING_FILE")
            self.assertEqual(report["status"], "INCOMPLETE")

    def test_remove_last_pin_requires_both_evidence_gates_and_writes_header_only(self):
        filename = "v41-static-overrides.tsv"
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt = _setup_full_data_dir(Path(tmp))
            path = data_dir / filename
            original = {"cidr": "192.0.2.0/24", "asn": "AS212066", "reason": "fixture",
                        "added_date": "2026-11-16", "review_after": "2027-01-01"}
            header = "\t".join(HEADER) + "\n"
            initial = header + "\t".join(original[key] for key in HEADER) + "\n"
            path.write_text(initial, encoding="utf-8")
            def plan(results):
                action = build_maintenance_action(
                    action_type="REMOVE_STALE_RULE", target_file=filename, original_record=original,
                    proposed_record={}, reason="fixture removal", subject_asn=212066, now=now,
                    requires_fixed_input_comparison=True, mandatory_check_results=results,
                )
                return plan_maintenance_batch([action], data_dir=data_dir, company_txt_path=txt, now=now)
            for results in ({}, {"fixed_input_comparison": "PASS"}, {"bgp_loss_resilient": "PASS"}):
                with self.subTest(results=results):
                    self.assertFalse(plan(results)["has_changes"])
                    self.assertEqual(path.read_text(encoding="utf-8"), initial)
            accepted = plan({"fixed_input_comparison": "PASS", "bgp_loss_resilient": "PASS"})
            self.assertTrue(accepted["has_changes"])
            self.assertEqual(accepted["updated_contents"][filename], header)
            bad_plan = dict(accepted, updated_contents={filename: ""})
            with self.assertRaises(ValueError):
                apply_maintenance_plan(bad_plan, {}, data_dir=data_dir, company_txt_path=txt,
                                       state_path=Path(tmp) / "state.json", now=now)
            self.assertEqual(path.read_text(encoding="utf-8"), initial)
            self.assertTrue(apply_maintenance_plan(accepted, {}, data_dir=data_dir, company_txt_path=txt,
                                                   state_path=Path(tmp) / "state.json", now=now))
            self.assertEqual(path.read_text(encoding="utf-8"), header)
            self.assertEqual(read_overrides(path), {})


class LegacyRetentionDurabilityTests(unittest.TestCase):
    def test_legacy_retention_survives_2026_12_17_cache_loss_concurrent_merge_and_routes_new_evidence(self):
        client = _mock_client({
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 17561}], "announced": True}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "SC"}]}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, _ = _setup_full_data_dir(Path(tmp))
            orig_legacy_text = (data_dir / "v41-legacy-retention.tsv").read_text(encoding="utf-8")
            review_state_path = Path(tmp) / "review_state.json"
            research_state_path = Path(tmp) / "research_state.json"

            # 1. After 2026-12-17 -> all 6 complete once
            r1 = audit_review_dates(
                data_dir, as_of=date(2026, 12, 18), review_state_path=review_state_path, client=client,
            )
            self.assertEqual(r1["counts"]["HISTORICAL_COMPLETED"], 6)
            self.assertEqual(r1["status"], "PASS")
            self.assertEqual(r1["proposed_maintenance_actions"], [])

            # 2. Concurrent state merge where a stale worker wrote SOURCE_UNAVAILABLE must NOT overwrite HISTORICAL_REVIEW_COMPLETED
            saved = load_review_state(review_state_path)
            concurrent = {
                "schema": "v42-review-state-v1",
                "entries": {
                    "v41-legacy-retention.tsv:156.224.80.0/24": {
                        "status": "SOURCE_UNAVAILABLE",
                        "decision": "EVIDENCE_INSUFFICIENT",
                        "checked_at": "2099-01-01T00:00:00+00:00",
                    }
                },
            }
            merged = merge_review_states(concurrent, saved)
            self.assertEqual(
                merged["entries"]["v41-legacy-retention.tsv:156.224.80.0/24"]["status"],
                "HISTORICAL_REVIEW_COMPLETED",
            )

            # 3. Repeated run on 2027-06-01 with new independent evidence routes ASN to research_state without touching TSV
            r2 = audit_review_dates(
                data_dir,
                as_of=date(2027, 6, 1),
                review_state_path=review_state_path,
                research_state_path=research_state_path,
                client=None,
                new_legacy_evidence={"156.224.80.0/24": {"asn": "AS65990", "source_evidence": "https://rdap.db.ripe.net/autnum/65990"}},
            )
            self.assertEqual(r2["counts"]["HISTORICAL_COMPLETED"], 6)
            legacy_fs = [f for f in r2["files"] if f["file"] == "v41-legacy-retention.tsv"][0]
            self.assertEqual(legacy_fs["counts"]["OVERDUE"], 0)
            self.assertEqual(legacy_fs["status"], "PASS")
            self.assertEqual((data_dir / "v41-legacy-retention.tsv").read_text(encoding="utf-8"), orig_legacy_text)
            r_state = load_research_state(research_state_path)
            self.assertIn("65990", r_state["candidates"])
            self.assertEqual(r_state["candidates"]["65990"]["lifecycle_status"], "NEW")


class YandexTurkey14StepCycleTests(unittest.TestCase):
    def test_yandex_turkey_full_14_step_cycle_before_and_after_due_soon(self):
        # Verify production file in repo still has real review_after=2027-02-16
        with (REPO_DATA / "v41-static-overrides.tsv").open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh, delimiter="\t"))
        self.assertTrue(all(r["review_after"] == "2027-02-16" for r in rows))

        client_yt = _mock_client({
            "as-overview/data.json?resource=AS212066": {"data": {"holder": "YANDEX-TR", "announced": True}},
            "announced-prefixes/data.json?resource=AS212066": {"data": {"prefixes": [{"prefix": "45.148.65.0/24"}, {"prefix": "2a14:48c6::/48"}]}},
            "rir-stats-country/data.json?resource=AS212066": {"data": {"located_resources": [{"location": "AE"}]}},
            "rdap.db.ripe.net/autnum/212066": {"name": "YANDEX-TR", "country": "AE", "entities": []},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 212066}], "announced": True}},
            "rpki-validation/data.json": {"data": {"status": "valid"}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path = _setup_full_data_dir(Path(tmp))
            review_state_path = Path(tmp) / "review_state.json"
            maint_state_path = Path(tmp) / "maint_state.json"

            # Before DUE_SOON (2027-02-01): OK, not due
            rep_before = audit_review_dates(
                data_dir, as_of=date(2027, 2, 1), review_state_path=review_state_path, client=client_yt,
            )
            yt_before = [x for x in rep_before["actionable_items"] if x["file"] == "v41-static-overrides.tsv"]
            self.assertEqual(yt_before, [])

            # On DUE_SOON (2027-02-02): full investigation -> RETAIN_AND_RENEW -> proposed action -> PR -> merge -> reconciled
            rep_due = audit_review_dates(
                data_dir, as_of=date(2027, 2, 2), review_state_path=review_state_path, client=client_yt,
            )
            yt_actions = [a for a in rep_due["proposed_maintenance_actions"] if a["target_file"] == "v41-static-overrides.tsv"]
            self.assertEqual(len(yt_actions), 2)
            self.assertEqual(yt_actions[0]["action_type"], "RENEW_REVIEW_DATE")
            self.assertEqual(yt_actions[0]["proposed_record"]["review_after"], "2027-05-03")

            base_sha = "a" * 40
            head_sha = "b" * 40
            merge_sha = "c" * 40
            canonical_actions = actions_from_review_report(
                {"proposed_maintenance_actions": yt_actions},
                base_sha=base_sha,
                now=datetime(2027, 2, 2, 12, 0, tzinfo=timezone.utc),
            )
            plan = plan_maintenance_batch(
                canonical_actions,
                data_dir=data_dir,
                company_txt_path=txt_path,
                base_sha=base_sha,
                now=datetime(2027, 2, 2, 12, 0, tzinfo=timezone.utc),
            )
            self.assertTrue(plan["has_changes"])
            self.assertEqual(plan["touched_files"], [".github/data/v41-static-overrides.tsv"])

            def fake_runner(cmd: list[str], cwd: Path, env: dict | None = None):
                if cmd[:3] == ["gh", "api", "repos/SpeedeMiner/Geoip-ru-server"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"permissions": {"push": True}}), stderr="")
                if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "origin/main":
                    return subprocess.CompletedProcess(cmd, 0, stdout=base_sha + "\n", stderr="")
                if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                    return subprocess.CompletedProcess(cmd, 0, stdout=head_sha + "\n", stderr="")
                if cmd[:3] == ["gh", "pr", "list"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
                if cmd[:3] == ["git", "diff", "--cached"]:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
                if cmd[:2] == ["git", "ls-remote"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if cmd[:3] == ["gh", "pr", "create"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/SpeedeMiner/Geoip-ru-server/pull/999\n", stderr="")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"number": 999, "url": "https://github.com/SpeedeMiner/Geoip-ru-server/pull/999", "baseRefOid": base_sha, "headRefOid": head_sha, "state": "OPEN"}), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            m_state = load_maintenance_state(maint_state_path)
            pub_res = publish_maintenance_pr(
                m_state,
                plan,
                repo="SpeedeMiner/Geoip-ru-server",
                token="test-token",
                repo_dir=Path(tmp),
                data_dir=data_dir,
                company_txt_path=txt_path,
                state_path=maint_state_path,
                runner=fake_runner,
                now=datetime(2027, 2, 2, 12, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(pub_res["status"], "PR_CREATED")
            self.assertTrue(pub_res["auto_merge_enabled"])

            rec_res = reconcile_maintenance_state(
                m_state,
                github_prs=[{"number": 999, "state": "MERGED", "mergeCommit": {"oid": merge_sha}}],
                current_main_sha=merge_sha,
                published_manifest={"source_commit": merge_sha},
                published_release_confirmed=True,
                state_path=maint_state_path,
                now=datetime(2027, 2, 3, 6, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(rec_res["actions"][0]["action"], "merged_published")
            with (data_dir / "v41-static-overrides.tsv").open(encoding="utf-8") as fh:
                updated_rows = list(csv.DictReader(fh, delimiter="\t"))
            self.assertTrue(all(r["review_after"] == "2027-05-03" for r in updated_rows))

    def test_yandex_turkey_zero_dat_delta_without_bgp_resilience_never_deletes_override(self):
        now = datetime(2027, 2, 16, 12, 0, tzinfo=timezone.utc)
        client_ru = _mock_client({
            "as-overview/data.json": {"data": {"holder": "YANDEX", "announced": True}},
            "announced-prefixes/data.json": {"data": {"prefixes": [{"prefix": "45.148.65.0/24"}]}},
            "rir-stats-country/data.json": {"data": {"located_resources": [{"location": "RU"}]}},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 212066}], "announced": True}},
        })
        res = investigate_static_override_entry(
            cidr="45.148.65.0/24",
            asn_str="AS212066",
            client=client_ru,
            dat_ru_set=IntervalSet([ipaddress.ip_network("45.148.65.0/24")]),
            company_registry={212066: {"group": "Yandex", "entity": "Yandex", "evidence": ""}},
            global_guard_asns=frozenset({714}),
            fixed_input_without_override_covered=True,
            bgp_loss_resilient=False,
            now=now,
        )
        self.assertEqual(res["decision"], "RETAIN_AND_RENEW")


class MaintenanceActionsAndConflictTests(unittest.TestCase):
    def test_all_action_types_conflicts_and_protected_file_rejection(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path = _setup_full_data_dir(Path(tmp))
            guard = frozenset({714})

            # 1. Protected immutable file & AS714 & protection weakening rejected
            bad_file = build_maintenance_action(
                action_type="REMOVE_STALE_RULE", target_file="v41-legacy-retention.tsv",
                original_record={"prefix": "156.224.80.0/24"}, proposed_record={}, reason="test", now=now,
            )
            ok, reason = validate_maintenance_action(bad_file, data_dir=data_dir, global_guard_asns=guard, now=now)
            self.assertFalse(ok)
            self.assertIn("protected_immutable_file", reason)

            bad_guard = build_maintenance_action(
                action_type="ADD_ASN", target_file="geoip_RU_company_asns.tsv",
                original_record={}, proposed_record={"asn": "AS714"}, reason="allow_as714", subject_asn=714, now=now,
            )
            ok2, _ = validate_maintenance_action(bad_guard, data_dir=data_dir, global_guard_asns=guard, now=now)
            self.assertFalse(ok2)

            # 2. Conflicting actions on same ASN -> CONFLICT_BLOCKED (never applied independently)
            a1 = build_maintenance_action(
                action_type="RECLASSIFY_POLICY_CLASS", target_file="geoip_RU_company_asn_policy.tsv",
                original_record={"asn": "AS24638", "policy_class": "CORE_CORPORATE", "group": "Rambler", "note": "n"},
                proposed_record={"asn": "AS24638", "policy_class": "SHARED_INFRA", "group": "Rambler", "note": "n"},
                reason="reclass shared", subject_asn=24638, now=now,
            )
            a2 = build_maintenance_action(
                action_type="ADD_LOCAL_CLOUD", target_file="geoip_RU_company_asn_policy.tsv",
                original_record={"asn": "AS24638", "policy_class": "CORE_CORPORATE", "group": "Rambler", "note": "n"},
                proposed_record={"asn": "AS24638", "policy_class": "SHARED_INFRA", "group": "Rambler", "note": "LOCAL_CLOUD"},
                reason="add local cloud", subject_asn=24638, now=now,
            )
            a3 = build_maintenance_action(
                action_type="RECLASSIFY_POLICY_CLASS", target_file="geoip_RU_company_asn_policy.tsv",
                original_record={"asn": "AS24638", "policy_class": "SHARED_INFRA", "group": "Rambler", "note": "n"},
                proposed_record={"asn": "AS24638", "policy_class": "CORE_CORPORATE", "group": "Rambler", "note": "n"},
                reason="reclass core", subject_asn=24638, now=now,
            )
            res_conf = resolve_asn_action_conflicts([a1, a2, a3])
            self.assertEqual(res_conf["accepted"], [])
            self.assertEqual(len(res_conf["blocked"]), 3)
            self.assertTrue(all(b["execution_status"] == "CONFLICT_BLOCKED" for b in res_conf["blocked"]))

            # 3. Compatible actions on different ASNs / same ASN (update group + reclassify) apply cleanly
            add_act = build_maintenance_action(
                action_type="ADD_ASN", target_file="geoip_RU_company_asns.tsv",
                original_record={},
                proposed_record={"asn": "AS65999", "group": "TestGroup", "entity": "Test Corp", "evidence": "https://rdap.db.ripe.net/autnum/65999"},
                reason="add verified asn", subject_asn=65999, now=now,
            )
            add_pol = build_maintenance_action(
                action_type="ADD_ASN", target_file="geoip_RU_company_asn_policy.tsv",
                original_record={},
                proposed_record={"asn": "AS65999", "policy_class": "CORE_CORPORATE", "group": "TestGroup", "note": "Dedicated"},
                reason="add policy", subject_asn=65999, now=now,
            )
            ov_act = build_maintenance_action(
                action_type="UPDATE_OVERLAY_EXCLUSIONS", target_file="v42-verified-service-overlay.tsv",
                original_record={"asn": "AS200449"},
                proposed_record={"asn": "AS200449", "excluded_prefixes": "93.184.216.0/24"},
                reason="add exclusion", subject_asn=200449, now=now,
            )
            plan = plan_maintenance_batch([add_act, add_pol, ov_act], data_dir=data_dir, company_txt_path=txt_path, now=now)
            self.assertTrue(plan["has_changes"])
            m_state = load_maintenance_state(None)
            bid = apply_maintenance_plan(plan, m_state, data_dir=data_dir, company_txt_path=txt_path, now=now)
            self.assertTrue(bid.startswith("mnt-"))
            self.assertIn("AS65999", (data_dir / "geoip_RU_company_asns.tsv").read_text(encoding="utf-8"))
            self.assertIn("93.184.216.0/24", (data_dir / "v42-verified-service-overlay.tsv").read_text(encoding="utf-8"))

            # 4. Findings -> actions conversion & state sync merge
            f_state = {
                "findings": {
                    "AS24638:POSSIBLE_MIXED_HOSTING": {
                        "asn": 24638, "status": "CONFIRMED", "recommended_action": "RECLASSIFY_SHARED_INFRA",
                        "resolution": "confirmed", "last_researched": now.isoformat(), "evidence_fingerprint": "abcd1234",
                    }
                }
            }
            f_acts = actions_from_findings_state(f_state, data_dir=data_dir, now=now)
            self.assertEqual(len(f_acts), 1)
            self.assertEqual(f_acts[0]["action_type"], "RECLASSIFY_POLICY_CLASS")

            merged_m = merge_maintenance_actions_states(m_state, {"schema": "v42-maintenance-actions-v1", "batches": {}, "actions": {}})
            self.assertIn(bid, merged_m["batches"])


class ResearchAndAdmissionSafetyV2Tests(unittest.TestCase):
    def test_v2_research_rules_and_admission_ipv6_and_protected_caps(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        guard = frozenset({714})

        # 1. PeeringDB Content is NOT third-party hosting -> CORE_CORPORATE allowed
        ev_content = {
            "asn": 65801, "holder": "MEDIA-TV", "org_name": "Example Media LLC", "as_name": "MEDIA-AS",
            "org_handle": "ORG-EM1-RIPE", "registration_country": "RU", "announced": True,
            "ipv4_prefixes": ["193.0.10.0/24"], "ipv6_prefixes": [], "peeringdb_type": "Content",
            "country_signals": [
                {"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
            ],
            "sources": ["rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes", "peeringdb:net"],
        }
        cov = compute_exact_dat_coverage(ev_content["ipv4_prefixes"], [], {"ru": IntervalSet(), "private": IntervalSet(), "hard": IntervalSet(), "admission": IntervalSet()})
        res_content = evaluate_candidate(bind_fixture_claims(ev_content, independent_operator=True), coverage=cov, company_registry={}, overlay_registry={}, global_guard_asns=guard)
        self.assertEqual(res_content["recommended_class"], "CORE_CORPORATE")

        # 2. Bare "cloud" keyword with org_name+org_handle still NEVER admits LOCAL_CLOUD without verified markers/PeeringDB
        ev_bare_cloud = {
            "asn": 65802, "holder": "SOME-CLOUD", "org_name": "Some Cloud", "as_name": "SOMECLOUD",
            "org_handle": "ORG-SC1-RIPE", "registration_country": "RU", "announced": True,
            "ipv4_prefixes": ["193.0.11.0/24"], "ipv6_prefixes": [], "peeringdb_type": "",
            "country_signals": [
                {"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
            ],
            "sources": ["rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes"],
        }
        res_cloud = evaluate_candidate(ev_bare_cloud, coverage=cov, company_registry={}, overlay_registry={}, global_guard_asns=guard)
        self.assertNotEqual(res_cloud["recommended_class"], "LOCAL_CLOUD")
        self.assertEqual(res_cloud["lifecycle_status"], "EVIDENCE_INSUFFICIENT")

        # 3. Mandatory source error is NEVER masked as SUFFICIENT
        failing_rir_client = _mock_client({
            "as-overview/data.json": {"data": {"holder": "BANK-RU", "announced": True}},
            "announced-prefixes/data.json": {"data": {"prefixes": [{"prefix": "193.0.12.0/24"}]}},
            "rir-stats-country/data.json": SourceUnavailableError("503"),
            "rdap.db.ripe.net/autnum/": {"name": "BANK-RU", "country": "RU", "entities": [{"handle": "ORG-BK1-RIPE", "vcardArray": ["vcard", [["fn", {}, "text", "Example Bank PJSC"]]]}]},
            "prefix-overview/data.json": {"data": {"asns": [{"asn": 65803}]}},
            "whois/data.json": {"data": {"records": [[{"key": "country", "value": "RU"}]]}},
        })
        ev_err = collect_asn_evidence(65803, client=failing_rir_client)
        self.assertTrue(ev_err["mandatory_source_errors"])
        res_err = evaluate_candidate(ev_err, coverage=cov, company_registry={}, overlay_registry={}, global_guard_asns=guard)
        self.assertNotEqual(res_err["evidence_status"], "SUFFICIENT")

        # 4. Admission gates: future timestamp, missing coverage, protected v4 cap on zero-delta CORE, IPv6 /24 width & volume, 25-ASN cap
        future_ts = (now + timedelta(days=2)).isoformat()
        now_ts = now.isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path = _setup_full_data_dir(Path(tmp))
            c_future = _make_approved_candidate(65810, fetched_at=future_ts)
            ok_f, r_f = validate_candidate_for_admission(c_future, company_registry={}, overlay_registry={}, global_guard_asns=guard, now=now)
            self.assertFalse(ok_f)
            self.assertEqual(r_f, "future_evidence_timestamp")

            c_nocov = _make_approved_candidate(65811, fetched_at=now_ts, coverage_missing=True)
            ok_nc, r_nc = validate_candidate_for_admission(c_nocov, company_registry={}, overlay_registry={}, global_guard_asns=guard, now=now)
            self.assertFalse(ok_nc)
            self.assertEqual(r_nc, "missing_or_incomplete_coverage_data")

            c_zero_huge = _make_approved_candidate(65812, rec_class="CORE_CORPORATE", uncov_v4=0, announced_v4_ips=2_000_000, fetched_at=now_ts)
            ok_zh, r_zh = validate_candidate_for_admission(c_zero_huge, company_registry={}, overlay_registry={}, global_guard_asns=guard, now=now)
            self.assertFalse(ok_zh)
            self.assertIn("exceeds_single_asn_protected_ipv4_budget", r_zh)

            c_v6_broad = _make_approved_candidate(65813, v4_prefixes=[], v6_prefixes=["2001:db8::/24"], uncov_v4=0, fetched_at=now_ts)
            ok_v6, r_v6 = validate_candidate_for_admission(c_v6_broad, company_registry={}, overlay_registry={}, global_guard_asns=guard, now=now)
            self.assertFalse(ok_v6)
            self.assertIn("ipv6_prefix_too_broad", r_v6)

            state = load_research_state(None)
            for asn in range(65900, 65930):
                state["candidates"][str(asn)] = _make_approved_candidate(asn, fetched_at=now_ts)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, now=now)
            self.assertEqual(len(plan["selected_asns"]), DEFAULT_MAX_BATCH_ASNS)
            self.assertEqual(len(plan["deferred"]), 5)


class SchedulingAndDueRecheckTests(unittest.TestCase):
    def test_schedules_preserved_and_daily_maintenance_workflow_uses_due_recheck(self):
        expected_crons = {
            "geoip-v41.yml": "45 3 * * *",
            "v42-production-health.yml": "30 4 * * *",
            "v42-quality-audit.yml": "17 3 * * 0",
            "v42-asn-auto-admission.yml": "45 4 * * 0",
        }
        for fname, cron_expr in expected_crons.items():
            wf = yaml.safe_load((WORKFLOWS_DIR / fname).read_text(encoding="utf-8"))
            on_block = wf.get("on", wf.get(True))
            self.assertEqual(on_block["schedule"][0]["cron"], cron_expr)

        # Production geoip-v41.yml must not depend on research APIs or v42_asn_research
        prod_text = (WORKFLOWS_DIR / "geoip-v41.yml").read_text(encoding="utf-8")
        self.assertNotIn("v42_asn_research", prod_text)
        self.assertNotIn("stat.ripe.net", prod_text)

        # Daily maintenance workflow is valid YAML, bounded, and reuses --due-recheck and --due-only
        daily_text = (WORKFLOWS_DIR / "v42-daily-maintenance.yml").read_text(encoding="utf-8")
        daily_wf = yaml.safe_load(daily_text)
        self.assertIn("daily-maintenance", daily_wf["jobs"])
        self.assertIn("v42_asn_audit.py", daily_text)
        self.assertIn("--due-recheck", daily_text)
        self.assertIn("v42_review_schedule.py", daily_text)
        self.assertIn("--due-only", daily_text)
        self.assertIn("v42_admission_pr.py", daily_text)
        self.assertIn("--force-with-lease", daily_text)
        self.assertIn("--match-head-commit", daily_text)

    def test_v42_asn_audit_due_recheck_delegates_to_run_due_findings_recheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            f_path = Path(tmp) / "findings.json"
            f_path.write_text(json.dumps({"schema": "v42-findings-state-v1", "findings": {}}), encoding="utf-8")
            with mock.patch("v42_findings.run_due_findings_recheck", return_value={"selected": 0, "processed": 0, "resolved": 0, "remaining_due": 0}) as mocked:
                rc = asn_audit_main([
                    "--due-recheck",
                    "--findings-state", str(f_path),
                    "--max-due-items", "5",
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(mocked.call_count, 1)


if __name__ == "__main__":
    unittest.main()
