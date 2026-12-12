#!/usr/bin/env python3
"""Pinned-fixture regression tests for v42 automated ASN admission pipeline."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v42_asn_admission import (
    admission_independence,
    validate_candidate_for_admission,
    apply_admission_plan,
    mark_admitted_from_registries,
    plan_admission_batch,
    record_pr_created,
)
from test_v42_asn_research import approved_decision_claims
from v42_asn_research import RULES_VERSION, load_research_state, save_research_state
from v42_source_independence import GEO, make_asn_claim

REPO_DATA = Path(__file__).resolve().parent.parent / "data"
REPO_TXT = Path(__file__).resolve().parent.parent.parent / "geoip_RU_company_asns.txt"


def _make_approved_entry(asn: int, *, rec_class: str = "CORE_CORPORATE", uncov_v4: int = 256, fetched_at: str | None = None, rules_version: str = RULES_VERSION) -> dict:
    ts = fetched_at or datetime.now(timezone.utc).isoformat()
    return {
        "asn": asn,
        "organization": f"Test Corp {asn} LLC",
        "proposed_group": f"TestCorp{asn}",
        "organization_relationship": "INDEPENDENT",
        "registration_country": "RU",
        "regional_affiliation": "RU",
        "ownership_confidence": "HIGH",
        "regional_confidence": "HIGH",
        "infrastructure_confidence": "HIGH",
        "infrastructure_type": "CORPORATE" if rec_class == "CORE_CORPORATE" else "ISP",
        "false_direct_risk": "LOW" if rec_class == "CORE_CORPORATE" else "MEDIUM",
        "evidence_status": "SUFFICIENT",
        "announcement_status": "ACTIVE",
        "recommended_class": rec_class,
        "lifecycle_status": "AUTO_APPROVED",
        "active_ipv4_prefixes": ["193.0.0.0/24"],
        "active_ipv6_prefixes": [],
        "coverage": {"uncovered_v4_ips": uncov_v4, "uncovered_v6_ips": "0"},
        "decision_record": {
            **approved_decision_claims(asn, ts, f"Test Corp {asn} LLC"),
            "fetched_at": ts,
            "conflicts": [],
            "rules_version": rules_version,
        },
    }


class AsnAdmissionTests(unittest.TestCase):
    def _setup_workspace(self, root: Path) -> tuple[Path, Path, Path]:
        data_dir = root / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        for name in (
            "geoip_RU_company_asns.tsv",
            "geoip_RU_company_asn_policy.tsv",
            "v41-global-infrastructure-asns.tsv",
            "v42-verified-service-overlay.tsv",
        ):
            shutil.copy2(REPO_DATA / name, data_dir / name)
        txt_path = root / "geoip_RU_company_asns.txt"
        shutil.copy2(REPO_TXT, txt_path)
        state_path = data_dir / "v42-asn-research-state.json"
        return data_dir, txt_path, state_path

    def test_38_39_42_dry_run_apply_idempotency_and_registry_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path, state_path = self._setup_workspace(Path(tmp))
            state = load_research_state(state_path)
            state["candidates"]["65901"] = _make_approved_entry(65901, rec_class="CORE_CORPORATE")
            state["candidates"]["65902"] = _make_approved_entry(65902, rec_class="SHARED_INFRA")
            save_research_state(state_path, state)

            # Dry-run must NOT mutate files or state
            plan_dry = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path)
            self.assertTrue(plan_dry["has_changes"])
            self.assertEqual(plan_dry["selected_asns"], [65901, 65902])
            self.assertNotIn(65901, read_company_registry(data_dir / "geoip_RU_company_asns.tsv"))

            # Apply writes synchronized TSV/TXT/Policy and transitions to VALIDATION_PENDING (never PR_PENDING before PR creation)
            batch_id = apply_admission_plan(plan_dry, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path)
            reg_tsv = read_company_registry(data_dir / "geoip_RU_company_asns.tsv")
            reg_txt = read_company_registry(txt_path)
            pol = read_policy(data_dir / "geoip_RU_company_asn_policy.tsv", reg_tsv)
            self.assertEqual(reg_tsv, reg_txt)
            self.assertIn(65901, reg_tsv)
            self.assertIn(65902, reg_tsv)
            self.assertEqual(pol[65901]["class"], "CORE_CORPORATE")
            self.assertEqual(pol[65902]["class"], "SHARED_INFRA")
            self.assertEqual(state["candidates"]["65901"]["lifecycle_status"], "VALIDATION_PENDING")

            # Confirm PR creation transitions to PR_CREATED
            record_pr_created(
                state,
                batch_id,
                pr_number=999,
                pr_url="https://github.com/SpeedeMiner/Geoip-ru-server/pull/999",
                head_sha="a" * 40,
                base_sha="b" * 40,
                state_path=state_path,
            )
            self.assertEqual(state["candidates"]["65901"]["lifecycle_status"], "PR_CREATED")

            # Re-running with same state is idempotent (0 changes, no duplicate PR)
            plan_repeat = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path)
            self.assertFalse(plan_repeat["has_changes"])

            # Mark admitted after merge
            marked = mark_admitted_from_registries(state, data_dir=data_dir, state_path=state_path)
            self.assertEqual(marked, [65901, 65902])
            self.assertEqual(state["candidates"]["65901"]["lifecycle_status"], "ADMITTED")

    def test_40_41_44_rejects_global_guard_stale_tampered_and_oversized_asn(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path, state_path = self._setup_workspace(Path(tmp))
            now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
            stale_ts = (now - timedelta(days=30)).isoformat()
            state = load_research_state(state_path)
            state["candidates"]["714"] = _make_approved_entry(714, fetched_at=now.isoformat())  # Global guard
            state["candidates"]["65401"] = _make_approved_entry(65401, fetched_at=stale_ts)  # Stale
            state["candidates"]["65402"] = _make_approved_entry(65402, fetched_at=now.isoformat(), rules_version="tampered-v0")  # Tampered rules
            state["candidates"]["65403"] = _make_approved_entry(65403, fetched_at=now.isoformat(), uncov_v4=5_000_000)  # Oversized single ASN

            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, now=now)
            self.assertFalse(plan["has_changes"])
            reasons = {item["asn"]: item["reason"] for item in plan["deferred"]}
            self.assertEqual(reasons[714], "global_guard_forbidden")
            self.assertEqual(reasons[65401], "stale_or_missing_evidence_timestamp")
            self.assertIn("rules_version_mismatch", reasons[65402])
            self.assertIn("exceeds_single_asn_ipv4_budget", reasons[65403])

    def test_f023_recompute_lineage_and_ignore_forged_counts(self):
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        ts = now.isoformat()
        entry = _make_approved_entry(65304, fetched_at=ts)

        def validate():
            return validate_candidate_for_admission(entry, company_registry={},
                overlay_registry={}, global_guard_asns=frozenset(), now=now)

        self.assertEqual(validate(), (True, "ok"))
        diag = admission_independence(entry)
        self.assertEqual((diag["raw_source_count"], diag["effective_independent_count"]), (2, 2))
        decision = entry["decision_record"]
        decision["sources"] = ["rdap:ripe-autnum", "ripestat:prefix-whois"]
        decision["independent_families"] = ["invented-1", "invented-2"]
        decision["country_signals"] = [
            make_asn_claim("rdap:ripe-autnum", 65304, ts, "RU", GEO),
            make_asn_claim("ripestat:prefix-whois:193.0.0.0/24", 65304, ts, "RU", GEO),
        ]
        diag = admission_independence(entry)
        self.assertEqual((diag["raw_source_count"], diag["effective_independent_count"]), (2, 1))
        self.assertEqual(validate(), (False, "insufficient_independent_families"))
        decision["country_signals"][1]["value"] = "NL"
        self.assertEqual(validate(), (False, "conflicting_evidence_lineages"))
        decision["sources"].append("peeringdb:net")
        decision["country_signals"] = [{"source": "peeringdb:website", "country": "RU"}]
        self.assertEqual(validate(), (False, "insufficient_independent_regional_evidence"))
        self.assertEqual(admission_independence(entry)["regional"]["collapsed_sources"][0]["collapsed_reason"],
                         "MISSING_PROVENANCE")

    def test_batch_cap_splits_large_batches_deterministically(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, txt_path, state_path = self._setup_workspace(Path(tmp))
            state = load_research_state(state_path)
            for asn in range(65500, 65510):
                state["candidates"][str(asn)] = _make_approved_entry(asn)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, max_batch_asns=4)
            self.assertEqual(plan["selected_asns"], [65500, 65501, 65502, 65503])
            self.assertEqual(len(plan["deferred"]), 6)


if __name__ == "__main__":
    unittest.main()
