#!/usr/bin/env python3
"""P0 regression tests for GeoIP v42 automated ASN admission lifecycle, auth, and reconciliation."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from v42_admission_pr import check_managed_branch_safety, preflight_admission_token, publish_admission_pr
from v42_asn_admission import (
    REQUIRED_PR_CHECKS,
    apply_admission_plan,
    plan_admission_batch,
    reconcile_admission_state,
    record_pr_created,
    rollback_uncreated_pr,
)
from v42_asn_research import RULES_VERSION, load_research_state, save_research_state, select_research_batch
from v42_state_sync import merge_research_states

REPO_DATA = Path(__file__).resolve().parent.parent / "data"
REPO_TXT = Path(__file__).resolve().parent.parent.parent / "geoip_RU_company_asns.txt"


def _make_approved(asn: int, *, fetched_at: datetime) -> dict:
    return {
        "asn": asn,
        "organization": f"Test Org {asn} LLC",
        "proposed_group": f"TestOrg{asn}",
        "organization_relationship": "INDEPENDENT",
        "registration_country": "RU",
        "regional_affiliation": "RU",
        "ownership_confidence": "HIGH",
        "regional_confidence": "HIGH",
        "infrastructure_confidence": "HIGH",
        "infrastructure_type": "CORPORATE",
        "false_direct_risk": "LOW",
        "evidence_status": "SUFFICIENT",
        "announcement_status": "ACTIVE",
        "recommended_class": "CORE_CORPORATE",
        "lifecycle_status": "AUTO_APPROVED",
        "active_ipv4_prefixes": ["193.0.0.0/24"],
        "active_ipv6_prefixes": [],
        "coverage": {"uncovered_v4_ips": 256, "uncovered_v6_ips": "0"},
        "last_researched_at": fetched_at.isoformat(),
        "decision_record": {
            "sources": ["rdap:ripe-autnum", "ripestat:rir-stats-country"],
            "independent_families": ["RIPE_DB_REGISTRATION", "RIR_DELEGATED_STATS"],
            "fetched_at": fetched_at.isoformat(),
            "conflicts": [],
            "rules_version": RULES_VERSION,
        },
    }


def _setup_workspace(root: Path) -> tuple[Path, Path, Path]:
    data_dir = root / ".github" / "data"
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


def _proc(cmd: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr=stderr)


class AdmissionLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        self.base_sha = "1" * 40
        self.head_sha = "2" * 40
        self.merge_sha = "3" * 40

    def test_missing_and_expired_token_block_without_pr_and_resume_later(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir, txt_path, state_path = _setup_workspace(root)
            state = load_research_state(state_path)
            state["candidates"]["65910"] = _make_approved(65910, fetched_at=self.now)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)

            # 1. Missing token
            res_missing = publish_admission_pr(
                state,
                plan,
                repo="SpeedeMiner/Geoip-ru-server",
                token="",
                repo_dir=root,
                data_dir=data_dir,
                company_txt_path=txt_path,
                state_path=state_path,
                now=self.now,
            )
            self.assertEqual(res_missing["status"], "BLOCKED_AUTHORIZATION")
            self.assertEqual(state["candidates"]["65910"]["lifecycle_status"], "BLOCKED_AUTHORIZATION")

            # 2. Expired token (401)
            def runner_401(cmd, _cwd, _env):
                return _proc(cmd, 1, stderr="gh: Bad credentials (HTTP 401)")

            ok, reason = preflight_admission_token("SpeedeMiner/Geoip-ru-server", "tok", runner=runner_401)
            self.assertFalse(ok)
            self.assertEqual(reason, "token_expired_or_revoked_401")

            # 3. Token restored -> reconcile re-queues fresh candidate back to AUTO_APPROVED
            rec = reconcile_admission_state(
                state,
                github_prs=[],
                current_main_sha=self.base_sha,
                data_dir=data_dir,
                has_valid_token=True,
                state_path=state_path,
                now=self.now + timedelta(days=1),
            )
            self.assertIn(65910, rec["requeued_asns"])
            self.assertEqual(state["candidates"]["65910"]["lifecycle_status"], "AUTO_APPROVED")

    def test_push_failure_and_pr_create_failure_never_stick_in_pr_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir, txt_path, state_path = _setup_workspace(root)
            state = load_research_state(state_path)
            state["candidates"]["65911"] = _make_approved(65911, fetched_at=self.now)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            batch_id = apply_admission_plan(plan, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)
            self.assertEqual(state["candidates"]["65911"]["lifecycle_status"], "VALIDATION_PENDING")

            def runner_push_fail(cmd, _cwd, _env):
                if cmd[:2] == ["gh", "api"]:
                    return _proc(cmd, 0, stdout='{"permissions":{"push":true}}')
                if cmd[:2] == ["git", "rev-parse"]:
                    return _proc(cmd, 0, stdout=self.base_sha if "origin/main" in cmd else self.head_sha)
                if cmd[:3] == ["gh", "pr", "list"]:
                    return _proc(cmd, 0, stdout="[]")
                if cmd[:3] == ["git", "diff", "--cached"]:
                    return _proc(cmd, 1)
                if cmd[:2] == ["git", "push"]:
                    return _proc(cmd, 1, stderr="remote: network error")
                return _proc(cmd, 0)

            res_push = publish_admission_pr(
                state,
                plan,
                repo="SpeedeMiner/Geoip-ru-server",
                token="tok",
                repo_dir=root,
                data_dir=data_dir,
                company_txt_path=txt_path,
                state_path=state_path,
                runner=runner_push_fail,
                now=self.now,
            )
            self.assertEqual(res_push["status"], "PUSH_FAILED")
            self.assertNotEqual(state["candidates"]["65911"]["lifecycle_status"], "PR_PENDING")
            self.assertEqual(state["candidates"]["65911"]["lifecycle_status"], "AUTO_APPROVED")

            # Use fresh ASN 65916 and fail gh pr create
            state["candidates"]["65916"] = _make_approved(65916, fetched_at=self.now)
            plan2 = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            batch_id2 = apply_admission_plan(plan2, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)

            def runner_create_fail(cmd, _cwd, _env):
                if cmd[:2] == ["gh", "api"]:
                    return _proc(cmd, 0, stdout='{"permissions":{"push":true}}')
                if cmd[:2] == ["git", "rev-parse"]:
                    return _proc(cmd, 0, stdout=self.base_sha if "origin/main" in cmd else self.head_sha)
                if cmd[:3] == ["gh", "pr", "list"]:
                    return _proc(cmd, 0, stdout="[]")
                if cmd[:3] == ["git", "diff", "--cached"]:
                    return _proc(cmd, 1)
                if cmd[:3] == ["gh", "pr", "create"]:
                    return _proc(cmd, 1, stderr="HTTP 502 Bad Gateway")
                return _proc(cmd, 0)

            res_create = publish_admission_pr(
                state,
                plan2,
                repo="SpeedeMiner/Geoip-ru-server",
                token="tok",
                repo_dir=root,
                data_dir=data_dir,
                company_txt_path=txt_path,
                state_path=state_path,
                runner=runner_create_fail,
                now=self.now,
            )
            self.assertEqual(res_create["status"], "PR_CREATE_FAILED")
            self.assertEqual(state["admission_batches"][batch_id2]["status"], "PUSH_OR_PR_FAILED")
            self.assertEqual(state["candidates"]["65916"]["lifecycle_status"], "AUTO_APPROVED")
            self.assertNotEqual(batch_id, "")

    def test_base_sha_drift_replans_and_head_sha_mismatch_refuses_automerge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir, txt_path, state_path = _setup_workspace(root)
            state = load_research_state(state_path)
            state["candidates"]["65912"] = _make_approved(65912, fetched_at=self.now)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            apply_admission_plan(plan, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)

            new_main_sha = "4" * 40
            mismatched_head = "5" * 40
            called_merge = {"yes": False}

            def runner_drift(cmd, _cwd, _env):
                if cmd[:2] == ["gh", "api"]:
                    return _proc(cmd, 0, stdout='{"permissions":{"push":true}}')
                if cmd[:2] == ["git", "rev-parse"]:
                    return _proc(cmd, 0, stdout=new_main_sha if "origin/main" in cmd else self.head_sha)
                if cmd[:3] == ["git", "checkout", new_main_sha]:
                    # Simulate git resetting registry files to fresh origin/main before replanning
                    _setup_workspace(root)
                    return _proc(cmd, 0)
                if cmd[:3] == ["gh", "pr", "list"]:
                    return _proc(cmd, 0, stdout="[]")
                if cmd[:3] == ["git", "diff", "--cached"]:
                    return _proc(cmd, 1)
                if cmd[:3] == ["gh", "pr", "create"]:
                    return _proc(cmd, 0, stdout="https://github.com/SpeedeMiner/Geoip-ru-server/pull/501\n")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return _proc(
                        cmd,
                        0,
                        stdout=json.dumps({
                            "number": 501,
                            "url": "https://github.com/SpeedeMiner/Geoip-ru-server/pull/501",
                            "baseRefOid": new_main_sha,
                            "headRefOid": mismatched_head,
                            "state": "OPEN",
                        }),
                    )
                if cmd[:3] == ["gh", "pr", "merge"]:
                    called_merge["yes"] = True
                return _proc(cmd, 0)

            res = publish_admission_pr(
                state,
                plan,
                repo="SpeedeMiner/Geoip-ru-server",
                token="tok",
                repo_dir=root,
                data_dir=data_dir,
                company_txt_path=txt_path,
                state_path=state_path,
                runner=runner_drift,
                now=self.now,
            )
            self.assertEqual(res["status"], "PR_CREATED")
            self.assertEqual(res["base_sha"], new_main_sha)
            self.assertFalse(res["auto_merge_enabled"])
            self.assertEqual(res["reason"], "head_sha_mismatch")
            self.assertFalse(called_merge["yes"])

    def test_reconcile_closed_ci_failed_merged_and_publication_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir, txt_path, state_path = _setup_workspace(root)
            state = load_research_state(state_path)
            state["candidates"]["65913"] = _make_approved(65913, fetched_at=self.now)
            plan = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            batch_id = apply_admission_plan(plan, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)
            record_pr_created(
                state,
                batch_id,
                pr_number=701,
                pr_url="https://github.com/SpeedeMiner/Geoip-ru-server/pull/701",
                head_sha=self.head_sha,
                base_sha=self.base_sha,
                state_path=state_path,
                now=self.now,
            )

            # 1. CI failed
            rec_ci = reconcile_admission_state(
                state,
                github_prs=[{
                    "number": 701,
                    "state": "OPEN",
                    "headRefName": "auto/v42-asn-admission",
                    "headRefOid": self.head_sha,
                    "baseRefOid": self.base_sha,
                    "statusCheckRollup": [{"name": "lint", "status": "COMPLETED", "conclusion": "FAILURE"}],
                }],
                current_main_sha=self.base_sha,
                data_dir=data_dir,
                state_path=state_path,
                now=self.now,
            )
            self.assertEqual(state["candidates"]["65913"]["lifecycle_status"], "CI_FAILED")
            self.assertFalse(rec_ci["active_pr_locked"])

            # 2. PR closed without merge
            rec_closed = reconcile_admission_state(
                state,
                github_prs=[{
                    "number": 701,
                    "state": "CLOSED",
                    "headRefName": "auto/v42-asn-admission",
                    "headRefOid": self.head_sha,
                    "baseRefOid": self.base_sha,
                }],
                current_main_sha=self.base_sha,
                data_dir=data_dir,
                state_path=state_path,
                now=self.now,
            )
            self.assertIn(65913, rec_closed["recheck_asns"])
            self.assertEqual(state["candidates"]["65913"]["lifecycle_status"], "RECHECK_PENDING")

            # 3. PR merged & present in main, but publication not yet confirmed -> PUBLICATION_PENDING
            state["candidates"]["65917"] = _make_approved(65917, fetched_at=self.now)
            plan2 = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            bid2 = apply_admission_plan(plan2, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)
            record_pr_created(
                state,
                bid2,
                pr_number=702,
                pr_url="https://github.com/SpeedeMiner/Geoip-ru-server/pull/702",
                head_sha=self.head_sha,
                base_sha=self.base_sha,
                state_path=state_path,
                now=self.now,
            )
            rec_pub_pend = reconcile_admission_state(
                state,
                github_prs=[{
                    "number": 702,
                    "state": "MERGED",
                    "headRefName": "auto/v42-asn-admission",
                    "headRefOid": self.head_sha,
                    "baseRefOid": self.base_sha,
                    "mergeCommit": {"oid": self.merge_sha},
                }],
                current_main_sha=self.merge_sha,
                data_dir=data_dir,
                published_release_confirmed=False,
                state_path=state_path,
                now=self.now,
            )
            self.assertIn(65917, rec_pub_pend["publication_pending_asns"])
            self.assertEqual(state["candidates"]["65917"]["lifecycle_status"], "PUBLICATION_PENDING")

            # 4. Publication confirmed -> PUBLISHED
            rec_pub = reconcile_admission_state(
                state,
                github_prs=[],
                current_main_sha=self.merge_sha,
                data_dir=data_dir,
                published_manifest={"source_commit": self.merge_sha},
                published_release_confirmed=True,
                published_snapshot_tag="geoip-v41-snapshot-99.1",
                state_path=state_path,
                now=self.now + timedelta(hours=1),
            )
            self.assertIn(65917, rec_pub["published_asns"])
            self.assertEqual(state["candidates"]["65917"]["lifecycle_status"], "PUBLISHED")

    def test_stuck_pr_pending_re_research_duplicate_pr_and_stale_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir, txt_path, state_path = _setup_workspace(root)
            state = load_research_state(state_path)
            # Legacy stuck PR_PENDING without batch must be eligible for re-research & reconciliation
            state["candidates"]["65914"] = _make_approved(65914, fetched_at=self.now - timedelta(days=20))
            state["candidates"]["65914"]["lifecycle_status"] = "PR_PENDING"

            batch = select_research_batch(state, max_items=10, now=self.now)
            self.assertIn(65914, batch)

            rec = reconcile_admission_state(
                state,
                github_prs=[],
                current_main_sha=self.base_sha,
                data_dir=data_dir,
                state_path=state_path,
                now=self.now,
            )
            self.assertIn(65914, rec["recheck_asns"])
            self.assertEqual(state["candidates"]["65914"]["lifecycle_status"], "RECHECK_PENDING")

            # Duplicate PR guard & active CI lock
            ok_dup, reason_dup = check_managed_branch_safety([
                {"number": 1, "state": "OPEN", "headRefName": "auto/v42-asn-admission"},
                {"number": 2, "state": "OPEN", "headRefName": "auto/v42-asn-admission"},
            ])
            self.assertFalse(ok_dup)
            self.assertEqual(reason_dup, "duplicate_pr_detected")

            ok_ci, reason_ci = check_managed_branch_safety([
                {
                    "number": 1,
                    "state": "OPEN",
                    "headRefName": "auto/v42-asn-admission",
                    "author": {"login": "github-actions[bot]"},
                    "statusCheckRollup": [{"name": c, "status": "IN_PROGRESS"} for c in REQUIRED_PR_CHECKS],
                }
            ])
            self.assertFalse(ok_ci)
            self.assertEqual(reason_ci, "ci_or_automerge_in_progress")

            # merge_research_states must NOT let stale PR_PENDING overwrite newer RECHECK_PENDING
            merged = merge_research_states(
                {"candidates": {"65914": {"asn": 65914, "lifecycle_status": "PR_PENDING", "last_researched_at": "2026-12-01T00:00:00+00:00"}}},
                {"candidates": {"65914": {"asn": 65914, "lifecycle_status": "RECHECK_PENDING", "state_changed_at": "2026-12-08T12:00:00+00:00"}}},
            )
            self.assertEqual(merged["candidates"]["65914"]["lifecycle_status"], "RECHECK_PENDING")

            # Rollback helper on auth error sets BLOCKED_AUTHORIZATION
            state["candidates"]["65915"] = _make_approved(65915, fetched_at=self.now)
            p = plan_admission_batch(state, data_dir=data_dir, company_txt_path=txt_path, base_sha=self.base_sha, now=self.now)
            bid = apply_admission_plan(p, state, data_dir=data_dir, company_txt_path=txt_path, state_path=state_path, now=self.now)
            rollback_uncreated_pr(state, bid, reason="token_insufficient_permissions_403", is_auth_error=True, state_path=state_path, now=self.now)
            self.assertEqual(state["candidates"]["65915"]["lifecycle_status"], "BLOCKED_AUTHORIZATION")


if __name__ == "__main__":
    unittest.main()
