#!/usr/bin/env python3
"""P0 regression tests for GeoIP v42 Production Health Monitor."""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from v42_production_health import (
    CLIENT_FILES,
    evaluate_production_health,
    load_health_state,
    plan_issue_action,
    update_health_state,
)


def _hashes(fill: str = "a") -> dict[str, str]:
    return {name: f"{idx:02x}" + fill * 62 for idx, name in enumerate(CLIENT_FILES, start=1)}


class ProductionHealthP0Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        self.h = _hashes()
        self.head_sha = "c" * 40
        self.manifest = {
            "schema": 3,
            "source_commit": self.head_sha,
            "workflow_run": "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/100",
            "run_attempt": 1,
            "assets": {k: {"sha256": v, "bytes": 100} for k, v in self.h.items()},
        }
        self.snap_tag = "geoip-v41-snapshot-100.1"
        self.rolling = {
            "assets": [{"name": k, "updatedAt": (self.now - timedelta(hours=2)).isoformat()} for k in CLIENT_FILES],
        }
        self.snapshot_rel = {
            "tagName": self.snap_tag,
            "isDraft": False,
            "isPrerelease": False,
            "assets": [{"name": k} for k in CLIENT_FILES],
        }
        self.runs_ok = [
            {"databaseId": 100, "event": "schedule", "status": "completed", "conclusion": "success", "createdAt": (self.now - timedelta(hours=2)).isoformat(), "headSha": self.head_sha, "attempt": 1},
        ]

    def _eval_base(self, **overrides):
        kwargs = {
            "latest_run": self.runs_ok[0],
            "recent_runs": self.runs_ok,
            "rolling_release": self.rolling,
            "snapshot_release": self.snapshot_rel,
            "snapshot_tag": self.snap_tag,
            "release_manifest": self.manifest,
            "branch_hashes": {"release": dict(self.h), "cdn": dict(self.h)},
            "github_release_hashes": dict(self.h),
            "snapshot_hashes": dict(self.h),
            "jsdelivr_hashes": dict(self.h),
            "require_manifest_identity": True,
            "now": self.now,
        }
        kwargs.update(overrides)
        return evaluate_production_health(**kwargs)

    def test_confirmed_network_timeout_and_http_503_allow_bounded_retry_only_once(self):
        for log_txt, expected_cls in (
            ("urllib.error.URLError: <urlopen error timed out>", "NETWORK_TIMEOUT"),
            ("HTTP Error 503: Service Unavailable", "UPSTREAM_HTTP_TRANSIENT"),
        ):
            failed_run = {"databaseId": 101, "event": "schedule", "status": "completed", "conclusion": "failure", "headSha": self.head_sha, "attempt": 1}
            state = load_health_state(None)
            rep1 = self._eval_base(
                latest_run=failed_run,
                recent_runs=[failed_run],
                run_jobs=[{"name": "build", "conclusion": "failure", "steps": [{"name": "Fetch upstream", "conclusion": "failure"}]}],
                failed_log_excerpt=log_txt,
                health_state=state,
            )
            self.assertEqual(rep1["status"], "RETRY_PENDING")
            self.assertEqual(rep1["recovery_action"], "RETRY_BUILD")
            self.assertEqual(rep1["failure_classification"]["failure_class"], expected_cls)

            update_health_state(state, rep1, now=self.now, recovery_run_id=102)
            # New run ID (102) from retry must NOT reset retry budget
            retry_run = {"databaseId": 102, "event": "workflow_dispatch", "status": "completed", "conclusion": "failure", "headSha": self.head_sha, "attempt": 1}
            rep2 = self._eval_base(
                latest_run=retry_run,
                recent_runs=[retry_run, failed_run],
                run_jobs=[{"name": "build", "conclusion": "failure", "steps": [{"name": "Fetch upstream", "conclusion": "failure"}]}],
                failed_log_excerpt=log_txt,
                health_state=state,
                now=self.now + timedelta(minutes=15),
            )
            self.assertEqual(rep2["status"], "BUILD_FAILED")
            self.assertEqual(rep2["recovery_action"], "NONE")
            self.assertTrue(rep2["notify_owner"])

    def test_policy_gate_and_unknown_failure_never_retry(self):
        for log_txt, expected_status in (
            ("PRE_PUBLICATION_V41_HARD_POLICY_GATE failed", "POLICY_VIOLATION"),
            ("GLOBAL_INFRASTRUCTURE_GUARD_GATE failed", "POLICY_VIOLATION"),
            ("Telegram PRIVATE violation detected", "POLICY_VIOLATION"),
            ("exit code 1 without details", "UNKNOWN_FAILURE"),
        ):
            failed_run = {"databaseId": 105, "event": "schedule", "status": "completed", "conclusion": "failure", "headSha": self.head_sha}
            rep = self._eval_base(
                latest_run=failed_run,
                recent_runs=[failed_run],
                run_jobs=[{"name": "build", "conclusion": "failure"}],
                failed_log_excerpt=log_txt,
            )
            self.assertEqual(rep["status"], expected_status)
            self.assertEqual(rep["recovery_action"], "NONE")
            self.assertTrue(rep["notify_owner"])

    def test_missing_daily_schedule_not_hidden_by_push_and_in_progress_run_waits(self):
        push_only = [{"databaseId": 200, "event": "push", "status": "completed", "conclusion": "success", "createdAt": (self.now - timedelta(hours=1)).isoformat()}]
        rep_missing = self._eval_base(latest_run=push_only[0], recent_runs=push_only)
        self.assertEqual(rep_missing["status"], "SCHEDULE_MISSING")
        self.assertTrue(rep_missing["notify_owner"])

        in_prog = [{"databaseId": 201, "event": "schedule", "status": "in_progress", "conclusion": None, "createdAt": self.now.isoformat()}]
        rep_prog = self._eval_base(latest_run=in_prog[0], recent_runs=in_prog)
        self.assertEqual(rep_prog["status"], "RUN_IN_PROGRESS")
        self.assertEqual(rep_prog["recovery_action"], "NONE")
        self.assertFalse(rep_prog["notify_owner"])

    def test_empty_manifest_missing_assets_unavailable_cdn_and_sha_mismatches(self):
        # Empty manifest -> never HEALTHY, never falls back to mirror hashes
        rep_empty = self._eval_base(release_manifest={})
        self.assertEqual(rep_empty["status"], "SOURCE_UNAVAILABLE")
        self.assertEqual(rep_empty["recovery_action"], "NONE")

        # Empty jsDelivr dict (completely unavailable) must NOT be skipped
        rep_jsd_down = self._eval_base(jsdelivr_hashes={}, source_errors={"jsdelivr": {"geoip_RU.dat": "HTTP 503"}})
        self.assertEqual(rep_jsd_down["status"], "SOURCE_UNAVAILABLE")
        self.assertEqual(rep_jsd_down["recovery_action"], "NONE")
        self.assertTrue(rep_jsd_down["notify_owner"])

        # Missing asset in GitHub release -> DELIVERY_MISMATCH, NO CDN repair
        gh_missing = dict(self.h)
        del gh_missing["geoip_RU.mrs"]
        rep_missing_asset = self._eval_base(github_release_hashes=gh_missing)
        self.assertEqual(rep_missing_asset["status"], "DELIVERY_MISMATCH")
        self.assertEqual(rep_missing_asset["recovery_action"], "NONE")

        # CDN mismatch with healthy origin -> CDN_STALE + REPAIR_CDN
        jsd_bad = dict(self.h)
        jsd_bad["geoip_RU.mrs"] = "f" * 64
        rep_cdn = self._eval_base(jsdelivr_hashes=jsd_bad)
        self.assertEqual(rep_cdn["status"], "CDN_STALE")
        self.assertEqual(rep_cdn["recovery_action"], "REPAIR_CDN")

    def test_stale_rolling_asset_spoofing_and_incomplete_snapshot_rejected(self):
        # 1 asset fresh, 4 assets old -> min(updatedAt) catches staleness
        spoofed_rolling = {
            "assets": [
                {"name": "geoip_RU.dat", "updatedAt": (self.now - timedelta(hours=1)).isoformat()},
                {"name": "geoip_RU.srs", "updatedAt": (self.now - timedelta(hours=40)).isoformat()},
                {"name": "geoip_PRIVATE.srs", "updatedAt": (self.now - timedelta(hours=40)).isoformat()},
                {"name": "geoip_RU.mrs", "updatedAt": (self.now - timedelta(hours=40)).isoformat()},
                {"name": "geoip_RU.mrs.sha256sum", "updatedAt": (self.now - timedelta(hours=40)).isoformat()},
            ]
        }
        rep_stale = self._eval_base(rolling_release=spoofed_rolling)
        self.assertEqual(rep_stale["status"], "RELEASE_STALE")

        # Incomplete snapshot
        rep_snap = self._eval_base(snapshot_release={"tagName": self.snap_tag, "assets": [{"name": "geoip_RU.dat"}]})
        self.assertEqual(rep_snap["status"], "DELIVERY_MISMATCH")

    def test_issue_deduplication_and_close_on_recovery(self):
        state = load_health_state(None)
        rep_fail = self._eval_base(release_manifest={})
        update_health_state(state, rep_fail, now=self.now)

        act_create = plan_issue_action(rep_fail, open_issues=[])
        self.assertEqual(act_create["action"], "CREATE")
        self.assertEqual(act_create["label"], "production-health")

        fp = rep_fail["incident_fingerprint"]
        st_hash = rep_fail["state_hash"]
        existing = [{"number": 42, "body": f"<!-- v42-health-fingerprint:{fp} -->\n<!-- v42-health-state-hash:{st_hash} -->"}]
        act_noop = plan_issue_action(rep_fail, open_issues=existing)
        self.assertEqual(act_noop["action"], "NOOP")

        # Recovery -> CLOSE & archive incident
        rep_ok = self._eval_base()
        self.assertEqual(rep_ok["status"], "HEALTHY")
        update_health_state(state, rep_ok, now=self.now + timedelta(hours=1))
        self.assertIsNone(state["active_incident"])
        self.assertEqual(len(state["history"]), 1)
        act_close = plan_issue_action(rep_ok, open_issues=existing)
        self.assertEqual(act_close["action"], "CLOSE")
        self.assertEqual(act_close["issue_number"], 42)


if __name__ == "__main__":
    unittest.main()
