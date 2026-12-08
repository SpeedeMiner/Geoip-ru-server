#!/usr/bin/env python3
"""Stage D regression tests: Production Health Monitor statuses and bounded recovery."""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from v42_production_health import CLIENT_FILES, evaluate_production_health


def _matching_hashes() -> dict[str, str]:
    return {name: f"{idx:064x}" for idx, name in enumerate(CLIENT_FILES, start=1)}


class ProductionHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        self.hashes = _matching_hashes()
        self.manifest = {"assets": {k: {"sha256": v} for k, v in self.hashes.items()}}

    def test_healthy_production_and_cdn_parity(self):
        rep = evaluate_production_health(
            latest_run={"id": 1, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": (self.now - timedelta(hours=2)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": dict(self.hashes), "cdn": dict(self.hashes)},
            jsdelivr_hashes=dict(self.hashes),
            github_release_hashes=dict(self.hashes),
            now=self.now,
        )
        self.assertEqual(rep["status"], "HEALTHY")
        self.assertEqual(rep["recovery_action"], "NONE")
        self.assertFalse(rep["notify_owner"])

    def test_cdn_stale_triggers_bounded_repair_once(self):
        cdn_bad = dict(self.hashes)
        cdn_bad["geoip_RU.mrs"] = "f" * 64
        rep1 = evaluate_production_health(
            latest_run={"id": 1, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": (self.now - timedelta(hours=2)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": dict(self.hashes), "cdn": cdn_bad},
            jsdelivr_hashes=cdn_bad,
            github_release_hashes=dict(self.hashes),
            prior_retries=0,
            now=self.now,
        )
        self.assertEqual(rep1["status"], "CDN_STALE")
        self.assertEqual(rep1["recovery_action"], "REPAIR_CDN")
        self.assertFalse(rep1["notify_owner"])

        rep2 = evaluate_production_health(
            latest_run={"id": 1, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": (self.now - timedelta(hours=2)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": dict(self.hashes), "cdn": cdn_bad},
            jsdelivr_hashes=cdn_bad,
            github_release_hashes=dict(self.hashes),
            prior_retries=1,
            now=self.now,
        )
        self.assertEqual(rep2["status"], "CDN_STALE")
        self.assertEqual(rep2["recovery_action"], "NONE")
        self.assertTrue(rep2["notify_owner"])

    def test_policy_violation_never_retries_or_bypasses(self):
        rep = evaluate_production_health(
            latest_run={"id": 2, "status": "completed", "conclusion": "failure", "failure_reason": "Hard Policy Gate failed"},
            run_jobs=[{"name": "build", "conclusion": "failure"}],
            rolling_release={"published_at": (self.now - timedelta(hours=2)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": dict(self.hashes), "cdn": dict(self.hashes)},
            jsdelivr_hashes=dict(self.hashes),
            github_release_hashes=dict(self.hashes),
            now=self.now,
        )
        self.assertEqual(rep["status"], "POLICY_VIOLATION")
        self.assertEqual(rep["recovery_action"], "NONE")
        self.assertTrue(rep["notify_owner"])

    def test_release_stale_and_delivery_mismatch(self):
        rep_stale = evaluate_production_health(
            latest_run={"id": 1, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": (self.now - timedelta(hours=40)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": dict(self.hashes), "cdn": dict(self.hashes)},
            jsdelivr_hashes=dict(self.hashes),
            github_release_hashes=dict(self.hashes),
            now=self.now,
        )
        self.assertEqual(rep_stale["status"], "RELEASE_STALE")
        self.assertTrue(rep_stale["notify_owner"])

        rel_bad = dict(self.hashes)
        rel_bad["geoip_RU.dat"] = "e" * 64
        rep_mis = evaluate_production_health(
            latest_run={"id": 1, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": (self.now - timedelta(hours=2)).isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1",
            release_manifest=self.manifest,
            branch_hashes={"release": rel_bad, "cdn": dict(self.hashes)},
            jsdelivr_hashes=dict(self.hashes),
            github_release_hashes=dict(self.hashes),
            now=self.now,
        )
        self.assertEqual(rep_mis["status"], "DELIVERY_MISMATCH")
        self.assertTrue(rep_mis["notify_owner"])


if __name__ == "__main__":
    unittest.main()
