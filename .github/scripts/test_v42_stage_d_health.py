#!/usr/bin/env python3
"""Stage D regression tests: Production Health Monitor statuses and bounded recovery."""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

from v42_production_health import CLIENT_FILES, evaluate_production_health
from v41_publication_generation import verify_generation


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


    def test_snapshot_identity_auto_and_manual(self):
        repo = "SpeedeMiner/Geoip-ru-server"
        sha, source = "b" * 40, "c" * 40
        manifest = {
            **self.manifest, "source_commit": source,
            "workflow_run": f"https://github.com/{repo}/actions/runs/123",
            "run_attempt": 2,
        }
        raw = json.dumps(manifest).encode()
        for tag, event in (("geoip-v41-snapshot-123.2", "schedule"), ("v41.0", "workflow_dispatch"), ("v41.999999", "workflow_dispatch")):
            with self.subTest(tag=tag):
                marker = (tag + "\n").encode()
                ref = {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": sha}}
                run = {"id": 123, "run_attempt": 2, "head_sha": source, "head_branch": "main",
                       "path": ".github/workflows/geoip-v41.yml", "event": event}
                generation = verify_generation(repo, sha, tag, raw, marker, raw, ref, run)
                report = evaluate_production_health(
                    repo=repo, generation=generation, release_manifest=manifest, snapshot_tag=tag,
                    latest_run={"id": 123, "status": "completed", "conclusion": "success"},
                    rolling_release={"published_at": self.now.isoformat()},
                    branch_hashes={"release": self.hashes, "cdn": self.hashes},
                    github_release_hashes=self.hashes, snapshot_hashes=self.hashes,
                    jsdelivr_hashes=self.hashes, require_manifest_identity=True, now=self.now,
                )
                self.assertEqual(report["status"], "HEALTHY")
                self.assertEqual(report["generation"], generation.token)
                for broken in (
                    {"marker": b"wrong\n"},
                    {"snapshot_manifest": raw + b"\n"},
                    {"tag_ref": {**ref, "object": {"type": "commit", "sha": "d" * 40}}},
                    {"run": {**run, "id": 124}},
                    {"run": {**run, "run_attempt": 1}},
                    {"run": {**run, "head_sha": "d" * 40}},
                    {"run": {**run, "event": "pull_request"}},
                    {"run": {**run, "path": ".github/workflows/other.yml"}},
                ):
                    args = dict(repo=repo, sha=sha, tag=tag, raw=raw, marker=marker,
                                snapshot_manifest=raw, tag_ref=ref, run=run)
                    with self.subTest(broken=broken), self.assertRaises(ValueError):
                        verify_generation(**(args | broken))
                if tag.startswith("v41."):
                    with self.assertRaises(ValueError):
                        verify_generation(repo, sha, tag, raw, marker, raw, ref, run | {"event": "schedule"})

    def test_snapshot_tag_rejects_invalid_syntax_or_wrong_attempt(self):
        from v41_publication_generation import manifest_generation
        repo = "SpeedeMiner/Geoip-ru-server"
        raw = json.dumps({"source_commit": "c" * 40, "workflow_run": f"https://github.com/{repo}/actions/runs/123",
                          "run_attempt": 2}).encode()
        for tag in ("v41.00", "v41.1000000", "geoip-v41-snapshot-123.1",
                    "geoip-v41-snapshot-124.2", "latest-geoip-client-v41", "v41.1/extra"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                manifest_generation(repo, "b" * 40, tag, raw)


if __name__ == "__main__":
    unittest.main()
