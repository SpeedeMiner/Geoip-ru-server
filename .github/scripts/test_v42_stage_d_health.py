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


    def test_repair_run_correlation_never_uses_latest_or_foreign_run(self):
        from v41_publication_generation import select_repair_run
        nonce = "123.2"
        foreign = {"databaseId": 900, "displayTitle": "v41-generation-repair 124.1",
                   "event": "workflow_dispatch", "headBranch": "main"}
        ours = {**foreign, "databaseId": 42, "displayTitle": "v41-generation-repair " + nonce}
        self.assertIsNone(select_repair_run([], nonce))
        self.assertIsNone(select_repair_run([foreign, {**ours, "event": "push"},
                                            {**ours, "headBranch": "other"}], nonce))
        self.assertEqual(select_repair_run([foreign, ours], nonce), 42)
        self.assertEqual(select_repair_run([ours, foreign], nonce), 42)
        with self.assertRaises(ValueError):
            select_repair_run([ours, {**ours, "databaseId": 43}], nonce)

    def test_repair_identity_requires_current_release_and_exact_manifest(self):
        from v41_publication_generation import manifest_generation, verify_current_repair
        repo, sha, tag = "SpeedeMiner/Geoip-ru-server", "b" * 40, "geoip-v41-snapshot-123.2"
        source = "c" * 40
        raw = json.dumps({"source_commit": source, "workflow_run": f"https://github.com/{repo}/actions/runs/123",
                          "run_attempt": 2}).encode()
        generation = manifest_generation(repo, sha, tag, raw)
        head = {"ref": "refs/heads/release", "object": {"type": "commit", "sha": sha}}
        tag_ref = {**head, "ref": f"refs/tags/{tag}"}
        run = {"id": 123, "run_attempt": 2, "head_sha": source, "head_branch": "main",
               "path": ".github/workflows/geoip-v41.yml", "event": "schedule"}

        def api(path):
            if path.endswith("heads/release"):
                return head
            if "/git/ref/tags/" in path:
                return tag_ref
            return run

        def fetch(url, timeout):
            if url.endswith("geoip_RU_ipverse_snapshot_tag.txt"):
                return (tag + "\n").encode()
            return raw

        self.assertEqual(verify_current_repair(repo, generation.token, fetch=fetch, api=api), (generation, raw))
        with self.assertRaises(ValueError):
            verify_current_repair(repo, generation.token.replace(generation.digest, "d" * 64), fetch=fetch, api=api)
        head["object"] = {"type": "commit", "sha": "e" * 40}
        with self.assertRaises(ValueError):
            verify_current_repair(repo, generation.token, fetch=fetch, api=api)


    def test_verified_ipv6_guard_degradation_alerts_without_retry(self):
        import hashlib
        from v42_production_health import read_ipv6_guard

        for status, reason in (("applied", None), ("skipped", "RIS_IPV6_UNAVAILABLE_OR_INVALID")):
            record = {"status": status, "status_code": status.upper(), "reason_code": reason,
                      "reason": "RIS IPv6: OSError" if reason else None, "removed_cidrs": 0,
                      "removed_addresses": "0", "before_ipv6_addresses": "42",
                      "after_ipv6_addresses": "42"}
            raw = json.dumps({"unobserved_non_regional_ipv6_guard": record}).encode()
            manifest = {"assets": {"geoip_RU_v41_manifest.json": {
                "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}}}
            guard = read_ipv6_guard("repo", "sha", manifest, lambda *_: raw)
            self.assertEqual(guard["status"], status.upper())
            self.assertEqual(guard["reason_code"], reason)
            self.assertEqual(read_ipv6_guard("repo", "sha", manifest, lambda *_: raw + b" ")["status"],
                             "UNKNOWN")
            report = evaluate_production_health(
                latest_run={"id": 1, "status": "completed", "conclusion": "success"},
                rolling_release={"published_at": self.now.isoformat()},
                snapshot_tag="geoip-v41-snapshot-1.1", release_manifest=self.manifest,
                branch_hashes={"release": self.hashes, "cdn": self.hashes},
                jsdelivr_hashes=self.hashes, github_release_hashes=self.hashes,
                ipv6_guard=guard, now=self.now,
            )
            self.assertEqual(report["status"], "SOURCE_UNAVAILABLE" if reason else "HEALTHY")
            self.assertEqual(report["recovery_action"], "NONE")
            self.assertEqual(report["notify_owner"], bool(reason))

    def test_pending_generation_blocks_new_recovery_and_marks_degraded(self):
        report = evaluate_production_health(
            latest_run={"id": 123, "status": "completed", "conclusion": "success"},
            rolling_release={"published_at": self.now.isoformat()},
            snapshot_tag="geoip-v41-snapshot-1.1", release_manifest=self.manifest,
            branch_hashes={"release": self.hashes, "cdn": self.hashes},
            github_release_hashes=self.hashes, jsdelivr_hashes=self.hashes,
            pending_sha="b" * 40, now=self.now,
        )
        self.assertEqual(report["publication_state"], "DEGRADED")
        self.assertEqual(report["status"], "PUBLISH_FAILED")
        self.assertEqual(report["recovery_action"], "NONE")
        self.assertTrue(report["notify_owner"])


if __name__ == "__main__":
    unittest.main()


class MandatorySourceHealthClassificationTests(unittest.TestCase):
    def test_typed_failure_is_non_transient_even_for_timeout_text(self):
        from v42_production_health import classify_failure_reason

        failure = classify_failure_reason(
            {"id": 1}, failed_log_excerpt='network timeout {"source_health": '
            '{"reason_code": "MANDATORY_SOURCE_MISSING", "semantic_status": "FAIL"}}')
        self.assertEqual(failure["failure_class"], "MANDATORY_SOURCE_HEALTH_FAILED")
        self.assertFalse(failure["is_confirmed_transient"])
