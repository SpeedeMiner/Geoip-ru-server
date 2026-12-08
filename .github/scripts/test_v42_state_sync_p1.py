#!/usr/bin/env python3
"""PR B regression tests for GeoIP v42 persistent state sync, cyclic cursors, tombstones, and corruption recovery."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from v42_asn_research import load_research_state, save_research_state
from v42_state_sync import (
    StateCorruptionError,
    merge_asn_audit_prev,
    merge_dns_bgp_audit_prev,
    merge_findings_states,
    merge_production_health_states,
    merge_research_states,
    merge_review_states,
    pull_state,
    push_state,
)


def _init_repo_with_bare(root: Path) -> tuple[Path, Path]:
    bare = root / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    repo = root / "work"
    subprocess.run(["git", "clone", str(bare), str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)
    subprocess.run(["git", "push", "origin", "HEAD:main"], cwd=repo, check=True, capture_output=True)
    return bare, repo


class StateSyncMergeSemanticsTests(unittest.TestCase):
    def test_completed_retry_handles_not_resurrected_from_older_remote(self):
        remote = {
            "state_version": 1,
            "updated_at": "2026-12-08T01:00:00+00:00",
            "retry_handles": [{"handle": "ORG-A1-RIPE", "failed_at": "2026-12-08T01:00:00+00:00"}],
        }
        local = {
            "state_version": 2,
            "updated_at": "2026-12-08T02:00:00+00:00",
            "retry_handles": [],
            "handle_states": {
                "ORG-A1-RIPE": {
                    "handle": "ORG-A1-RIPE",
                    "status": "completed",
                    "version": 1,
                    "updated_at": "2026-12-08T02:00:00+00:00",
                }
            },
        }
        merged = merge_research_states(remote, local)
        self.assertEqual(merged["retry_handles"], [])
        self.assertEqual(merged["handle_states"]["ORG-A1-RIPE"]["status"], "completed")

        # Also in reverse direction (local is stale, remote already completed)
        merged_rev = merge_research_states(local, remote)
        self.assertEqual(merged_rev["retry_handles"], [])
        self.assertEqual(merged_rev["handle_states"]["ORG-A1-RIPE"]["status"], "completed")

    def test_cyclic_cursor_wraparound_beats_higher_numeric_index(self):
        older_high = {
            "state_version": 5,
            "updated_at": "2026-12-08T03:00:00+00:00",
            "discovery_cursor": 117,
            "discovery_cursor_meta": {
                "cycle_generation": 0,
                "index": 117,
                "processed_count": 117,
                "state_version": 5,
                "updated_at": "2026-12-08T03:00:00+00:00",
            },
        }
        newer_wrapped = {
            "state_version": 6,
            "updated_at": "2026-12-08T04:00:00+00:00",
            "discovery_cursor": 0,
            "discovery_cursor_meta": {
                "cycle_generation": 1,
                "index": 0,
                "processed_count": 120,
                "state_version": 6,
                "updated_at": "2026-12-08T04:00:00+00:00",
            },
        }
        merged = merge_research_states(older_high, newer_wrapped)
        self.assertEqual(merged["discovery_cursor"], 0)
        self.assertEqual(merged["discovery_cursor_meta"]["cycle_generation"], 1)

    def test_candidate_transitions_without_stale_priority_override(self):
        remote = {
            "candidates": {
                "65910": {"asn": 65910, "lifecycle_status": "PR_PENDING", "state_changed_at": "2026-12-01T00:00:00+00:00"},
                "65911": {"asn": 65911, "lifecycle_status": "BLOCKED_AUTHORIZATION", "state_changed_at": "2026-12-01T00:00:00+00:00"},
                "65912": {"asn": 65912, "lifecycle_status": "REJECTED_POLICY", "state_changed_at": "2026-12-01T00:00:00+00:00"},
                "65913": {"asn": 65913, "lifecycle_status": "ADMITTED", "state_changed_at": "2026-12-08T05:00:00+00:00"},
                "65914": {"asn": 65914, "lifecycle_status": "ADMITTED", "state_changed_at": "2026-12-01T00:00:00+00:00"},
            }
        }
        local = {
            "candidates": {
                "65910": {"asn": 65910, "lifecycle_status": "CI_FAILED", "state_changed_at": "2026-12-08T10:00:00+00:00"},
                "65911": {"asn": 65911, "lifecycle_status": "AUTO_APPROVED", "state_changed_at": "2026-12-08T10:00:00+00:00"},
                "65912": {"asn": 65912, "lifecycle_status": "RESEARCH_PENDING", "state_changed_at": "2026-12-08T10:00:00+00:00"},
                "65913": {"asn": 65913, "lifecycle_status": "NEW", "state_changed_at": "2026-12-08T10:00:00+00:00"},  # stale/unverified regression blocked
                "65914": {"asn": 65914, "lifecycle_status": "CORRECTIVE_RESEARCH", "corrective_reason": "infra_changed", "state_changed_at": "2026-12-08T10:00:00+00:00"},
            }
        }
        merged = merge_research_states(remote, local)
        self.assertEqual(merged["candidates"]["65910"]["lifecycle_status"], "CI_FAILED")
        self.assertEqual(merged["candidates"]["65911"]["lifecycle_status"], "AUTO_APPROVED")
        self.assertEqual(merged["candidates"]["65912"]["lifecycle_status"], "RESEARCH_PENDING")
        self.assertEqual(merged["candidates"]["65913"]["lifecycle_status"], "ADMITTED")
        self.assertEqual(merged["candidates"]["65914"]["lifecycle_status"], "CORRECTIVE_RESEARCH")

    def test_newer_remote_preserved_across_all_state_files_and_timeout_recovery(self):
        # Findings: remote non-INVESTIGATING beats local stuck INVESTIGATING
        f_merged = merge_findings_states(
            {"updated_at": "2026-12-08T05:00:00+00:00", "findings": {"AS1:T": {"status": "EXPECTED", "last_researched": "2026-12-08T05:00:00+00:00", "attempts": 2}}},
            {"updated_at": "2026-12-08T04:00:00+00:00", "findings": {"AS1:T": {"status": "INVESTIGATING", "last_researched": "2026-12-08T04:00:00+00:00", "attempts": 1}}},
        )
        self.assertEqual(f_merged["findings"]["AS1:T"]["status"], "EXPECTED")

        # Review state: per-entry newer checked_at wins
        rev_merged = merge_review_states(
            {"updated_at": "2026-12-08T05:00:00+00:00", "entries": {"k1": {"checked_at": "2026-12-08T05:00:00+00:00", "status": "OK"}}},
            {"updated_at": "2026-12-08T04:00:00+00:00", "entries": {"k1": {"checked_at": "2026-12-08T04:00:00+00:00", "status": "OLD"}, "k2": {"checked_at": "2026-12-08T04:00:00+00:00", "status": "NEW"}}},
        )
        self.assertEqual(rev_merged["entries"]["k1"]["status"], "OK")
        self.assertEqual(rev_merged["entries"]["k2"]["status"], "NEW")

        # Health state: preserves max retry_count
        h_merged = merge_production_health_states(
            {"updated_at": "2026-12-08T05:00:00+00:00", "active_incident": {"fingerprint": "abc", "retry_count": 3}},
            {"updated_at": "2026-12-08T04:00:00+00:00", "active_incident": {"fingerprint": "abc", "retry_count": 1}},
        )
        self.assertEqual(h_merged["active_incident"]["retry_count"], 3)

        # asn_audit_prev: preserves valid snapshot if newer lacks it
        a_merged = merge_asn_audit_prev(
            {"generated_at": "2026-12-08T05:00:00+00:00", "monitoring": {"monitored_asns": [{"asn": 1, "layer": "CORPORATE", "snapshot": {"holder": "OK"}}]}},
            {"generated_at": "2026-12-08T04:00:00+00:00", "monitoring": {"monitored_asns": [{"asn": 1, "layer": "CORPORATE", "snapshot": None}]}},
        )
        self.assertEqual(a_merged["monitoring"]["monitored_asns"][0]["snapshot"]["holder"], "OK")

        # dns_bgp_audit_prev: strictly newer wins
        d_merged = merge_dns_bgp_audit_prev(
            {"generated_at": "2026-12-08T05:00:00+00:00", "status": "PASS"},
            {"generated_at": "2026-12-08T04:00:00+00:00", "status": "OLD"},
        )
        self.assertEqual(d_merged["status"], "PASS")


class StateSyncGitIntegrationTests(unittest.TestCase):
    def test_concurrent_push_corruption_recovery_and_save_without_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, repo = _init_repo_with_bare(root)

            # Quality Audit pushes findings & review state without any admission changes
            s_qa = root / "qa"
            s_qa.mkdir()
            r_init = load_research_state(None)
            r_init["candidates"]["65901"] = {"asn": 65901, "lifecycle_status": "NEW"}
            save_research_state(s_qa / "v42-asn-research-state.json", r_init)
            (s_qa / "v42-findings-state.json").write_text(
                json.dumps({"schema": "v42-findings-state-v1", "updated_at": "2026-12-08T01:00:00+00:00", "findings": {"AS1:T": {"status": "EXPECTED", "last_researched": "2026-12-08T01:00:00+00:00"}}}),
                encoding="utf-8",
            )
            (s_qa / "v42-review-state.json").write_text(
                json.dumps({"schema": "v42-review-state-v1", "updated_at": "2026-12-08T01:00:00+00:00", "entries": {"e1": {"checked_at": "2026-12-08T01:00:00+00:00", "status": "OK"}}}),
                encoding="utf-8",
            )
            res1 = push_state(repo, s_qa, retry_delay=0.0)
            self.assertTrue(res1["pushed"])
            self.assertTrue(res1["persisted_to_remote"])
            self.assertEqual(res1["commit"], res1["confirmed_remote_sha"])

            # Auto-Admission pulls into fresh dir (cache loss simulation), updates research state, pushes concurrently
            s_adm = root / "adm"
            p_adm = pull_state(repo, s_adm)
            self.assertIn("v42-findings-state.json", p_adm["files"])
            r_adm = load_research_state(s_adm / "v42-asn-research-state.json")
            r_adm["candidates"]["65901"]["lifecycle_status"] = "AUTO_APPROVED"
            r_adm["candidates"]["65901"]["state_changed_at"] = "2026-12-08T02:00:00+00:00"
            save_research_state(s_adm / "v42-asn-research-state.json", r_adm)
            res2 = push_state(repo, s_adm, retry_delay=0.0)
            self.assertTrue(res2["pushed"])

            # Verify findings & review states are still intact on remote
            s_check = root / "check"
            pull_state(repo, s_check)
            self.assertIn("AS1:T", json.loads((s_check / "v42-findings-state.json").read_text(encoding="utf-8"))["findings"])
            self.assertIn("e1", json.loads((s_check / "v42-review-state.json").read_text(encoding="utf-8"))["entries"])

            # Corrupted local findings JSON must NOT wipe remote findings
            (s_check / "v42-findings-state.json").write_text("{corrupted_json", encoding="utf-8")
            (s_check / "v42-review-state.json").write_text(
                json.dumps({"schema": "v42-review-state-v1", "updated_at": "2026-12-08T03:00:00+00:00", "entries": {"e2": {"checked_at": "2026-12-08T03:00:00+00:00", "status": "OK"}}}),
                encoding="utf-8",
            )
            res3 = push_state(repo, s_check, retry_delay=0.0)
            self.assertIn("v42-findings-state.json", res3["skipped_corrupted_local"])

            # Corrupt remote tip directly -> pull_state raises StateCorruptionError by default, recovers with flag!
            wt_corrupt = root / "wt_corrupt"
            subprocess.run(["git", "fetch", "origin", "v42-maintenance-state"], cwd=repo, check=True)
            subprocess.run(["git", "worktree", "add", "--detach", str(wt_corrupt), "FETCH_HEAD"], cwd=repo, check=True)
            (wt_corrupt / "v42-findings-state.json").write_text("{broken", encoding="utf-8")
            subprocess.run(["git", "add", "v42-findings-state.json"], cwd=wt_corrupt, check=True)
            subprocess.run(["git", "commit", "-m", "corrupt"], cwd=wt_corrupt, check=True)
            subprocess.run(["git", "push", "origin", "HEAD:refs/heads/v42-maintenance-state"], cwd=wt_corrupt, check=True, capture_output=True)
            subprocess.run(["git", "worktree", "remove", "--force", str(wt_corrupt)], cwd=repo, check=True)

            s_bad = root / "bad"
            with self.assertRaises(StateCorruptionError):
                pull_state(repo, s_bad)

            s_rec = root / "rec"
            p_rec = pull_state(repo, s_rec, allow_corrupted_recovery=True)
            self.assertIn("v42-findings-state.json", p_rec["recovered_files"])
            self.assertIn("AS1:T", json.loads((s_rec / "v42-findings-state.json").read_text(encoding="utf-8"))["findings"])


if __name__ == "__main__":
    unittest.main()
