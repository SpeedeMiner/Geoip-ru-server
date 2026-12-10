"""Exact HOLD window, evidence, durable anchor and scope regressions."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build_v41_overlay as b
import v42_hold as h


class HoldTests(unittest.TestCase):
    scope = "156.224.80.0/24"
    initial = "a" * 40
    previous = "b" * 40
    state_ref = "c" * 40
    first = datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc)

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.policy = self.root / "policy.json"
        self.net = ipaddress.ip_network(self.scope)
        self.rows = {self.net: {"prefix": self.scope, "previous_release": self.initial, "review_on": "2026-12-10"}}
        self.pins = {}
        self.write_release(self.initial, set(self.net.subnets()))
        self.write_release(self.previous, {self.net})
        self.approval = {
            "previous_release": self.initial,
            "snapshot_tag": "geoip-v41-snapshot-123.1",
            "previous_manifest_sha256": self.pins[self.initial],
            "first_failed_at": self.first.isoformat(),
            "mandatory_evidence": {
                kind: {"scope": self.scope, "verified_at": self.first.isoformat(),
                       "valid_until": (self.first + ttl).isoformat(),
                       "reference": "https://example.org/evidence/" + kind}
                for kind, ttl in h.EVIDENCE_TTL.items()
            },
        }

    def write_release(self, ref, networks):
        folder = self.root / ref
        folder.mkdir(exist_ok=True)
        payload = b.encode_geoip({"RU": networks, "PRIVATE": {ipaddress.ip_network("10.0.0.0/8")}})
        (folder / h.DAT).write_bytes(payload)
        raw = json.dumps({"assets": {h.DAT: {"bytes": len(payload), "sha256": h.sha256(payload)}}}).encode()
        (folder / h.RELEASE_MANIFEST).write_bytes(raw)
        self.pins[ref] = h.sha256(raw)

    def evaluate(self, elapsed, *, state_first=None, state_status="SOURCE_UNAVAILABLE", no_state=False,
                 checked=None, approvals=None, rows=None):
        now = self.first + timedelta(seconds=elapsed)
        checked = checked or self.first
        entry = {"prefix": self.scope, "decision": "EVIDENCE_INSUFFICIENT",
                 "status": state_status, "checked_at": checked.isoformat(),
                 "first_failed_at": (state_first or self.first).isoformat()}
        if no_state:
            entry.pop("first_failed_at")
        raw = json.dumps({"schema": "v42-review-state-v1",
                          "entries": {"v41-temporary-release-retention.tsv:" + self.scope: entry}}).encode()
        (self.root / h.STATE_FILE).write_bytes(raw)
        (self.root / "context.json").write_text(json.dumps({
            "effective_as_of": now.isoformat(), "previous_release": self.previous, "state_commit": self.state_ref,
            "state_sha256": h.sha256(raw), "release_manifests": self.pins,
            "published_at": {ref: (self.first - timedelta(hours=1)).isoformat() for ref in self.pins},
        }), encoding="utf-8")
        self.policy.write_text(json.dumps({"schema": 1, "entries": (
            {self.scope: self.approval} if approvals is None else approvals)}), encoding="utf-8")
        return h.evaluate(self.rows if rows is None else rows, policy_path=self.policy,
                          context_dir=self.root, review_date=now.date())

    def test_inclusive_48h_and_expiry(self):
        for seconds, expected in ((-1, set()), (172799, {self.net}), (172800, {self.net}), (172801, set())):
            with self.subTest(seconds=seconds):
                self.assertEqual(self.evaluate(seconds)[0], expected)

    def test_repeat_failure_does_not_renew(self):
        self.assertEqual(self.evaluate(172799, checked=self.first + timedelta(hours=47))[0], {self.net})
        self.assertEqual(self.evaluate(172801, checked=self.first + timedelta(hours=48))[0], set())
        changed = self.first + timedelta(hours=24)
        self.assertEqual(self.evaluate(172799, state_first=changed, checked=changed)[0], set())
        self.assertEqual(self.evaluate(1, no_state=True)[0], set())

    def test_missing_prior_scope_and_no_revived_scope(self):
        self.write_release(self.previous, {next(self.net.subnets())})
        self.assertEqual(self.evaluate(1)[0], set())
        self.write_release(self.previous, {self.net})
        self.write_release(self.initial, {next(self.net.subnets())})
        self.approval["previous_manifest_sha256"] = self.pins[self.initial]
        self.assertEqual(self.evaluate(1)[0], set())
        self.write_release(self.initial, {self.net})
        self.approval["previous_manifest_sha256"] = self.pins[self.initial]
        self.assertEqual(self.evaluate(1, rows={})[0], set())

    def test_initial_release_must_predate_first_failure(self):
        self.evaluate(10)
        path = self.root / "context.json"
        context = json.loads(path.read_text())
        context["published_at"][self.initial] = (self.first + timedelta(seconds=1)).isoformat()
        path.write_text(json.dumps(context))
        self.assertEqual(h.evaluate(self.rows, policy_path=self.policy, context_dir=self.root,
                                    review_date=self.first.date())[0], set())

    def test_invalid_previous_dat_and_manifest(self):
        (self.root / self.previous / h.DAT).write_bytes(b"corrupt")
        self.assertEqual(self.evaluate(1)[0], set())
        self.write_release(self.previous, {self.net})
        (self.root / self.initial / h.RELEASE_MANIFEST).write_text("{}", encoding="utf-8")
        self.assertEqual(self.evaluate(1)[0], set())

    def test_mandatory_evidence_expiry_and_scope(self):
        claim = self.approval["mandatory_evidence"]["rir-stats-country"]
        claim["valid_until"] = (self.first + timedelta(seconds=10)).isoformat()
        self.assertEqual(self.evaluate(10)[0], {self.net})
        self.assertEqual(self.evaluate(11)[0], set())
        claim["valid_until"] = (self.first + timedelta(days=15)).isoformat()
        self.assertEqual(self.evaluate(1)[0], set())
        claim["valid_until"] = (self.first + timedelta(days=14)).isoformat()
        claim["scope"] = "156.224.80.0/25"
        self.assertEqual(self.evaluate(1)[0], set())
        claim["scope"] = self.scope
        self.approval["mandatory_evidence"].pop("prefix-overview")
        self.assertEqual(self.evaluate(1)[0], set())

    def test_hard_exclusions_override_positive_hold_and_conflict_revokes(self):
        held, _ = self.evaluate(1)
        self.assertEqual(held, {self.net})
        hard = {ipaddress.ip_network("156.224.80.5/32")}
        result = b.subtract_networks(held, hard)
        self.assertEqual(sum(net.num_addresses for net in result), 255)
        self.assertFalse(b.intersect(b.intervals(result, 4), b.intervals(hard, 4)))
        self.assertEqual(self.evaluate(1, state_status="GLOBAL_GUARD_CONFLICT")[0], set())

    def test_legacy_and_missing_context_are_fail_closed(self):
        self.assertEqual(self.evaluate(1, approvals={}), (set(), None))
        self.evaluate(1)
        self.assertEqual(h.evaluate(self.rows, policy_path=self.policy, review_date=self.first.date())[0], set())
        self.assertEqual(b.retention_admission(self.rows, reduced=True), set())

    def test_prepare_live_and_replay_use_immutable_published_refs(self):
        self.evaluate(1)
        repo = "SpeedeMiner/Geoip-ru-server"
        api = "https://api.github.com/repos/" + repo
        raw = "https://raw.githubusercontent.com/" + repo
        replies = {}
        for ref, run in ((self.initial, 123), (self.previous, 124)):
            folder = self.root / ref
            manifest = json.loads((folder / h.RELEASE_MANIFEST).read_text())
            manifest.update(workflow_run=f"https://github.com/{repo}/actions/runs/{run}", run_attempt=1)
            content = json.dumps(manifest).encode()
            self.pins[ref] = h.sha256(content)
            replies[f"{raw}/{ref}/{h.RELEASE_MANIFEST}"] = content
            replies[f"{raw}/{ref}/{h.DAT}"] = (folder / h.DAT).read_bytes()
            tag = f"geoip-v41-snapshot-{run}.1"
            replies[f"{api}/git/ref/tags/{tag}"] = json.dumps({"object": {"type": "commit", "sha": ref}}).encode()
            replies[f"{api}/releases/tags/{tag}"] = json.dumps({
                "draft": False, "tag_name": tag, "published_at": "2026-12-09T23:00:00Z",
            }).encode()
        self.approval["previous_manifest_sha256"] = self.pins[self.initial]
        self.policy.write_text(json.dumps({"schema": 1, "entries": {self.scope: self.approval}}))
        for branch, ref in (("release", self.previous), (h.STATE_REF, self.state_ref)):
            replies[f"{api}/git/ref/heads/{branch}"] = json.dumps({"object": {"type": "commit", "sha": ref}}).encode()
        replies[f"{raw}/{self.state_ref}/{h.STATE_FILE}"] = (self.root / h.STATE_FILE).read_bytes()

        def download(url, cap=h.MAX_BYTES):
            payload = replies[url]
            self.assertLessEqual(len(payload), cap)
            return payload

        with patch.object(h, "fetch", side_effect=download):
            live = self.root / "live"
            h.prepare(live, repo, policy_path=self.policy)
            context = json.loads((live / "context.json").read_text())
            replay_manifest = self.root / "replay-manifest.json"
            replay_manifest.write_text(json.dumps({"temporary_hold": {"context": context}}))
            for url in list(replies):
                if url.startswith(api):
                    del replies[url]
            replay = self.root / "replay"
            h.prepare(replay, repo, policy_path=self.policy, replay_manifest=replay_manifest)
            self.assertEqual((live / "context.json").read_bytes(), (replay / "context.json").read_bytes())
            replies[f"{raw}/{self.previous}/{h.DAT}"] = b"tampered"
            with self.assertRaisesRegex(ValueError, "DAT digest mismatch"):
                h.prepare(self.root / "bad", repo, policy_path=self.policy, replay_manifest=replay_manifest)
            self.assertFalse((self.root / "bad").exists())

    def test_policy_clock_and_manifest_mismatch(self):
        held, record = self.evaluate(1)
        self.assertEqual(held, {self.net})
        self.assertEqual(h.evaluate(self.rows, policy_path=self.policy, context_dir=self.root,
                                    review_date=self.first.date() + timedelta(days=1))[0], set())
        registry = self.root / "retention.tsv"
        registry.write_text("prefix\tprevious_release\treview_on\n"
                            + f"{self.scope}\t{self.initial}\t2026-12-10\n", encoding="utf-8")
        with patch.object(h, "build_hold", return_value=(held, record)):
            self.assertEqual(h.verify_hold(registry, {"temporary_hold": record}, reduced=True), held)
            with self.assertRaisesRegex(ValueError, "provenance mismatch"):
                h.verify_hold(registry, {}, reduced=True)


if __name__ == "__main__":
    unittest.main()
