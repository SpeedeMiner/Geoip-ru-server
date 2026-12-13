"""Exact HOLD window, evidence, durable anchor and scope regressions."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import build_v41_overlay as b
import v42_hold as h
import v42_review_schedule as schedule
from v42_review_schedule import retention_failure_diagnostics
from v42_state_sync import merge_review_states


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
                 checked=None, approvals=None, rows=None, entry_override=None):
        now = self.first + timedelta(seconds=elapsed)
        checked = checked or self.first
        entry = {"prefix": self.scope, "decision": "EVIDENCE_INSUFFICIENT",
                 "status": state_status, "checked_at": checked.isoformat(),
                 "first_failed_at": (state_first or self.first).isoformat()}
        if no_state:
            entry.pop("first_failed_at")
        if entry_override is not None:
            entry = entry_override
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

    def test_recovered_epoch_cannot_authorize_old_approval(self):
        recovered = self.first + timedelta(hours=2)
        evidence = {"scope_kind": "PREFIX", "scope": self.scope,
                    "fixed_input_without_retention_covered": True,
                    "verified_at": recovered.isoformat()}
        marker = h.recovery_claim(self.scope, evidence, recovered)
        self.assertIsNotNone(marker)
        entry = {"prefix": self.scope, "decision": "EVIDENCE_INSUFFICIENT",
                 "status": "SOURCE_UNAVAILABLE", "checked_at": recovered.isoformat(),
                 "first_failed_at": self.first.isoformat(), "hold_recovery": marker}
        self.assertEqual(self.evaluate(7200, entry_override=entry)[0], set())
        entry.pop("first_failed_at")
        self.assertEqual(self.evaluate(7200, entry_override=entry)[0], set())
        new_failure = recovered + timedelta(seconds=1)
        entry.update(first_failed_at=new_failure.isoformat(), checked_at=new_failure.isoformat())
        self.assertEqual(self.evaluate(7201, entry_override=entry)[0], set())
        # A new cycle is not automatic routing authority: even new evidence
        # cannot modify the old maintainer approval.
        self.approval["first_failed_at"] = new_failure.isoformat()
        self.assertEqual(self.evaluate(7201, entry_override=entry)[0], {self.net})
        entry["hold_recovery"] = {**marker, "scope_kind": "HOST"}
        self.assertEqual(self.evaluate(7201, entry_override=entry)[0], set())

    def test_transient_unknown_and_stale_keep_only_existing_approval(self):
        for status in ("UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE"):
            with self.subTest(status=status):
                self.assertEqual(self.evaluate(172800, state_status=status)[0], {self.net})
                self.assertEqual(self.evaluate(172801, state_status=status)[0], set())
                self.assertEqual(self.evaluate(10, state_status=status, no_state=True)[0], set())

    def test_recovery_freshness_and_scope(self):
        now = self.first + timedelta(hours=49)
        base = {"scope_kind": "PREFIX", "scope": self.scope,
                "fixed_input_without_retention_covered": True}
        for seconds, valid in ((0, True), (172800, True), (172801, False), (-1, False)):
            evidence = {**base, "verified_at": (now - timedelta(seconds=seconds)).isoformat()}
            self.assertEqual(h.recovery_claim(self.scope, evidence, now) is not None, valid)
        for evidence in (
            base, {**base, "verified_at": "bad"},
            {**base, "verified_at": now.replace(tzinfo=None).isoformat()},
            {**base, "verified_at": now.isoformat(), "scope_kind": "HOST"},
            {**base, "verified_at": now.isoformat(), "scope": "156.224.80.0/25"},
            {**base, "verified_at": now.isoformat(), "fixed_input_without_retention_covered": False},
        ):
            self.assertIsNone(h.recovery_claim(self.scope, evidence, now))
        # Fresh but older than the actual failure is not recovery.
        current = {"prefix": self.scope, "first_failed_at": (now - timedelta(hours=1)).isoformat(),
                   "checked_at": now.isoformat()}
        marker = h.recovery_claim(self.scope, {**base, "verified_at": (now - timedelta(hours=2)).isoformat()}, now)
        result = retention_failure_diagnostics(current, now=now, recovery=marker, scope=self.scope)
        self.assertEqual(result["first_failed_at"], current["first_failed_at"])

    def test_scheduler_persists_recovery_and_reopens_only_on_new_failure(self):
        filename = "v41-temporary-release-retention.tsv"
        state_path = self.root / "review-state.json"
        (self.root / filename).write_text(
            "prefix\tprevious_release\treview_on\n"
            f"{self.scope}\t{self.initial}\t2026-12-10\n", encoding="utf-8")
        client = Mock()
        client.get_json.side_effect = lambda url: {"data": (
            {"asns": [{"asn": 65001}], "announced": True} if "prefix-overview" in url
            else {"located_resources": [{"location": "RU"}]})}
        specs = tuple(item for item in schedule.DATE_SPECS if item[0] == filename)

        def run(now, verified=None):
            evidence = {} if verified is None else {self.scope: {
                "scope_kind": "PREFIX", "scope": self.scope, "verified_at": verified.isoformat(),
                "fixed_input_without_retention_covered": True}}
            schedule.audit_review_dates(self.root, effective_as_of=now, client=client,
                                        review_state_path=state_path, force_recheck=True,
                                        fixed_input_evidence=evidence)
            return schedule.load_review_state(state_path)["entries"][filename + ":" + self.scope]

        with patch.object(schedule, "DATE_SPECS", specs), patch.object(
            schedule, "load_global_guard_asns", return_value=frozenset()
        ):
            failed = run(self.first)
            self.assertEqual(failed["first_failed_at"], self.first.isoformat())
            t1 = self.first + timedelta(hours=1)
            stale = run(t1, t1 - timedelta(hours=49))
            self.assertEqual(stale["status"], "STALE_EVIDENCE")
            self.assertEqual(stale["first_failed_at"], self.first.isoformat())
            t2 = self.first + timedelta(hours=2)
            recovered = run(t2, t2)
            self.assertEqual(recovered["retention_state"], "INDEPENDENT_DIRECT")
            self.assertEqual(recovered["hold_failure_state"], "NO_FAILURE")
            self.assertNotIn("first_failed_at", recovered)
            self.assertEqual(recovered["hold_recovery"]["verified_at"], t2.isoformat())
            t3 = self.first + timedelta(hours=3)
            next_failure = run(t3)
            self.assertEqual(next_failure["first_failed_at"], t3.isoformat())
            self.assertEqual(next_failure["hold_recovery"], recovered["hold_recovery"])

    def test_cli_fixed_input_recovery_and_persistent_merge(self):
        filename = "v41-temporary-release-retention.tsv"
        key = filename + ":" + self.scope
        state_path = self.root / "review-state.json"
        report_path = self.root / "report.json"
        evidence_path = self.root / "fixed-input.json"
        dat = self.root / self.previous / h.DAT
        (self.root / filename).write_text(
            "prefix\tprevious_release\treview_on\n"
            f"{self.scope}\t{self.initial}\t2026-12-09\n", encoding="utf-8")
        client = Mock()
        client.get_json.side_effect = lambda url: {"data": (
            {"asns": [{"asn": 65001}], "announced": True} if "prefix-overview" in url
            else {"located_resources": [{"location": "RU"}]})}
        specs = tuple(item for item in schedule.DATE_SPECS if item[0] == filename)

        def envelope(verified):
            return {
                "schema": "v42-fixed-input-recovery-v1",
                "provenance": {
                    "repository": "SpeedeMiner/Geoip-ru-server",
                    "method": "INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION",
                    "source_commit": "a" * 40,
                    "snapshot_tag": "geoip-v41-snapshot-123.1",
                    "snapshot_manifest_sha256": "b" * 64,
                    "input_set_sha256": "c" * 64,
                    "without_retention_dat_sha256": h.sha256(dat.read_bytes()),
                },
                "entries": {self.scope: {
                    "scope_kind": "PREFIX", "scope": self.scope,
                    "verified_at": verified.isoformat(),
                    "fixed_input_without_retention_covered": True,
                }},
            }

        def run(now, value=None, *, corrupt=False, wrong_pin=False):
            args = ["--data-dir", str(self.root), "--effective-as-of", now.isoformat(),
                    "--review-state", str(state_path), "--json-out", str(report_path)]
            if value is not None:
                raw = b"not json" if corrupt else json.dumps(value).encode()
                evidence_path.write_bytes(raw)
                args += ["--fixed-input-evidence", str(evidence_path),
                         "--fixed-input-evidence-sha256", "0" * 64 if wrong_pin else h.sha256(raw),
                         "--fixed-input-without-retention-dat", str(dat)]
            self.assertEqual(schedule.main(args), 0)
            return schedule.load_review_state(state_path), json.loads(report_path.read_text())

        with patch.object(schedule, "DATE_SPECS", specs), patch.object(
            schedule, "load_global_guard_asns", return_value=frozenset()
        ), patch.object(schedule, "BoundedHttpClient", return_value=client), patch.object(
            schedule, "review_inbox", return_value={
                "schema": "v42-rf-inbox-review-v1", "status": "SKIPPED", "recommendations": [],
            }
        ), patch("builtins.print"):
            t0, t1, t2, t3 = (self.first + timedelta(hours=i) for i in range(4))
            failed, report = run(t0)
            self.assertEqual(report["fixed_input_evidence_status"], "NOT_SUPPLIED")
            self.assertEqual(failed["entries"][key]["first_failed_at"], t0.isoformat())
            stale, _ = run(t1, envelope(t1 - timedelta(hours=49)))
            self.assertEqual(stale["entries"][key]["status"], "STALE_EVIDENCE")
            self.assertEqual(stale["entries"][key]["first_failed_at"], t0.isoformat())
            for mode in ("broken", "pin", "host", "provenance", "future", "dat", "partial"):
                with self.subTest(mode=mode):
                    value = envelope(t1 + timedelta(seconds=1) if mode == "future" else t1)
                    if mode == "host":
                        value["entries"][self.scope]["scope_kind"] = "HOST"
                    if mode == "provenance":
                        value["provenance"]["method"] = "PUBLIC_PROBE"
                    if mode == "dat":
                        value["provenance"]["without_retention_dat_sha256"] = "0" * 64
                    if mode == "partial":
                        self.write_release(self.previous, {next(self.net.subnets())})
                        value = envelope(t1)
                    invalid, report = run(t1, value, corrupt=mode == "broken", wrong_pin=mode == "pin")
                    self.assertEqual(invalid["entries"][key]["first_failed_at"], t0.isoformat())
                    self.assertNotIn("hold_recovery", invalid["entries"][key])
                    if mode != "future":
                        self.assertEqual(report["fixed_input_evidence_status"], "REJECTED")
                    if mode == "partial":
                        self.write_release(self.previous, {self.net})
            recovered, report = run(t2, envelope(t2))
            self.assertEqual(report["fixed_input_evidence_status"], "PIN_AND_COVERAGE_VERIFIED")
            self.assertEqual(recovered["entries"][key]["retention_state"], "INDEPENDENT_DIRECT")
            self.assertNotIn("first_failed_at", recovered["entries"][key])
            for left, right in ((failed, recovered), (recovered, stale)):
                merged = merge_review_states(left, right)
                self.assertNotIn("first_failed_at", merged["entries"][key])
                self.assertEqual(merged["entries"][key]["hold_recovery"],
                                 recovered["entries"][key]["hold_recovery"])
            state_path.write_text(json.dumps(merged), encoding="utf-8")
            later, _ = run(t3)
            self.assertEqual(later["entries"][key]["first_failed_at"], t3.isoformat())
            for left, right in ((later, failed), (stale, later)):
                self.assertEqual(merge_review_states(left, right)["entries"][key]["first_failed_at"],
                                 t3.isoformat())

    def test_private_and_hard_exclusions_win_over_hold(self):
        held, _ = self.evaluate(1)
        private = {ipaddress.ip_network("156.224.80.0/25")}
        hard = {ipaddress.ip_network("156.224.80.128/26")}
        result = b.subtract_networks(b.subtract_networks(held, private), hard)
        self.assertEqual(sum(net.num_addresses for net in result), 64)
        for excluded in (private, hard):
            self.assertFalse(b.intersect(b.intervals(result, 4), b.intervals(excluded, 4)))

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

    def test_new_provider_overlap_carves_hold_without_overriding_independent_routes(self):
        from v41_global_infrastructure_guard import mask_from_evidence

        held, _ = self.evaluate(1)
        self.assertEqual(held, {self.net})
        left, right = self.net.subnets()
        protected, rest = left.subnets()
        for provider, independent, ambiguity, expected in (
            (set(), set(), {}, set()),
            ({left}, set(), {}, {left}),
            ({right}, set(), {}, {right}),
            ({left}, {protected}, {}, {rest}),
            ({left}, set(), {"moas": {protected}}, {rest}),
        ):
            with self.subTest(provider=provider, independent=independent, ambiguity=ambiguity):
                mask = mask_from_evidence(held, {}, independent, provider, ambiguity, authoritative_core=True)
                self.assertEqual(mask, expected)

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
