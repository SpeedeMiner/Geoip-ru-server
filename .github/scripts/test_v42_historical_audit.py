"""F-018: historical comparisons cannot select a production or PR execution path."""
import os
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / "workflows"
GATE = ROOT / "scripts" / "v41_snapshot_replay_gate.sh"


def load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def triggers(workflow):
    return workflow.get("on", workflow.get(True))


class HistoricalAuditTriggerTests(unittest.TestCase):
    def test_publisher_keeps_required_paths_without_branch_name_switches(self):
        workflow = load("geoip-v41.yml")
        self.assertEqual(set(triggers(workflow)), {"workflow_dispatch", "pull_request", "schedule", "push"})
        jobs = workflow["jobs"]
        self.assertIn("publish-preflight", jobs)
        self.assertIn("publish", jobs)
        steps = {step.get("name"): step for step in jobs["assemble"]["steps"]}
        for name in (
            "Build DIRECT GeoIP with selected pipeline",
            "Validate pipeline inputs and DIRECT protobuf",
            "Validate overlay and enforce current-build v41 hard/DIRECT policy before release publication (parallel)",
            "Verify final DIRECT against the full official Telegram feed",
            "Verify absolute publication bounds independently",
            "Compile and verify sing-box and RU-only mihomo rule-sets from the Full DAT",
        ):
            self.assertIn(name, steps)
            self.assertFalse(steps[name].get("continue-on-error", False))
        index = steps["Retain the candidate's Go BGP index"]
        self.assertEqual(index["with"]["path"], "${{ runner.temp }}/v42-bgp-index/")

        baseline = jobs["pr-baseline"]
        self.assertEqual(baseline["needs"], "changes")
        pinned = next(step for step in baseline["steps"] if step.get("name") == "Audit pinned post-PR68 snapshot (Hydra DIRECT)")
        self.assertIn('engine="python"', pinned["run"])
        self.assertFalse(pinned.get("continue-on-error", False))

        candidate = jobs["candidate"]
        evidence = jobs["pr-evidence"]
        self.assertEqual(candidate["needs"], "assemble")
        self.assertEqual(evidence["needs"], ["assemble", "pr-baseline"])
        self.assertEqual(jobs["provider-advisories"]["needs"], evidence["needs"])
        self.assertEqual(jobs["tests"]["needs"], jobs["assemble"]["needs"])
        candidate_steps = [step.get("name") for step in candidate["steps"]]
        self.assertIn("Bind strict source health to the candidate policy", candidate_steps)
        self.assertLess(candidate_steps.index("Bind validated files to this build"),
                        candidate_steps.index("Report exact Antifilter delta and last verified live resolver input"))

        replay_job = jobs["offline-replay"]
        preflight_job = jobs["publish-preflight"]
        self.assertEqual(replay_job["needs"], ["assemble", "candidate"])
        self.assertEqual(preflight_job["needs"], "candidate")
        for job in (replay_job, preflight_job):
            self.assertEqual(job["if"], "github.event_name == 'pull_request'")
            download = next(step for step in job["steps"] if "candidate.outputs.artifact_id" in str(step.get("with", {})))
            self.assertEqual(download["with"]["artifact-ids"], "${{ needs.candidate.outputs.artifact_id }}")
            self.assertEqual(download["with"]["digest-mismatch"], "error")
        replay_steps = {step.get("name"): step for step in replay_job["steps"]}
        self.assertIn("Retain full offline replay result", replay_steps)
        replay = replay_steps["Full offline snapshot replay (all four client files)"]
        self.assertIn('bash .github/scripts/v41_snapshot_replay_gate.sh current "$RUNNER_TEMP/v41-candidate"', replay["run"])
        self.assertFalse(replay.get("continue-on-error", False))
        self.assertIn("offline-replay", jobs["build"]["needs"])
        self.assertIn('require_success offline-replay "$REPLAY_RESULT"', jobs["build"]["steps"][0]["run"])
        self.assertNotIn("provider-advisories", jobs["build"]["needs"])
        publisher = (WORKFLOWS / "geoip-v41.yml").read_text(encoding="utf-8")
        for token in ("github.head_ref", "GITHUB_HEAD_REF", "post72-replay", "publication607-replay"):
            self.assertNotIn(token, publisher)

    def test_manual_workflow_has_no_publish_or_automatic_trigger(self):
        workflow = load("v42-historical-audit.yml")
        self.assertEqual(set(triggers(workflow)), {"workflow_dispatch"})
        self.assertEqual(set(workflow["jobs"]), {"audit"})
        self.assertNotIn("if", workflow["jobs"]["audit"])
        self.assertTrue(all(not step.get("continue-on-error", False) for step in workflow["jobs"]["audit"]["steps"]))
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["jobs"]["audit"]["permissions"], {"contents": "read", "actions": "read"})
        inputs = triggers(workflow)["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs["audit_case"]["options"]), {
            "pr78", "post70", "post72", "publication607", "retired-feeds",
            "go-extractor", "shadow-parity", "core-loo", "shared-infra",
        })
        for field in ("audit_case", "candidate_run_id", "candidate_manifest_sha256"):
            self.assertTrue(inputs[field]["required"])
        steps = {step.get("name"): step for step in workflow["jobs"]["audit"]["steps"]}
        for name in ("Download production snapshot after PR 70 for this change",
                     "Download immutable production 458 for hardening zero-diff replay",
                     "Download immutable production 607 for publication zero-diff replay",
                     "Report PR 78 BGP coverage and exact Antifilter overlap",
                     "Frozen #458 authoritative core and leave-one-out audit (diagnostic only)"):
            self.assertIn(name, steps)
        for name, artifact in (
            ("Download production snapshot after PR 70 for this change", 15947246757),
            ("Download immutable production 458 for hardening zero-diff replay", 15981622868),
            ("Download immutable production 607 for publication zero-diff replay", 16413206909),
        ):
            self.assertEqual(int(steps[name]["with"]["artifact-ids"]), artifact)

    def test_frozen_cases_bind_original_source_and_artifact(self):
        workflow = load("v42-historical-audit.yml")
        steps = {step.get("name"): step for step in workflow["jobs"]["audit"]["steps"]}
        for step, run, artifact in (
            ("Download exact PR78 reporting snapshot", 47777561702, 16040614407),
            ("Download original PR77 candidate for retired-feed parity", 47696808314, 16007899315),
            ("Download original PR80 candidate for shared-infra A/B", 47815371800, 16058906667),
        ):
            with self.subTest(step=step):
                self.assertEqual(int(steps[step]["with"]["run-id"]), run)
                self.assertEqual(int(steps[step]["with"]["artifact-ids"]), artifact)
                self.assertEqual(steps[step]["with"]["digest-mismatch"], "error")
        gate = GATE.read_text(encoding="utf-8")
        for mode, source in (
            ("post70", "8fd8c0eeaaa287e9b36748e9fb16271792eb5885"),
            ("post72", "3787e83d14be02b07e1003b21b404fc7997c9f1e"),
            ("go-extractor", "83f3edf9c896391a0027578ff62606c2cc031502"),
            ("shadow-parity", "2f92932495c9d3b49b1a03d626f76b9b1bc82ffa"),
            ("core-loo", "eca7cca7e70b1610dd6ec7e3e046e1c67e528cff"),
            ("retired-feeds", "f06aecd713690712bf020f1eb46ae1007d942a12"),
            ("shared-infra", "c29676a825c0307c4c48436f3c3a483df50fa9e3"),
        ):
            with self.subTest(mode=mode):
                self.assertIn(f"{mode}) frozen_source={source}", gate)
        self.assertIn('git --no-replace-objects archive "$frozen_source" .github', gate)
        self.assertIn('if [[ "$snapshot" == current || "$snapshot" == publication607 ]]; then', gate)
        self.assertIn('cp -a .github "$restore/"', gate)
        self.assertIn('cp -a "$historical_root/.github" "$restore/"', gate)
        self.assertIn('value="$old_restore/ris"', gate)
        self.assertIn('"$old_env" "$runner_uid" "$parent_netns"', gate)

    def test_reference_feeds_are_immutable_and_fail_closed(self):
        steps = {step.get("name"): step for step in load("v42-historical-audit.yml")["jobs"]["audit"]["steps"]}
        fetch = steps["Fetch retired feeds for PR-only legacy comparison"]["run"]
        rows = [line.split() for line in fetch.splitlines() if " https://" in line and len(line.split()) == 4]
        self.assertEqual(len(rows), 11)
        self.assertEqual(len({row[0] for row in rows}), 11)
        for name, size, digest, url in rows:
            with self.subTest(name=name):
                self.assertGreater(int(size), 0)
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertRegex(url, r"^https://(?:raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-f]{40}/|github\.com/[^/]+/[^/]+/releases/download/[^/]+/)")
        self.assertIn('sha256sum -c -', fetch)
        self.assertIn('stat -c %s', fetch)
        self.assertNotIn('download_v41_upstream_sources.py --profile reference', fetch)
        self.assertFalse(steps["Fetch retired feeds for PR-only legacy comparison"].get("continue-on-error", False))

    def test_replay_rejects_wrong_event_and_unknown_mode_before_work(self):
        historical = ("post70", "post72", "publication607", "retired-feeds",
                      "go-extractor", "shadow-parity", "core-loo", "shared-infra")
        rejected = [(mode, event) for mode in historical for event in ("pull_request", "push", "schedule")]
        rejected += [("current", "push"), ("current", "schedule"),
                     ("current", "workflow_dispatch"), ("unknown", "workflow_dispatch")]
        for mode, event in rejected:
            with self.subTest(mode=mode, event=event):
                result = subprocess.run(
                    ["bash", str(GATE), mode, "/does-not-exist"],
                    env=dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_EVENT_PATH="/does-not-exist"),
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("invalid replay case or trigger", result.stderr)
        result = subprocess.run(
            ["bash", str(GATE), "post70", "/does-not-exist"],
            env=dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"),
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing replay candidate directory", result.stderr)
        subprocess.run(["bash", "-n", str(GATE)], check=True)
