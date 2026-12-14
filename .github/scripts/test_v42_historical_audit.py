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
            "Build DIRECT GeoIP with Go v42",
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
        self.assertFalse(any("post-PR68" in step.get("name", "") for step in baseline["steps"]))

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

    def test_replay_rejects_wrong_event_and_unknown_mode_before_work(self):
        historical = ("post70", "post72", "publication607", "retired-feeds",
                      "go-extractor", "shadow-parity", "core-loo", "shared-infra")
        rejected = [(mode, event) for mode in historical for event in ("pull_request", "push", "schedule", "workflow_dispatch")]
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
        subprocess.run(["bash", "-n", str(GATE)], check=True)
