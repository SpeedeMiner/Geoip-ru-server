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
        steps = {step.get("name"): step for step in jobs["build"]["steps"]}
        for name in (
            "Build DIRECT GeoIP with selected pipeline",
            "Validate pipeline inputs and DIRECT protobuf",
            "Validate overlay and enforce current-build v41 hard/DIRECT policy before release publication (parallel)",
            "Verify final DIRECT against the full official Telegram feed",
            "Verify absolute publication bounds independently",
            "Audit pinned post-PR68 snapshot (Hydra DIRECT)",
            "Compile and verify sing-box and RU-only mihomo rule-sets from the Full DAT",
            "Bind strict source health to the candidate policy",
            "Retain full offline replay result",
        ):
            self.assertIn(name, steps)
        replay = steps["Full offline snapshot replay (all four client files)"]
        self.assertEqual(replay["if"], "github.event_name == 'pull_request'")
        self.assertEqual(replay["run"], 'bash .github/scripts/v41_snapshot_replay_gate.sh current "$PWD"')
        publisher = (WORKFLOWS / "geoip-v41.yml").read_text(encoding="utf-8")
        for token in ("github.head_ref", "GITHUB_HEAD_REF", "post72-replay", "publication607-replay"):
            self.assertNotIn(token, publisher)

    def test_manual_workflow_has_no_publish_or_automatic_trigger(self):
        workflow = load("v42-historical-audit.yml")
        self.assertEqual(set(triggers(workflow)), {"workflow_dispatch", "workflow_call"})
        self.assertEqual(set(workflow["jobs"]), {"audit"})
        self.assertIn("github.event.pull_request.number == 156", workflow["jobs"]["audit"]["if"])
        self.assertIn("github.event_name == 'pull_request'", workflow["jobs"]["audit"]["if"])
        self.assertTrue(all(not step.get("continue-on-error", False) for step in workflow["jobs"]["audit"]["steps"]))
        self.assertEqual(workflow["permissions"], {"contents": "read", "actions": "read"})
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

    def test_replay_rejects_wrong_event_and_unknown_mode_before_work(self):
        for mode, event in (("post70", "pull_request"), ("current", "push"),
                            ("current", "workflow_dispatch"), ("unknown", "workflow_dispatch")):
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
