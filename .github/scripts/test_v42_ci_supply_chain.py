"""Offline supply-chain guardrails; no downloads or GitHub credentials required."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

SCRIPTS = Path(__file__).resolve().parent
WORKFLOWS = SCRIPTS.parent / "workflows"
INSTALLER = SCRIPTS / "install_v41_rule_compilers.sh"
ACTION_PINS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/cache": ("55cc8345863c7cc4c66a329aec7e433d2d1c52a9", "v6.1.0"),
    "actions/cache/restore": ("55cc8345863c7cc4c66a329aec7e433d2d1c52a9", "v6.1.0"),
    "actions/cache/save": ("55cc8345863c7cc4c66a329aec7e433d2d1c52a9", "v6.1.0"),
    "actions/upload-artifact": ("cf430e030ddbb5b0abf93d22962f4752f3646cd9", "v7.0.2"),
    "actions/download-artifact": ("9000827ccba6bdab643e8b6fd33ac0654aef8333", "v8.0.2"),
    "softprops/action-gh-release": ("76df9a0d4636bcedaa4271df5a97749b18adabf5", "v3.0.6"),
}
TOOL_PINS = {
    "sing-box": "1540533adb3df24f5ad5f14b5c7ca3dbc2401b10a1c1eb278fcadcada47ec6c4",
    "mihomo": "2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06",
    "xray": "8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40",
    "ruff": "94b33791f48cd54ab35ad673a443a5c001d3e6d87effeaba9899070b700d45f3",
    "go-sdk": "e671dcb75494e54486d2d0f25923432f74eaa5f6cbe6d916d4a7a3b6c4f6bfd9",
}
# Only explicit publisher/recovery/persistence jobs may have write permissions.
WRITE_SCOPES = {
    ("locked-inputs-cas.yml", "seed"): {"contents": "write"},
    ("geoip-v41.yml", "publish"): {"contents": "write", "actions": "read"},
    ("geoip-v41.yml", "dispatch-cas"): {"actions": "write"},
    ("geoip-v41.yml", "repair-generation"): {"contents": "write", "actions": "read"},
    ("geoip-v41-cdn-repair.yml", "repair"): {"contents": "write"},
    ("v42-daily-maintenance.yml", "persist-managed-state"): {"contents": "write"},
    ("v42-asn-auto-admission.yml", "persist-managed-state"): {"contents": "write"},
    ("v42-production-health.yml", "recover-health"): {"contents": "read", "actions": "write"},
    ("v42-production-health.yml", "alert-health"): {"contents": "read", "issues": "write"},
    ("v42-production-health.yml", "persist-health-state"): {"contents": "write"},
    ("v42-quality-audit.yml", "persist-quality-state"): {"contents": "write"},
}


def validate_workflow(name, source):
    data = yaml.safe_load(source)
    if not isinstance(data, dict) or data.get("permissions") not in ({}, {"contents": "read"}):
        raise ValueError(f"{name}: non-minimal or missing workflow permissions")
    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError(f"{name}: missing jobs")
    for job_name, job in jobs.items():
        scopes = job.get("permissions")
        if not isinstance(scopes, dict) or any(v not in ("none", "read", "write") for v in scopes.values()):
            raise ValueError(f"{name}/{job_name}: missing explicit job permissions")
        expected = WRITE_SCOPES.get((name, job_name))
        if expected is not None:
            if scopes != expected:
                raise ValueError(f"{name}/{job_name}: unexpected writer scopes")
        elif "write" in scopes.values():
            raise ValueError(f"{name}/{job_name}: unexpected write permission")

    if name == "locked-inputs-cas.yml":
        guard = ("github.ref == 'refs/heads/main' && github.repository == 'SpeedeMiner/Geoip-ru-server' "
                 "&& github.event_name == 'workflow_dispatch'")
        writer_guard = guard + " && needs.resolve.outputs.eligible == 'true'"
        triggers = data.get("on", data.get(True))
        if (set(jobs) != {"regression", "resolve", "seed", "verify", "acceptance", "export-audit"}
                or not isinstance(triggers, dict) or set(triggers) != {"pull_request", "workflow_dispatch"}
                or triggers["pull_request"] != {"branches": ["main"]}
                or jobs["resolve"].get("if") != guard
                or jobs["resolve"].get("needs") != "regression"
                or jobs["resolve"].get("permissions") != {"contents": "read", "actions": "read"}
                or jobs["seed"].get("if") != writer_guard or jobs["verify"].get("if") != writer_guard
                or jobs["acceptance"].get("if") != (
                    "github.event_name == 'pull_request' && github.head_ref == 'fix/v42-cas-public-transport' "
                    "&& github.repository == 'SpeedeMiner/Geoip-ru-server' "
                    "&& github.event.pull_request.head.repo.full_name == github.repository")
                or jobs["acceptance"].get("permissions") != {"contents": "read", "actions": "read"}
                or jobs["acceptance"].get("needs") != "regression"
                or jobs["export-audit"].get("if") != (
                    "github.event_name == 'pull_request' && github.head_ref == 'chore/v42-cas-bootstrap' "
                    "&& github.repository == 'SpeedeMiner/Geoip-ru-server' "
                    "&& github.event.pull_request.head.repo.full_name == github.repository")
                or jobs["export-audit"].get("permissions") != {"contents": "read"}
                or jobs["export-audit"].get("needs") != "regression"
                or jobs["seed"].get("needs") != "resolve" or jobs["verify"].get("needs") != ["resolve", "seed"]
                or jobs["seed"].get("concurrency") != {
                    "group": "locked-inputs-cas-writer", "cancel-in-progress": False}
                or any(jobs[j].get("permissions") != {"contents": "read"} for j in ("regression", "verify"))):
            raise ValueError("CAS workflow must isolate the trusted service writer")
        for job in jobs.values():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    if step.get("with", {}).get("persist-credentials") is not False:
                        raise ValueError("CAS checkout must not persist credentials")

    # Locate every uses mapping in parsed YAML (including reusable job actions).
    lines = source.splitlines()

    def walk(node):
        if isinstance(node, yaml.MappingNode):
            for key, val in node.value:
                if isinstance(key, yaml.ScalarNode) and key.value == "uses":
                    if not isinstance(val, yaml.ScalarNode):
                        raise ValueError(f"{name}: invalid uses")
                    if val.value.startswith("./"):
                        continue
                    action, sep, sha = val.value.rpartition("@")
                    if not sep or not re.fullmatch(r"[0-9a-f]{40}", sha):
                        raise ValueError(f"{name}: unpinned action {val.value}")
                    pin = ACTION_PINS.get(action)
                    if pin is None or pin[0] != sha:
                        raise ValueError(f"{name}: unreviewed action {val.value}")
                    suffix = lines[val.end_mark.line][val.end_mark.column:]
                    if not re.fullmatch(r"\s+#\s+" + re.escape(pin[1]) + r"\s*", suffix):
                        raise ValueError(f"{name}: missing or incorrect version comment for {val.value}")
                else:
                    walk(val)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                walk(child)

    walk(yaml.compose(source))
    for job in jobs.values():
        for step in job.get("steps", []):
            run = step.get("run", "")
            if "--system-site-packages" in run:
                raise ValueError(f"{name}: non-isolated venv")
            for line in re.sub(r"\\\n\s*", " ", run).splitlines():
                if re.search(r"\bpip\s+install\b", line) and not (
                    "--require-hashes" in line and "--no-deps" in line and "--only-binary=:all:" in line
                ):
                    raise ValueError(f"{name}: unlocked pip install")
                if re.search(r"\bgo\s+install\b.*@latest\b|\bcurl\b.*\|\s*(?:sudo\s+)?(?:ba)?sh\b", line):
                    raise ValueError(f"{name}: unchecked executable installer")


class WorkflowTests(unittest.TestCase):
    def test_all_workflows(self):
        paths = sorted(WORKFLOWS.glob("*.yml"))
        self.assertGreater(len(paths), 0)
        for path in paths:
            with self.subTest(path=path.name):
                validate_workflow(path.name, path.read_text(encoding="utf-8"))

    def test_negative_workflow_cases(self):
        good = (
            "permissions: {}\njobs:\n  test:\n    permissions: {contents: read}\n"
            "    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        )
        validate_workflow("fixture.yml", good)
        for bad in (
            good.replace("permissions: {}", "permissions: {contents: write}"),
            good.replace("    permissions: {contents: read}\n", ""),
            good.replace("contents: read", "contents: write"),
            good.replace(ACTION_PINS["actions/checkout"][0], "v7"),
            good.replace("# v7.0.1", ""),
            good.replace("# v7.0.1", "# v4.0.0"),
            good + "      - run: pip install ruff\n",
            good + "      - run: python -m venv --system-site-packages env\n",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_workflow("fixture.yml", bad)

    def test_cas_writer_guard(self):
        name = "locked-inputs-cas.yml"
        source = (WORKFLOWS / name).read_text(encoding="utf-8")
        validate_workflow(name, source)
        for bad in (
            source.replace("github.event_name == 'workflow_dispatch'", "true", 1),
            source.replace("github.ref == 'refs/heads/main'", "true", 1),
            source.replace("github.repository == 'SpeedeMiner/Geoip-ru-server'", "true", 1),
            source.replace("cancel-in-progress: false", "cancel-in-progress: true"),
            source.replace("persist-credentials: false", "persist-credentials: true", 1),
            source.replace("contents: read", "contents: write", 1),
        ):
            with self.subTest(bad=bad[:100]):
                self.assertNotEqual(source, bad)
                with self.assertRaises(ValueError):
                    validate_workflow(name, bad)

    def test_cas_dispatch_boundary(self):
        production = yaml.safe_load((WORKFLOWS / "geoip-v41.yml").read_text())["jobs"]
        dispatch = production["dispatch-cas"]
        self.assertEqual(dispatch["needs"], "publish")
        self.assertEqual(dispatch["if"], (
            "${{ !cancelled() && needs.publish.result == 'success' "
            "&& needs.publish.outputs.generation_verified == 'true' && github.ref == 'refs/heads/main' "
            "&& github.repository == 'SpeedeMiner/Geoip-ru-server' && github.event_name != 'pull_request' }}"
        ))
        self.assertIs(dispatch["continue-on-error"], True)
        self.assertEqual(dispatch["permissions"], {"actions": "write"})
        self.assertEqual(production["publish"]["outputs"]["generation_verified"],
                         "${{ steps.complete_generation.outcome == 'success' }}")
        complete = next(s for s in production["publish"]["steps"] if s.get("id") == "complete_generation")
        self.assertIn("publish_v41_git_refs.sh --complete", complete["run"])
        step, = dispatch["steps"]
        self.assertEqual(step["env"], {"GH_TOKEN": "${{ github.token }}"})
        self.assertIn("actions/workflows/locked-inputs-cas.yml/dispatches", step["run"])
        self.assertIn('-f ref=main', step["run"])
        self.assertIn('inputs[production_run_id]=$GITHUB_RUN_ID', step["run"])
        self.assertIn('inputs[production_run_attempt]=$GITHUB_RUN_ATTEMPT', step["run"])
        cas = yaml.safe_load((WORKFLOWS / "locked-inputs-cas.yml").read_text())
        inputs = cas.get("on", cas.get(True))["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"snapshot_tag", "release_commit", "manifest_sha256",
                                       "production_run_id", "production_run_attempt"})
        self.assertTrue(all(v["required"] is False and v["type"] == "string" for v in inputs.values()))
        resolve = cas["jobs"]["resolve"]["steps"][-1]["env"]
        self.assertEqual(resolve["PRODUCTION_RUN_ID"], "${{ inputs.production_run_id }}")
        self.assertEqual(resolve["PRODUCTION_RUN_ATTEMPT"], "${{ inputs.production_run_attempt }}")
        self.assertEqual(cas["jobs"]["seed"]["steps"][-1]["env"]["CAS_AUTOMATIC_SEED"],
                         "${{ inputs.production_run_id != '' }}")

    def test_release_archive_registry(self):
        source = INSTALLER.read_text(encoding="utf-8")
        rows = re.findall(
            r"^\s+([a-z-]+)\) v41_fetch_compiler '(https://[^']+)' \"\$archive\" '([0-9a-f]{64})' ;;$",
            source, re.MULTILINE,
        )
        self.assertEqual(len(rows), len(TOOL_PINS))
        self.assertEqual({tool: digest for tool, _, digest in rows}, TOOL_PINS)
        self.assertTrue(all("/releases/download/" in url and "/latest/" not in url for _, url, _ in rows))
        subprocess.run(["bash", "-n", str(INSTALLER)], check=True, timeout=10)

    def test_bad_wheel_rejected_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "execnet-2.1.2-py3-none-any.whl").write_bytes(b"tampered wheel")
            requirements = root / "requirements.txt"
            requirements.write_text(
                "execnet==2.1.2 --hash=sha256:67fba928dd5a544b783f6056f449e5e3931a5c378b128bc18501f7ea79e296ec\n"
            )
            result = subprocess.run(
                [sys.executable, "-m", "pip", "download", "--disable-pip-version-check",
                 "--no-index", "--no-cache-dir", "--find-links", str(root), "--require-hashes",
                 "--no-deps", "--only-binary=:all:", "-r", str(requirements), "-d", str(root / "out")],
                capture_output=True, text=True, timeout=45, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("hash", (result.stdout + result.stderr).lower())
            self.assertFalse(list((root / "out").glob("*.whl")))


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payload = self.root / "payload"
        self.archive = self.root / "archive"
        self.marker = self.root / "curl-called"
        self.payload.write_bytes(b"known good bytes")
        self.digest = hashlib.sha256(self.payload.read_bytes()).hexdigest()

    def invoke(self, digest="", *, cache=None, tool=None, unsupported=False):
        env = dict(os.environ, MOCK_PAYLOAD=str(self.payload), MOCK_MARKER=str(self.marker),
                   V41_COMPILER_CACHE_DIR=str(cache) if cache else "")
        script = r"""
set -euo pipefail
source "$1"
curl() {
  printf called > "$MOCK_MARKER"
  while (($#)); do
    if [[ "$1" == --output ]]; then
      cp -- "$MOCK_PAYLOAD" "$2"
      return
    fi
    shift
  done
  return 2
}
if [[ "$5" == yes ]]; then
  uname() { if [[ "$1" == -s ]]; then echo Linux; else echo aarch64; fi; }
fi
if [[ -n "$4" ]]; then
  v41_fetch_pinned_tool "$4" "$2"
else
  v41_fetch_compiler https://example.invalid/never-contacted "$2" "$3"
fi
"""
        return subprocess.run(
            ["bash", "-c", script, "_", str(INSTALLER), str(self.archive), digest,
             tool or "", "yes" if unsupported else "no"],
            env=env, capture_output=True, text=True, timeout=15, check=False,
        )

    def test_valid_download(self):
        result = self.invoke(self.digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.archive.read_bytes(), self.payload.read_bytes())
        self.assertTrue(self.marker.is_file())

    def test_mismatch_removes_download_and_part_file(self):
        self.payload.write_bytes(b"substituted bytes")
        result = self.invoke(self.digest)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.archive.exists())
        self.assertFalse(list(self.root.glob("archive.part.*")))

    def test_missing_and_invalid_digest_stop_before_download(self):
        for digest in ("", "a" * 63, "g" * 64, "A" * 64):
            with self.subTest(digest=digest):
                self.archive.write_bytes(b"stale unverified file")
                result = self.invoke(digest)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.archive.exists())
                self.assertFalse(self.marker.exists())

    def test_verifier_missing_digest_removes_file_even_under_nounset(self):
        self.archive.write_bytes(b"unchecked")
        result = subprocess.run(
            ["bash", "-uc", 'source "$1"; v41_verify_compiler "$2"',
             "_", str(INSTALLER), str(self.archive)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.archive.exists())
        self.assertNotIn("unbound variable", result.stderr)

    def test_valid_cache(self):
        cache = self.root / "cache"
        cache.mkdir()
        (cache / self.archive.name).write_bytes(self.payload.read_bytes())
        result = self.invoke(self.digest, cache=cache)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.archive.read_bytes(), self.payload.read_bytes())

    def test_corrupt_cache_is_fatal_without_fallback(self):
        cache = self.root / "cache"
        cache.mkdir()
        cached = cache / self.archive.name
        cached.write_bytes(b"bad cache")
        result = self.invoke(self.digest, cache=cache)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.archive.exists())
        self.assertFalse(cached.exists())

    def test_unknown_tool_and_unsupported_platform(self):
        for tool, unsupported in (("missing-tool", False), ("sing-box", True)):
            with self.subTest(tool=tool, unsupported=unsupported):
                self.archive.write_bytes(b"stale")
                result = self.invoke(tool=tool, unsupported=unsupported)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.marker.exists())
                self.assertFalse(self.archive.exists())



class QualityStateHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = yaml.safe_load((WORKFLOWS / "v42-quality-audit.yml").read_text())["jobs"]
        cls.compute = cls.jobs["quality-audit"]
        cls.writer = cls.jobs["persist-quality-state"]
        cls.pack = next(s["run"] for s in cls.compute["steps"] if s.get("id") == "state_handoff")
        cls.verify = next(s["run"] for s in cls.writer["steps"] if s.get("name") == "Verify quality state handoff before write")

    def test_writer_boundary(self):
        self.assertEqual(self.compute["permissions"], {"contents": "read"})
        self.assertEqual(self.writer["permissions"], {"contents": "write"})
        self.assertNotIn("v42_state_sync.py push", str(self.compute))
        self.assertIn("refs/heads/main", self.writer["if"])
        self.assertEqual(self.writer["needs"], "quality-audit")
        download = self.writer["steps"][1]["with"]
        self.assertEqual(download["digest-mismatch"], "error")
        self.assertIn("state_artifact_id", download["artifact-ids"])
        self.assertIn("v42_state_sync.py push", self.writer["steps"][-1]["run"])

    def test_handoff_integrity_and_provenance(self):
        for mutation in ("valid", "tamper", "extra", "wrong-run", "wrong-hash", "symlink"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "v42-state"
                source.mkdir()
                name = "v42-review-state.json"
                (source / name).write_text('{"entries": {}}')
                output = root / "output"
                env = dict(os.environ, RUNNER_TEMP=str(root), GITHUB_OUTPUT=str(output),
                           GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
                subprocess.run(["bash", "-c", self.pack], env=env, check=True, timeout=10)
                (source / name).unlink()
                source.rmdir()
                handoff = root / "v42-quality-handoff"
                env["EXPECTED_MANIFEST_SHA"] = output.read_text().strip().split("=", 1)[1]
                if mutation == "tamper":
                    (handoff / name).write_text("{}")
                elif mutation == "extra":
                    (handoff / "unexpected.sh").write_text("not executed")
                elif mutation == "wrong-run":
                    env["GITHUB_RUN_ID"] = "124"
                elif mutation == "wrong-hash":
                    env["EXPECTED_MANIFEST_SHA"] = "0" * 64
                elif mutation == "symlink":
                    (handoff / name).unlink()
                    (handoff / name).symlink_to(output)
                result = subprocess.run(["bash", "-c", self.verify], env=env,
                                        capture_output=True, text=True, check=False, timeout=10)
                if mutation == "valid":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((source / name).read_text(), '{"entries": {}}')
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(source.exists())



class HealthWriterBoundaryTests(unittest.TestCase):
    def test_permissions_and_only_fixed_write_operations(self):
        jobs = yaml.safe_load((WORKFLOWS / "v42-production-health.yml").read_text())["jobs"]
        self.assertEqual(jobs["health-check"]["permissions"],
                         {"contents": "read", "actions": "read", "issues": "read"})
        expected = {
            "recover-health": ({"contents": "read", "actions": "write"}, "health-check"),
            "alert-health": ({"contents": "read", "issues": "write"}, "recover-health"),
            "persist-health-state": ({"contents": "write"}, "recover-health"),
        }
        for name, (scopes, producer) in expected.items():
            job = jobs[name]
            self.assertEqual(job["permissions"], scopes)
            self.assertEqual(job["needs"], producer)
            self.assertIn("refs/heads/main", job["if"])
            self.assertEqual(job["steps"][1]["with"]["digest-mismatch"], "error")
            self.assertIn("handoff_id", job["steps"][1]["with"]["artifact-ids"])
            self.assertIn("manifest digest mismatch", job["steps"][2]["run"])
        for name, job in jobs.items():
            body = "\n".join(s.get("run", "") for s in job["steps"])
            self.assertEqual("gh workflow run geoip-v41.yml --ref main" in body, name == "recover-health")
            self.assertEqual("gh issue create" in body, name == "alert-health")
            self.assertEqual("v42_state_sync.py push" in body, name == "persist-health-state")
        self.assertIn("HEALTH_RECOVERY_AUTHORIZATION: PASS",
                      "\n".join(s.get("run", "") for s in jobs["recover-health"]["steps"]))

    def test_pre_handoff_valid_and_tampered_decision(self):
        jobs = yaml.safe_load((WORKFLOWS / "v42-production-health.yml").read_text())["jobs"]
        pack = next(s["run"] for s in jobs["health-check"]["steps"] if s.get("id") == "handoff_pack")
        verify = next(s["run"] for s in jobs["recover-health"]["steps"] if s.get("id") == "health")
        import json
        import shutil
        from v42_production_health import plan_issue_action
        for mutation in ("valid", "tampered", "wrong-repo", "invalid-retry", "extra"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                health = root / "v42-health"
                state = root / "v42-state"
                health.mkdir()
                state.mkdir()
                report = {"schema": "v42-production-health-v1", "repo": "example/repo",
                          "status": "HEALTHY", "recovery_action": "NONE", "notify_owner": False,
                          "active_run_in_progress": False, "snapshot_tag": "", "generation": ""}
                if mutation == "wrong-repo":
                    report["repo"] = "wrong/repo"
                if mutation == "invalid-retry":
                    report["recovery_action"] = "RETRY_BUILD"
                for name, value in (("runs.json", []), ("jobs.json", {}), ("rolling.json", {}),
                                    ("open_issues.json", []), ("health.json", report),
                                    ("issue_plan.json", plan_issue_action(report, []))):
                    (health / name).write_text(json.dumps(value))
                (health / "health.md").write_text("Health report")
                (state / "v42-production-health-state.json").write_text(
                    '{"schema":"v42-production-health-state-v1"}')
                output = root / "output"
                env = dict(os.environ, RUNNER_TEMP=str(root), GITHUB_OUTPUT=str(output),
                           GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                           GITHUB_REPOSITORY="example/repo", GITHUB_WORKSPACE=str(SCRIPTS.parent.parent))
                subprocess.run(["bash", "-c", pack], env=env, check=True, timeout=10)
                shutil.rmtree(health)
                shutil.rmtree(state)
                handoff = root / "v42-health-pre-handoff"
                env["EXPECTED_MANIFEST_SHA"] = output.read_text().strip().split("=", 1)[1]
                if mutation == "tampered":
                    (handoff / "v42-health/health.json").write_text("{}")
                elif mutation == "extra":
                    (handoff / "unexpected.sh").write_text("not executed")
                result = subprocess.run(["bash", "-c", verify], env=env, capture_output=True,
                                        text=True, check=False, timeout=10)
                if mutation == "valid":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((health / "health.json").is_file())
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(health.exists())



class ManagedWriterBoundaryTests(unittest.TestCase):
    def test_managed_permissions_secrets_and_reconstruction(self):
        for name, compute in (("v42-asn-auto-admission.yml", "asn-auto-admission"),
                              ("v42-daily-maintenance.yml", "daily-maintenance")):
            with self.subTest(workflow=name):
                jobs = yaml.safe_load((WORKFLOWS / name).read_text())["jobs"]
                self.assertEqual(jobs[compute]["permissions"], {"contents": "read", "pull-requests": "read"})
                self.assertNotIn("AUTO_ADMISSION_TOKEN", str(jobs[compute]))
                self.assertNotIn("v42_state_sync.py push", str(jobs[compute]))
                self.assertEqual(jobs["publish-managed-pr"]["permissions"], {"contents": "read"})
                self.assertEqual(jobs["persist-managed-state"]["permissions"], {"contents": "write"})
                for key in ("publish-managed-pr", "persist-managed-state"):
                    self.assertIn("refs/heads/main", jobs[key]["if"])
                    self.assertIn("inputs.dry_run != true", jobs[key]["if"])
                    self.assertEqual(jobs[key]["steps"][1]["with"]["digest-mismatch"], "error")
                writer = jobs["publish-managed-pr"]["steps"]
                self.assertIn("RECONSTRUCTED_PLAN: PASS", next(s["run"] for s in writer if s.get("id") == "reconstruct"))
                self.assertIn("validated plan base changed", str(writer))
                secret_steps = [s for s in writer if "AUTO_ADMISSION_TOKEN" in s.get("env", {})]
                self.assertEqual(len(secret_steps), 1)
                self.assertEqual(secret_steps[0]["if"], "steps.reconstruct.outcome == 'success'")
                self.assertNotIn("AUTO_ADMISSION_TOKEN", str(jobs["persist-managed-state"]))

    def test_pre_handoff_validation_without_credentials(self):
        import json
        import shutil
        for name, compute, state_name, schema in (
            ("v42-asn-auto-admission.yml", "asn-auto-admission",
             "v42-asn-research-state.json", "v42-asn-research-state-v1"),
            ("v42-daily-maintenance.yml", "daily-maintenance",
             "v42-review-state.json", "v42-review-state-v1"),
        ):
            jobs = yaml.safe_load((WORKFLOWS / name).read_text())["jobs"]
            pack = next(s["run"] for s in jobs[compute]["steps"] if s.get("id") == "handoff_pack")
            verify = next(s["run"] for s in jobs["publish-managed-pr"]["steps"] if s.get("id") == "handoff_verify")
            for mutation in ("valid", "tampered", "extra", "wrong-run", "symlink", "wrong-schema"):
                with self.subTest(workflow=name, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    state = root / "v42-state"
                    state.mkdir()
                    payload = json.dumps({"schema": schema})
                    (state / state_name).write_text(payload)
                    output = root / "output"
                    env = dict(os.environ, RUNNER_TEMP=str(root), GITHUB_OUTPUT=str(output),
                               GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                               PLAN_BASE="a" * 40, PUBLISH_READY="false")
                    subprocess.run(["bash", "-c", pack], env=env, check=True, timeout=10)
                    shutil.rmtree(state)
                    handoff = root / f"{compute}-pre-handoff"
                    env["EXPECTED_MANIFEST_SHA"] = output.read_text().strip().split("=", 1)[1]
                    if mutation == "tampered":
                        (handoff / state_name).write_text("{}")
                    elif mutation == "extra":
                        (handoff / "unexpected.sh").write_text("not executed")
                    elif mutation == "wrong-run":
                        env["GITHUB_RUN_ID"] = "124"
                    elif mutation == "symlink":
                        (handoff / state_name).unlink()
                        (handoff / state_name).symlink_to(output)
                    elif mutation == "wrong-schema":
                        raw = b'{"schema":"wrong"}'
                        (handoff / state_name).write_bytes(raw)
                        manifest_path = handoff / "manifest.json"
                        manifest = json.loads(manifest_path.read_bytes())
                        manifest["files"][state_name] = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                        manifest_path.write_text(json.dumps(manifest))
                        env["EXPECTED_MANIFEST_SHA"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                    result = subprocess.run(["bash", "-c", verify], env=env, capture_output=True, text=True,
                                            check=False, timeout=10)
                    if mutation == "valid":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual((state / state_name).read_text(), payload)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(state.exists())



class ManagedPlanReconstructionTests(unittest.TestCase):
    @staticmethod
    def _body(workflow, step_id=None, step_name=None):
        jobs = yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"]
        step = next(s for s in jobs["publish-managed-pr"]["steps"]
                    if (step_id and s.get("id") == step_id) or (step_name and s.get("name") == step_name))
        return step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]

    def test_asn_writer_rebuilds_exact_registry_and_rejects_tampering(self):
        import contextlib
        import json
        import shutil
        from unittest import mock
        import v42_asn_admission as admission
        from v42_asn_research import load_research_state, save_research_state
        from test_v42_asn_admission import _make_approved_entry

        body = self._body("v42-asn-auto-admission.yml", step_id="reconstruct")
        base = "a" * 40
        registry = (".github/data/geoip_RU_company_asns.tsv",
                    ".github/data/geoip_RU_company_asn_policy.tsv", "geoip_RU_company_asns.txt")
        repo = SCRIPTS.parent.parent
        for mutation in ("valid", "digest", "wrong-base", "fingerprint"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                producer, writer = root / "producer", root / "writer"
                for workspace in (producer, writer):
                    data = workspace / ".github/data"
                    data.mkdir(parents=True)
                    for name in ("geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv",
                                 "v41-global-infrastructure-asns.tsv", "v42-verified-service-overlay.tsv"):
                        shutil.copy2(repo / ".github/data" / name, data / name)
                    shutil.copy2(repo / "geoip_RU_company_asns.txt", workspace / "geoip_RU_company_asns.txt")
                out, states = root / "v42-audit-out", root / "v42-state"
                out.mkdir()
                states.mkdir()
                state_path = states / "v42-asn-research-state.json"
                state = load_research_state(None)
                state["candidates"]["65901"] = _make_approved_entry(65901)
                save_research_state(out / "preplan.json", state)
                p_args = dict(data_dir=producer / ".github/data", company_txt_path=producer / "geoip_RU_company_asns.txt")
                admission.mark_admitted_from_registries(state, data_dir=p_args["data_dir"])
                expected = admission.plan_admission_batch(state, base_sha=base, **p_args)
                self.assertTrue(expected["has_changes"])
                admission.apply_admission_plan(expected, state, state_path=state_path, **p_args)
                digests = {name: hashlib.sha256((producer / name).read_bytes()).hexdigest() for name in registry}
                if mutation == "digest":
                    digests[registry[0]] = "0" * 64
                if mutation == "wrong-base":
                    expected["base_sha"] = "b" * 40
                if mutation == "fingerprint":
                    expected["evidence_fingerprint"] = "0" * 64
                (out / "admission_plan.json").write_text(json.dumps(expected))
                (out / "registry-digests.json").write_text(json.dumps(digests))
                w_args = dict(data_dir=writer / ".github/data", company_txt_path=writer / "geoip_RU_company_asns.txt")
                plan_fn, apply_fn, mark_fn = (admission.plan_admission_batch, admission.apply_admission_plan,
                                             admission.mark_admitted_from_registries)
                def fake_git(cmd, **_kwargs):
                    if cmd == ["git", "rev-parse", "HEAD"]:
                        return base + "\n"
                    if cmd == ["git", "diff", "--name-only"]:
                        return "\n".join(registry) + "\n"
                    raise AssertionError(cmd)
                with (contextlib.chdir(writer),
                      mock.patch.dict(os.environ, RUNNER_TEMP=str(root), GITHUB_SHA=base, MAX_BATCH_ASNS="25"),
                      mock.patch.object(subprocess, "check_output", side_effect=fake_git),
                      mock.patch.object(admission, "mark_admitted_from_registries",
                                        side_effect=lambda st: mark_fn(st, data_dir=w_args["data_dir"])),
                      mock.patch.object(admission, "plan_admission_batch",
                                        side_effect=lambda st, **kw: plan_fn(st, **w_args, **kw)),
                      mock.patch.object(admission, "apply_admission_plan",
                                        side_effect=lambda plan, st: apply_fn(plan, st, **w_args))):
                    if mutation == "valid":
                        exec(compile(body, "<asn reconstruction>", "exec"), {})
                        actual = json.loads((out / "validated-plan.json").read_bytes())
                        self.assertEqual(actual["selected_asns"], [65901])
                        self.assertTrue(all((producer / name).read_bytes() == (writer / name).read_bytes()
                                            for name in registry))
                    else:
                        with self.assertRaises(SystemExit):
                            exec(compile(body, "<asn reconstruction>", "exec"), {})
                        self.assertFalse((out / "validated-plan.json").exists())

    def test_maintenance_writer_rebuilds_plan_not_arbitrary_replacement(self):
        import json
        from unittest import mock
        from datetime import datetime, timezone
        import v42_maintenance_actions as maintenance
        from test_v42_pr_c_maintenance_and_review import _setup_full_data_dir

        body = self._body("v42-daily-maintenance.yml", step_id="reconstruct")
        base = "a" * 40
        for mutation in ("valid", "replacement", "wrong-base"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                data_dir, txt_path = _setup_full_data_dir(root)
                out = root / "v42-maint-out"
                out.mkdir()
                (root / "v42-state").mkdir()
                now = datetime.now(timezone.utc)
                report = {"proposed_maintenance_actions": [
                    maintenance.build_maintenance_action(
                        action_type="ADD_ASN", target_file="geoip_RU_company_asns.tsv",
                        original_record={}, proposed_record={"asn": "AS65999", "group": "TestGroup",
                            "entity": "Test Corp", "evidence": "https://rdap.db.ripe.net/autnum/65999"},
                        reason="test verified ASN", subject_asn=65999, base_sha=base, now=now),
                    maintenance.build_maintenance_action(
                        action_type="ADD_ASN", target_file="geoip_RU_company_asn_policy.tsv",
                        original_record={}, proposed_record={"asn": "AS65999", "policy_class": "CORE_CORPORATE",
                            "group": "TestGroup", "note": "Dedicated"}, reason="test policy",
                        subject_asn=65999, base_sha=base, now=now),
                ]}
                (out / "review_schedule.json").write_text(json.dumps(report))
                args = dict(data_dir=data_dir, company_txt_path=txt_path)
                plan_fn = maintenance.plan_maintenance_batch
                expected = plan_fn(maintenance.actions_from_review_report(report, base_sha=base), base_sha=base, **args)
                self.assertTrue(expected["has_changes"])
                expected["selected_action_ids"] = [a["action_id"] for a in expected["selected_actions"]]
                if mutation == "replacement":
                    expected["updated_contents"]["geoip_RU_company_asns.tsv"] += "untrusted replacement\n"
                if mutation == "wrong-base":
                    expected["base_sha"] = "b" * 40
                (out / "maintenance_plan.json").write_text(json.dumps(expected))
                with (mock.patch.dict(os.environ, RUNNER_TEMP=str(root), GITHUB_SHA=base),
                      mock.patch.object(subprocess, "check_output", return_value=base + "\n"),
                      mock.patch.object(maintenance, "plan_maintenance_batch",
                                        side_effect=lambda acts, **kw: plan_fn(acts, **args, **kw))):
                    if mutation == "valid":
                        exec(compile(body, "<maintenance reconstruction>", "exec"), {})
                        actual = json.loads((out / "validated-plan.json").read_bytes())
                        self.assertEqual(actual["updated_contents"], expected["updated_contents"])
                    else:
                        with self.assertRaises(SystemExit):
                            exec(compile(body, "<maintenance reconstruction>", "exec"), {})
                        self.assertFalse((out / "validated-plan.json").exists())

    def test_publish_fetch_guard_refuses_base_drift_before_write(self):
        import json
        from unittest import mock
        import v42_admission_pr as publisher

        base = "a" * 40
        for workflow, compute, out_name, function in (
            ("v42-asn-auto-admission.yml", "asn-auto-admission", "v42-audit-out", "publish_admission_pr"),
            ("v42-daily-maintenance.yml", "daily-maintenance", "v42-maint-out", "publish_maintenance_pr"),
        ):
            body = self._body(workflow, step_name=f"Publish only reconstructed {compute} plan")
            for drift in (False, True):
                with self.subTest(workflow=workflow, drift=drift), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    out = root / out_name
                    out.mkdir()
                    (root / "v42-state").mkdir()
                    (out / "validated-plan.json").write_text(json.dumps({"base_sha": base}))
                    calls = []
                    def fake_runner(cmd, cwd, env=None):
                        calls.append(cmd)
                        if cmd == ["git", "fetch", "origin", "main"]:
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        if cmd == ["git", "rev-parse", "origin/main"]:
                            return subprocess.CompletedProcess(cmd, 0, ("b" * 40 if drift else base) + "\n", "")
                        raise AssertionError(cmd)
                    def fake_publish(_state, _plan, *, runner, **kwargs):
                        result = runner(["git", "fetch", "origin", "main"], Path("."))
                        self.assertEqual(result.returncode, int(drift))
                        return {"status": "FETCH_FAILED" if drift else "PR_CREATED"}
                    with (mock.patch.dict(os.environ, RUNNER_TEMP=str(root), GITHUB_SHA=base,
                                          GITHUB_REPOSITORY="example/repo", AUTO_ADMISSION_TOKEN="fixture",
                                          MAX_BATCH_ASNS="25"),
                          mock.patch.object(publisher, "_default_runner", side_effect=fake_runner),
                          mock.patch.object(publisher, function, side_effect=fake_publish)):
                        if drift:
                            with self.assertRaises(SystemExit):
                                exec(compile(body, "<publish guard>", "exec"), {})
                        else:
                            exec(compile(body, "<publish guard>", "exec"), {})
                    self.assertEqual(calls, [["git", "fetch", "origin", "main"],
                                             ["git", "rev-parse", "origin/main"]])


if __name__ == "__main__":
    unittest.main()
