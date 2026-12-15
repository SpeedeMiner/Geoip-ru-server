"""Exercise the production shell orchestrator with offline fixture dependencies.

Use real bash, grep, sha256sum, and the inline Python schema gate. The external
download, compiler installation and Python validator entry points are test doubles;
their invocation order and fail-closed behavior are checked here. Their algorithms
are covered by their own tests and the live v41 build.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / "verify_v41_publication_candidate.sh"
HARD = "PRE_PUBLICATION_V41_HARD_POLICY_GATE"
GUARD = "GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS"
REF = "a" * 40
TAG = "geoip-v41-snapshot-123.1"
VALIDATORS = [
    "build_v41_srs.py",
    "bundle_v41_registry_inputs.py",
    "v41_release_manifest.py",
    "build_v41_mrs.py",
    "bundle_v41_registry_inputs.py",
    "verify_v41_ipverse_archive.py",
    "bundle_v41_registry_inputs.py",
    "validate_v41_telegram.py",
    "validate_v41_block_feed_counts.py",
    "validate_v41_publication_bounds.py",
    "validate_v41_priority_loss.py",
    "bundle_v41_registry_inputs.py:restore:previous-upstream",
    "bundle_v41_registry_inputs.py:restore:candidate-upstream",
    "bundle_v41_registry_inputs.py:restore:previous-block",
    "bundle_v41_registry_inputs.py:restore:candidate-block",
    "source-health",
]


class PublicationCandidateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.candidate = root / "candidate"
        self.candidate.mkdir()
        scripts = root / ".github" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "geoip-v37-builder").mkdir()
        shutil.copyfile(SCRIPT, scripts / SCRIPT.name)
        self.script = scripts / SCRIPT.name
        (scripts / "install_v41_rule_compilers.sh").write_text(
            'install_v41_sing_box() { touch "$1/sing-box"; }\n'
            'install_v41_mihomo() { touch "$1/mihomo"; }\n'
        )
        self.log = root / "calls"
        self.github_env = root / "github-env"
        self.summary = root / "summary"
        runner = root / "runner"
        runner.mkdir()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        previous = root / "previous"
        previous.mkdir()
        self.previous = previous
        self.assets = root / "snapshot-assets"
        self.assets.mkdir()
        self.env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "REAL_PYTHON": sys.executable,
            "TEST_CALLS": str(self.log), "TEST_REF": REF,
            "TEST_PREVIOUS": str(previous), "TEST_FAIL_VALIDATOR": "",
            "TEST_ASSETS": str(self.assets), "TEST_TAG": TAG, "TEST_TAG_SHA": REF,
            "GITHUB_REPOSITORY": "example/geoip",
            "GITHUB_ENV": str(self.github_env),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "RUNNER_TEMP": str(runner),
            "V42_PIPELINE_MODE": "legacy", "REVIEWED_SHA": "", "REVIEWED_BLOCK_FEEDS_SHA": "",
            "V41_OUTPUT_FILE": "geoip_RU.dat",
            "OUTPUT_SHA_FILE": "geoip_RU.dat.sha256sum",
            "V41_BLOCKED_SHA": "blocked.sha256sum",
            "BLOCK_INPUTS_SHA": "block-archive.sha256sum",
            "REGISTRY_INPUTS_SHA": "registry.sha256sum",
            "UPSTREAM_INPUTS_SHA": "upstream.sha256sum",
            "INPUT_PROVENANCE": "inputs.tsv",
            "BLOCK_INPUTS_ARCHIVE": "block-archive.tar.gz",
            "REGISTRY_INPUTS_ARCHIVE": "registry.tar.gz",
            "UPSTREAM_INPUTS_ARCHIVE": "upstream.tar.gz",
            "IPVERSE_BGP_ARCHIVE": "ipverse.tar.gz",
            "RELEASE_MANIFEST": "release.json",
            "V41_MANIFEST": "overlay.json",
            "TELEGRAM_OFFICIAL_INPUT": "telegram.txt",
            "V41_QUALITY_REPORT": "quality.txt",
            "BLOCKED_STATS_INPUT": "stats.tsv",
            "BLOCKED_IP_RAW_INPUT": "ip.lst",
            "BLOCKED_IPRESOLVE_INPUT": "ipresolve.lst",
            "BLOCKED_SUBNET_INPUT": "subnet.lst",
            "RU_PREFIX_INPUT": "origins.txt",
            "RIR_PREFIX_INPUT": "rir.tsv",
            "BLOCKED_IP_INPUT": "blocked.txt",
            "NORMALIZED_DIR": "normalized",
            "REGIONAL_ORIGIN_PREFIXES": "regional-origins.txt",
            "RIR_RUKZBY_PREFIX_INPUT": "rir.tsv",
            "COMPANY_ASN_PREFIXES": "company.txt",
        }
        for name, checksum in [
            ("geoip_RU.dat", self.env["OUTPUT_SHA_FILE"]),
            ("geoip_RU.srs", "geoip_RU.srs.sha256sum"),
            ("geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum"),
            ("blocked.txt", self.env["V41_BLOCKED_SHA"]),
            (self.env["BLOCK_INPUTS_ARCHIVE"], self.env["BLOCK_INPUTS_SHA"]),
            (self.env["REGISTRY_INPUTS_ARCHIVE"], self.env["REGISTRY_INPUTS_SHA"]),
            (self.env["UPSTREAM_INPUTS_ARCHIVE"], self.env["UPSTREAM_INPUTS_SHA"]),
        ]:
            data = name.encode()
            (self.candidate / name).write_bytes(data)
            (self.candidate / checksum).write_text(f"{sha256(data).hexdigest()}  {name}\n")
        for key in ("INPUT_PROVENANCE", "V41_MANIFEST", "TELEGRAM_OFFICIAL_INPUT",
                    "BLOCKED_STATS_INPUT", "BLOCKED_IP_RAW_INPUT", "BLOCKED_IPRESOLVE_INPUT",
                    "BLOCKED_SUBNET_INPUT", "RU_PREFIX_INPUT", "REGIONAL_ORIGIN_PREFIXES", "RIR_RUKZBY_PREFIX_INPUT",
                    "COMPANY_ASN_PREFIXES", "IPVERSE_BGP_ARCHIVE"):
            (self.candidate / self.env[key]).write_text("fixture\n")
        for name in ("geoip_RU_blocked_source_stats.txt", "geoip_RU_input_provenance.tsv",
                     "origins.txt", "regional-origins.txt", "rir.tsv"):
            (previous / name).write_text("prior fixture\n")
        (previous / "geoip_RU.dat").write_bytes(b"previous DAT")
        (previous / "geoip_RU.dat.sha256sum").write_text(
            sha256(b"previous DAT").hexdigest() + "  geoip_RU.dat\n"
        )
        (previous / "geoip_RU_v41_manifest.json").write_text("{}")
        (previous / "geoip_RU_ipverse_snapshot_tag.txt").write_text(TAG + "\n")
        prior_upstream = self.assets / "v41-upstream-inputs.tar.gz"
        prior_upstream.write_bytes(b"previous upstream fixture")
        (previous / "geoip_RU_v41_release_manifest.json").write_text(json.dumps({"assets": {
            prior_upstream.name: {"bytes": prior_upstream.stat().st_size,
                                  "sha256": sha256(prior_upstream.read_bytes()).hexdigest()}}}))
        self.prepare_v42()
        self.env["V42_PIPELINE_MODE"] = "legacy"
        self.quality(HARD, GUARD)
        self.schema(3)
        # All mocks live in the temporary test directory, never in production.
        self.mock(bin_dir / "python3", '''
import os, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == "-":
    os.execv(os.environ["REAL_PYTHON"], [os.environ["REAL_PYTHON"], *args])
name = Path(args[0]).name
if name == "source-health":
    assert ("--check-health" in args) != ("--bind-health" in args)
    assert "--report-only" not in args
    ref = args[args.index("--predecessor-release-sha") + 1]
    assert ref in {os.environ["TEST_REF"], os.environ.get("TEST_NEXT_REF")}
    if "--check-health" in args and os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
        assert ref == os.environ["TEST_REF"] == os.environ["V41_PREFLIGHT_PREDECESSOR_SHA"]
    if "--bind-health" in args and name != os.environ["TEST_FAIL_VALIDATOR"]:
        policy = Path(args[args.index("--manifest") + 1])
        assert policy.read_text() == "fixture\\n"
        policy.write_text("bound " + ref + "\\n")
    for flag in ("--previous-manifest", "--previous-release-manifest", "--previous-origins", "--candidate-origins",
                 "--previous-rir", "--candidate-rir", "--previous-telegram", "--candidate-telegram",
                 "--previous-upstream-root", "--candidate-upstream-root"):
        assert flag in args, flag
    if os.environ.get("V42_PIPELINE_MODE") == "v42":
        for side in ("previous", "candidate"):
            for kind in ("registry-root", "block-root", "ipverse", "ris-bundle"):
                assert "--" + side + "-" + kind in args
with open(os.environ["TEST_CALLS"], "a") as log:
    print(name, file=log)
if name == os.environ["TEST_FAIL_VALIDATOR"]:
    sys.exit(19)
''')
        self.mock(bin_dir / "geoip-ctl", '''
import hashlib, json, os, subprocess, sys
from pathlib import Path
cmd = sys.argv[1]
args = sys.argv[2:]
if cmd == "source-health":
    if "--print-healthy-tag" in args:
        sys.exit(0)
    os.execv(os.environ["REAL_PYTHON"], [os.environ["REAL_PYTHON"], os.environ["TEST_PYTHON_MOCK"], *sys.argv[1:]])
if cmd == "bundle":
    name = "bundle_v41_registry_inputs.py"
elif cmd == "release-manifest":
    name = "v41_release_manifest.py"
elif cmd == "cas" and args and args[0] == "restore-archives":
    url = args[args.index("--url") + 1]
    manifest = json.loads(Path(args[args.index("--manifest") + 1]).read_text())["assets"]
    output = Path(args[args.index("--output") + 1])
    reduced = "--reduced" in args
    names = ["v41-upstream-inputs.tar.gz", "v41-block-inputs.tar.gz"]
    if reduced:
        names += ["v41-registry-inputs.tar.gz", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz"]
    for aname in names:
        dest = output / aname
        res = subprocess.run(["curl", "-o", str(dest), url + "/" + aname], check=False)
        if res.returncode != 0:
            sys.exit(res.returncode)
        data = dest.read_bytes()
        spec = manifest[aname]
        if len(data) != spec["bytes"] or hashlib.sha256(data).hexdigest() != spec["sha256"]:
            label = "upstream archive" if aname == "v41-upstream-inputs.tar.gz" else "mandatory source archive"
            sys.stderr.write(f"ERROR: previous {label} does not match release manifest: {aname}\\n")
            sys.exit(1)
    kinds = ["upstream", "block"] + (["registry"] if reduced else [])
    failed = False
    for kind in kinds:
        for side in ("previous", "candidate"):
            logname = f"bundle_v41_registry_inputs.py:restore:{side}-{kind}"
            with open(os.environ["TEST_CALLS"], "a") as log:
                print(logname, file=log)
            if logname == os.environ["TEST_FAIL_VALIDATOR"]:
                failed = True
    sys.exit(19 if failed else 0)
else:
    raise AssertionError(f"unexpected geoip-ctl invocation: {sys.argv}")
with open(os.environ["TEST_CALLS"], "a") as log:
    print(name, file=log)
if name == os.environ["TEST_FAIL_VALIDATOR"]:
    sys.exit(19)
''')
        self.env["TEST_GEOIP_CTL"] = str(bin_dir / "geoip-ctl")
        self.env["TEST_PYTHON_MOCK"] = str(bin_dir / "python3")
        self.mock(bin_dir / "go", '''
import os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "build"
out = Path(args[args.index("-o") + 1])
shutil.copyfile(os.environ["TEST_GEOIP_CTL"], out)
out.chmod(0o700)
''')
        self.mock(bin_dir / "git", '''
import os, sys
from pathlib import Path
sequence = os.environ.get("TEST_TIPS")
remote = ("https://github.com/example/geoip.git"
          if "PENDING_SHA" in os.environ or sequence or os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
          else "origin")
if sys.argv[1:] == ["ls-remote", "--exit-code", remote, "refs/heads/release"]:
    tip = os.environ.get("TEST_TIP", os.environ["TEST_REF"])
    if sequence:
        state = Path(os.environ["TEST_TIP_STATE"])
        index = int(state.read_text()) if state.exists() else 0
        tip = sequence.split(",")[index]
        state.write_text(str(index + 1))
    print(tip + "\\trefs/heads/release")
else:
    tag = os.environ["TEST_TAG"]
    sha = os.environ["TEST_TAG_SHA"]
    if sequence and not os.environ.get("V41_PREFLIGHT_PREDECESSOR_SHA"):
        index = int(Path(os.environ["TEST_TIP_STATE"]).read_text()) - 1
        sha = sequence.split(",")[index]
        if sha == os.environ["TEST_NEXT_REF"]:
            tag = os.environ["TEST_NEXT_TAG"]
    tag_ref = "refs/tags/" + tag
    assert sys.argv[1:] == ["ls-remote", "--exit-code", "--refs", remote, tag_ref]
    if not sha:
        sys.exit(2)
    print(sha + "\\t" + tag_ref)
''')
        self.mock(bin_dir / "curl", '''
import os, pathlib, shutil, sys
args = sys.argv[1:]
url = args[args.index("-o") - 1]
base = "https://raw.githubusercontent.com/example/geoip/" + os.environ["TEST_REF"] + "/"
asset_url = ("https://github.com/example/geoip/releases/download/"
             + os.environ["TEST_TAG"] + "/")
if os.environ.get("TEST_NEXT_REF"):
    next_base = "https://raw.githubusercontent.com/example/geoip/" + os.environ["TEST_NEXT_REF"] + "/"
    next_asset = "https://github.com/example/geoip/releases/download/" + os.environ["TEST_NEXT_TAG"] + "/"
    if url == next_base + "geoip_RU_ipverse_snapshot_tag.txt":
        pathlib.Path(args[args.index("-o") + 1]).write_text(os.environ["TEST_NEXT_TAG"] + "\\n")
        sys.exit(0)
    url = url.replace(next_base, base).replace(next_asset, asset_url)
if url.startswith(asset_url):
    name = url[len(asset_url):]
    assert name in ("v41-upstream-inputs.tar.gz", "v41-registry-inputs.tar.gz",
                    "v41-block-inputs.tar.gz", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz")
    source = pathlib.Path(os.environ["TEST_ASSETS"]) / name
else:
    assert url.startswith(base), url
    name = url[len(base):]
    assert "/" not in name and name != "v41-upstream-inputs.tar.gz", url
    source = pathlib.Path(os.environ["TEST_PREVIOUS"]) / name
if not source.is_file():
    sys.exit(22)
shutil.copyfile(source, args[args.index("-o") + 1])
''')

    def mock(self, path, body):
        path.write_text("#!" + sys.executable + "\n" + body)
        path.chmod(0o700)

    def quality(self, *lines):
        (self.candidate / self.env["V41_QUALITY_REPORT"]).write_text("\n".join(lines) + "\n")

    def schema(self, value):
        (self.candidate / self.env["RELEASE_MANIFEST"]).write_text(json.dumps({"schema": value, "workflow_run": "repo/123", "run_attempt": 1}))

    def invoke(self):
        self.log.unlink(missing_ok=True)
        self.github_env.unlink(missing_ok=True)
        # No positional arguments: matches the actual publish job.
        return subprocess.run(["bash", str(self.script)], cwd=self.candidate,
                              env=self.env, text=True, capture_output=True, timeout=30, check=False)

    def calls(self):
        return self.log.read_text().splitlines()

    def assert_archive_calls(self, expected):
        calls = self.calls()
        self.assertEqual(calls[:11], expected[:11])
        self.assertCountEqual(calls[11:-1], expected[11:-1])
        self.assertEqual(calls[-1], expected[-1])

    def test_valid_candidate_executes_all_checks_exactly_once(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_archive_calls(VALIDATORS)
        self.assertEqual(self.github_env.read_text(), f"PREVIOUS_RELEASE_SHA={REF}\n")

    def prepare_v42(self):
        self.env["V42_PIPELINE_MODE"] = "v42"
        manifest = self.previous / "geoip_RU_v41_release_manifest.json"
        data = json.loads(manifest.read_text())
        for name in ("v41-registry-inputs.tar.gz", "v41-block-inputs.tar.gz", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz"):
            asset = self.assets / name
            asset.write_bytes(name.encode())
            data["assets"][name] = {"bytes": asset.stat().st_size, "sha256": sha256(asset.read_bytes()).hexdigest()}
        manifest.write_text(json.dumps(data))

    def test_v42_passes_all_raw_inventories(self):
        self.prepare_v42()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_archive_calls(VALIDATORS[:-3] + [
            "bundle_v41_registry_inputs.py:restore:previous-registry",
            "bundle_v41_registry_inputs.py:restore:candidate-registry",
            "bundle_v41_registry_inputs.py:restore:previous-block",
            "bundle_v41_registry_inputs.py:restore:candidate-block",
            VALIDATORS[-1],
        ])
        self.assertEqual(self.github_env.read_text(), f"PREVIOUS_RELEASE_SHA={REF}\n")

    def test_t29_resume_binds_only_the_original_parent_or_promoted_generation(self):
        self.prepare_v42()
        self.env.update(PENDING_PARENT=REF, PENDING_SHA="b"*40)
        for tip, permitted in ((REF, True), ("b"*40, True), ("c"*40, False)):
            with self.subTest(tip=tip):
                self.env["TEST_TIP"] = tip
                result = subprocess.run(["bash", str(self.script), "--check-health"], cwd=self.candidate,
                                        env=self.env, text=True, capture_output=True, check=False, timeout=30)
                self.assertEqual(result.returncode == 0, permitted, result.stderr)
                self.assertFalse(self.github_env.exists())

    def test_pr_preflight_verifies_bound_predecessor_across_release_promotion(self):
        self.prepare_v42()
        next_ref = "b" * 40
        state = self.candidate.parent / "tip-sequence"
        policy = self.candidate / self.env["V41_MANIFEST"]
        original = policy.read_bytes()
        self.env.update(GITHUB_EVENT_NAME="pull_request", TEST_TIP_STATE=str(state))
        for tips, pin, tag_sha, failure, passed, checked in (
            ([REF, REF], REF, REF, "", True, True),
            ([next_ref, next_ref], REF, REF, "", True, True),
            ([REF, next_ref], REF, REF, "", True, True),
            ([REF], "", REF, "", False, False),
            ([REF], "bad", REF, "", False, False),
            ([REF], REF, next_ref, "", False, False),
            ([REF], REF, REF, "source-health", False, True),
        ):
            with self.subTest(tips=tips, pin=pin, tag_sha=tag_sha, failure=failure):
                state.unlink(missing_ok=True)
                self.log.unlink(missing_ok=True)
                self.env.update(TEST_TIPS=",".join(tips), V41_PREFLIGHT_PREDECESSOR_SHA=pin,
                                TEST_TAG_SHA=tag_sha, TEST_FAIL_VALIDATOR=failure)
                result = subprocess.run(["bash", str(self.script), "--check-health"], cwd=self.candidate,
                                        env=self.env, text=True, capture_output=True, check=False, timeout=30)
                self.assertEqual(result.returncode == 0, passed, result.stdout + result.stderr)
                self.assertEqual("source-health" in self.calls(), checked)
                self.assertEqual(policy.read_bytes(), original)
                self.assertFalse(self.github_env.exists())
                if passed:
                    self.assertIn(f"F-043-v2 --check-health PASS predecessor={REF}", result.stdout)

    def test_pr_bind_retries_only_predecessor_race_from_unbound_policy(self):
        next_ref = "b" * 40
        output = self.candidate.parent / "outputs"
        state = self.candidate.parent / "tip-sequence"
        self.env.update(GITHUB_EVENT_NAME="pull_request", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                        GITHUB_OUTPUT=str(output), TEST_NEXT_REF=next_ref, TEST_NEXT_TAG="v41.4",
                        TEST_TIP_STATE=str(state))
        policy = self.candidate / self.env["V41_MANIFEST"]
        for tips, failed_validator, expected_ref, calls in (
            ([REF, REF], "", REF, 1),
            ([REF, next_ref, next_ref, next_ref], "", next_ref, 2),
            ([REF, next_ref, next_ref, REF], "", None, 2),
            ([REF], "source-health", None, 1),
        ):
            with self.subTest(tips=tips, validator=failed_validator):
                output.unlink(missing_ok=True)
                state.unlink(missing_ok=True)
                self.log.unlink(missing_ok=True)
                policy.write_text("fixture\n")
                self.env.update(TEST_TIPS=",".join(tips), TEST_FAIL_VALIDATOR=failed_validator)
                result = subprocess.run(["bash", str(self.script), "--bind-health"], cwd=self.candidate,
                                        env=self.env, text=True, capture_output=True, check=False, timeout=30)
                self.assertEqual(result.returncode == 0, expected_ref is not None, result.stdout + result.stderr)
                self.assertEqual(self.calls().count("source-health"), calls)
                if expected_ref:
                    self.assertIn(f"predecessor_release_sha={expected_ref}\n", output.read_text())
                    self.assertEqual(policy.read_text(), f"bound {expected_ref}\n")
                else:
                    self.assertFalse(output.exists())
                    self.assertEqual(policy.read_text(), "fixture\n")

    def test_v42_same_size_corrupt_raw_archive_blocks_publication(self):
        self.prepare_v42()
        for name in ("v41-registry-inputs.tar.gz", "v41-block-inputs.tar.gz", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz"):
            with self.subTest(name=name):
                asset = self.assets / name
                original = asset.read_bytes()
                asset.write_bytes(b"X" * len(original))
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("previous mandatory source archive does not match release manifest", result.stderr)
                self.assertEqual(self.calls(), VALIDATORS[:11])
                self.assertFalse(self.github_env.exists())
                asset.write_bytes(original)

    def test_missing_or_partial_gate_rejects_candidate(self):
        for lines in [(HARD,), (GUARD,), (HARD, GUARD + " extra"), (HARD + " extra", GUARD)]:
            with self.subTest(lines=lines):
                self.quality(*lines)
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.calls(), VALIDATORS[:8])
                self.assertFalse(self.github_env.exists())

    def test_wrong_schema_rejects_candidate(self):
        for value in (1, 2, 4, "3", None):
            with self.subTest(schema=value):
                self.schema(value)
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("production publication requires the RIS-bound schema 3", result.stderr)
                self.assertEqual(self.calls(), VALIDATORS[:8])
                self.assertFalse(self.github_env.exists())

    def test_tampered_previous_upstream_blocks_before_semantic_gate(self):
        (self.assets / "v41-upstream-inputs.tar.gz").write_bytes(b"tampered archive")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("previous upstream archive does not match release manifest", result.stderr)
        self.assertEqual(self.calls(), VALIDATORS[:11])
        self.assertFalse(self.github_env.exists())

    def test_manual_snapshot_tag_uses_its_bound_asset(self):
        self.env["TEST_TAG"] = "v41.3"
        (self.previous / "geoip_RU_ipverse_snapshot_tag.txt").write_text("v41.3\n")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_archive_calls(VALIDATORS)

    def test_missing_or_invalid_snapshot_marker_fails_closed(self):
        marker = self.previous / "geoip_RU_ipverse_snapshot_tag.txt"
        for value in (None, "", "latest-geoip-client-v41", "../v41.3", "v41.03",
                      "geoip-v41-snapshot-0.1", TAG + "\nv41.3"):
            with self.subTest(marker=value):
                if value is None:
                    marker.unlink(missing_ok=True)
                else:
                    marker.write_text(value + "\n")
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.calls(), VALIDATORS[:11])
                self.assertFalse(self.github_env.exists())

    def test_missing_or_moved_snapshot_ref_fails_closed(self):
        for sha in ("", "b" * 40):
            with self.subTest(sha=sha):
                self.env["TEST_TAG_SHA"] = sha
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Previous snapshot tag does not point to the exact release commit", result.stderr)
                self.assertEqual(self.calls(), VALIDATORS[:11])
                self.assertFalse(self.github_env.exists())

    def test_missing_snapshot_asset_fails_closed(self):
        (self.assets / "v41-upstream-inputs.tar.gz").unlink()
        result = self.invoke()
        self.assertEqual(result.returncode, 22)
        self.assertEqual(self.calls(), VALIDATORS[:11])
        self.assertFalse(self.github_env.exists())

    def test_same_size_corrupt_snapshot_asset_fails_closed(self):
        archive = self.assets / "v41-upstream-inputs.tar.gz"
        original = archive.read_bytes()
        archive.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("previous upstream archive does not match release manifest", result.stderr)
        self.assertEqual(self.calls(), VALIDATORS[:11])
        self.assertFalse(self.github_env.exists())

    def test_failed_publication_validator_stops_before_promotion(self):
        for name in VALIDATORS[8:]:
            with self.subTest(validator=name):
                self.env["TEST_FAIL_VALIDATOR"] = name
                result = self.invoke()
                self.assertEqual(result.returncode, 19, result.stdout + result.stderr)
                if ":restore:" in name:
                    self.assertEqual(self.calls()[:11], VALIDATORS[:11])
                    self.assertCountEqual(self.calls()[11:], VALIDATORS[11:-1])
                else:
                    self.assertEqual(self.calls()[:11], VALIDATORS[:VALIDATORS.index(name) + 1][:11])
                    if name == VALIDATORS[-1]:
                        self.assert_archive_calls(VALIDATORS)
                self.assertFalse(self.github_env.exists())


if __name__ == "__main__":
    unittest.main()
