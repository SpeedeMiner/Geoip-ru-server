#!/usr/bin/env python3
"""Pinned input identity checks for the read-only Wave 15A replay matrix.

The baseline uses historical source and independently pinned snapshot bytes.
No routing admission or publication occurs here.
"""
import argparse
from datetime import date
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time

from v41_release_manifest import CORE, MANIFEST, MAX_BYTES, RIS_SCHEMA, RIS_SNAPSHOT
from verify_v41_snapshot_replay import (
    MAX_PROVENANCE, PROVENANCE, compare_client_files, hash_file, load_manifest,
    regular_input, restore_inputs, unique_object,
)

FIXTURE_SCHEMA = "v42-wave15a-fixtures-v1"
POLICY = "geoip_RU_v41_manifest.json"
SHA256 = re.compile(r"[0-9a-f]{64}")
SHA1 = re.compile(r"[0-9a-f]{40}")
MAX_FIXTURE_BYTES = 65536
MAX_POLICY_BYTES = 1024 * 1024


def _valid_digest(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _identity(spec, cap):
    if (not isinstance(spec, dict) or type(spec.get("bytes")) is not int
            or not 0 < spec["bytes"] <= cap or not _valid_digest(spec.get("sha256"), SHA256)):
        raise ValueError("invalid pinned asset identity")
    return {"bytes": spec["bytes"], "sha256": spec["sha256"]}


def _bounded_json(path, limit):
    with regular_input(path) as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError("fixture JSON size outside bound")
    return json.loads(raw, object_pairs_hook=unique_object)


def load_fixture(path, fixture_id):
    """Load a known fixture; reject missing identities, traversal and duplicate keys."""
    doc = _bounded_json(path, MAX_FIXTURE_BYTES)
    if not isinstance(doc, dict) or doc.get("schema") != FIXTURE_SCHEMA:
        raise ValueError("unsupported fixture schema")
    fixtures = doc.get("fixtures")
    if not isinstance(fixtures, dict) or fixture_id not in fixtures:
        raise ValueError("unknown fixture")
    fixture = fixtures[fixture_id]
    if not isinstance(fixture, dict) or not re.fullmatch(r"[0-9]+\.[0-9]+", fixture_id):
        raise ValueError("invalid fixture identity")
    if fixture.get("snapshot_tag") != f"geoip-v41-snapshot-{fixture_id}":
        raise ValueError("fixture snapshot tag mismatch")
    for key in ("release_sha", "source_sha", "predecessor_release_sha"):
        if not _valid_digest(fixture.get(key), SHA1):
            raise ValueError(f"invalid fixture {key}")
    recorded = fixture.get("predecessor_recorded_in_policy")
    if recorded is not None and recorded != fixture["predecessor_release_sha"]:
        raise ValueError("fixture predecessor mismatch")
    as_of = fixture.get("review_as_of")
    if not isinstance(as_of, str) or date.fromisoformat(as_of).isoformat() != as_of:
        raise ValueError("invalid fixture review date")
    role = fixture.get("role")
    pipeline = fixture.get("expected_pipeline")
    profile = fixture.get("source_profile")
    if ((role, pipeline, profile) not in {
        ("core-baseline", "v42", "v42-authoritative-core"),
        ("legacy-positive-p10-and-hydra", "legacy", None),
    }):
        raise ValueError("fixture role/profile mismatch")
    _identity(fixture.get("release_manifest"), 16384)
    assets = fixture.get("assets")
    if not isinstance(assets, dict) or assets.keys() != set(RIS_SNAPSHOT):
        raise ValueError("fixture asset inventory mismatch")
    for name, spec in assets.items():
        cap = MAX_PROVENANCE if name == PROVENANCE else MAX_POLICY_BYTES if name == POLICY else MAX_BYTES
        _identity(spec, cap)
    run, attempt = fixture_id.split(".")
    if (fixture.get("workflow_run") != f"https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/{run}"
            or type(fixture.get("run_attempt")) is not int or fixture["run_attempt"] != int(attempt)):
        raise ValueError("fixture run/attempt mismatch")
    return fixture


def verify_fixture_assets(fixture, inputs, *, release_sha):
    """Verify actual regular-file bytes against independent pins, not metadata alone.

    The caller must resolve the immutable tag and use read-only inputs for replay.
    No input is extracted here; the existing snapshot verifier owns extraction.
    """
    if release_sha != fixture["release_sha"]:
        raise ValueError("fixture release SHA mismatch")
    spec = _identity(fixture["release_manifest"], 16384)
    path = inputs / MANIFEST
    release = load_manifest(path, spec["sha256"])
    if hash_file(path, spec["bytes"]) != spec:
        raise ValueError("release manifest size mismatch")
    if (release["schema"] != RIS_SCHEMA or release["source_commit"] != fixture["source_sha"]
            or release.get("workflow_run") != fixture["workflow_run"]
            or release.get("run_attempt") != fixture["run_attempt"]):
        raise ValueError("fixture source/run identity mismatch")
    assets = {name: _identity(item, MAX_PROVENANCE if name == PROVENANCE else MAX_BYTES)
              for name, item in fixture["assets"].items()}
    if release["assets"] != assets:
        raise ValueError("fixture asset inventory differs from pinned release manifest")
    policy_bytes = BytesIO()
    for name, expected in assets.items():
        actual = hash_file(inputs / name, expected["bytes"], output=policy_bytes if name == POLICY else None)
        if actual != expected:
            raise ValueError(f"fixture asset bytes mismatch: {name}")
    raw = policy_bytes.getvalue()
    if len(raw) > MAX_POLICY_BYTES or hashlib.sha256(raw).hexdigest() != assets[POLICY]["sha256"]:
        raise ValueError("fixture policy manifest identity mismatch")
    policy = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(policy, dict) or policy.get("review_as_of") != fixture["review_as_of"]
            or policy.get("source_profile") != fixture["source_profile"]
            or policy.get("predecessor_release_sha") != fixture["predecessor_recorded_in_policy"]
            or policy.get("output_sha256") != assets["geoip_RU.dat"]["sha256"]
            or policy.get("input_provenance_sha256") != assets[PROVENANCE]["sha256"]):
        raise ValueError("fixture policy identity mismatch")
    guard = policy.get("global_infrastructure_guard")
    if not isinstance(guard, dict) or any(
        guard.get(key) != value for key, value in fixture["historical_p10"].items()
    ):
        raise ValueError("fixture policy P10 identity mismatch")
    return release, policy


# Explicit allowlist from the existing offline replay workflow.
REPLAY_VARS = frozenset("""
V42_PIPELINE_MODE V42_BGP_INDEX_ENGINE NORMALIZED_DIR RETENTION_TABLE V41_ADVISORY_DUPES AFRINIC_STATS
APNIC_STATS ARIN_STATS ASN_MANIFEST ASN_STATS BLOCKED_BASELINE_INPUT BLOCKED_CHECKSUMS_INPUT
BLOCKED_COMMUNITY_INPUT BLOCKED_IPRESOLVE_INPUT BLOCKED_IPRESOLVE_ONLY_INPUT BLOCKED_IPSUM_INPUT BLOCKED_IP_EXACT_INPUT BLOCKED_IP_INPUT
BLOCKED_IP_RAW_INPUT BLOCKED_IP_SHA_FILE BLOCKED_REFILTER_INPUT BLOCKED_REVIEW_INPUT BLOCKED_STATS_INPUT BLOCKED_SUBNET_INPUT
BY_KZ_ASN_REGISTRY CATEGORY_AUDIT CATEGORY_FILE COMPANY_ASN_MANIFEST COMPANY_ASN_POLICY COMPANY_ASN_PREFIXES
COMPANY_ASN_REGISTRY CORE_COMPANY_PREFIXES DAVOYAN_INPUT DIGNE_INPUT ESCAPINGWORM_OPERATOR_INPUT GLOBAL_BGP_PREFIX_INPUT
GOLUKON_INPUT GRIMBIRD_INPUT HXEHEX_INPUT HXEHEX_IP_INPUT HYDRA_INPUT IANA_PRIVATE_PREFIX_INPUT
IANA_REACHABLE_PREFIX_INPUT IANA_V4_CSV IANA_V6_CSV INPUT_PROVENANCE INPUT_PROVENANCE_SHA IPVERSE_BGP_ARCHIVE
KIRILL_INPUT KY_SERVICES_INPUT KY_STANDARD_V4_INPUT KY_STANDARD_V6_INPUT LACNIC_STATS LOYALSOLDIER_BY_INPUT
LOYALSOLDIER_PRIVATE_INPUT LOYALSOLDIER_RU_INPUT OUTPUT_FILE OUTPUT_SHA_FILE PROVENANCE_FILE QUALITY_REPORT
REGIONAL_ORIGIN_PREFIXES RIPENCC_STATS RIR_PREFIX_INPUT RIR_RUKZBY_PREFIX_INPUT RIR_RUKZBY_STATS RIR_STATS
RU_ASN_REGISTRY RU_PREFIX_INPUT SHARED_INFRASTRUCTURE_PREFIXES SOURCE_COUNTS SOURCE_FILE TELEGRAM_OFFICIAL_INPUT
V2FLY_INPUT V38_PINNED_IPRESOLVE_INPUT V38_PINNED_IP_INPUT V38_PINNED_SUBNET_INPUT V41_BLOCKED_FILE V41_BLOCKED_PROVENANCE
V41_BLOCKED_SHA V41_MANIFEST V41_METRICS V41_OUTPUT_FILE V41_PREFIX_PROVENANCE V41_QUALITY_REPORT
W1ZARDZ_INPUT
""".split())
TOOLS = ("geoip-direct-ru-by-kz-v37-builder", "sing-box", "mihomo")


def parse_replay_env(raw):
    if not raw.endswith(b"\0") or len(raw) > 65536:
        raise ValueError("invalid replay environment framing")
    result = {}
    for item in raw[:-1].decode("utf-8").split("\0"):
        name, separator, value = item.partition("=")
        if not separator or name not in REPLAY_VARS or name in result or not value:
            raise ValueError("invalid replay environment key")
        result[name] = value
    if result.keys() != REPLAY_VARS:
        raise ValueError("incomplete replay environment")
    return result


def validate_isolation(uid, expected_uid, current, parent, read_only):
    if uid == 0 or uid != expected_uid or not current or not parent or current == parent or not read_only:
        raise ValueError("baseline requires non-root separate network namespace and read-only inputs")


def validate_output(out, roots):
    target = out.resolve()
    if out.exists() or out.is_symlink() or any(
        target.is_relative_to(root.resolve()) or root.resolve().is_relative_to(target)
        for root in roots
    ):
        raise ValueError("output must be new and separate from immutable inputs")


def baseline_result(fixture):
    return {
        "schema": "v42-wave15a-v1", "case": "baseline", "status": "NOT_RUN",
        "reason": "baseline not executed",
        "identity": {key: fixture[key] for key in (
            "snapshot_tag", "release_sha", "source_sha", "review_as_of",
            "predecessor_release_sha", "source_profile",
        )},
        "release_manifest_sha256": fixture["release_manifest"]["sha256"],
        "delta": None, "delta_status": "NOT_MEASURED",
        "client_assets": None, "guards": None,
        "hold": {"context": fixture["hold_context"], "expiry_verified": None},
        "attempts": [], "tool_digests": None, "transfer_bytes": None,
    }


def run_with_retry(attempt):
    rows = [attempt(300)]
    if rows[0]["status"] == "TIMEOUT":
        rows.append(attempt(600))
    return rows


def _git(repo, *args, stdout=subprocess.PIPE):
    env = {"PATH": "/usr/bin:/bin", "GIT_NO_LAZY_FETCH": "1",
           "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    return subprocess.run(
        ["git", "--no-replace-objects", "-c", "protocol.allow=never", "-C",
         str(repo), *args], env=env, stdout=stdout, stderr=subprocess.DEVNULL,
        check=True, timeout=60,
    ).stdout


def _readonly(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def _measure(command, cwd, log, timeout):
    started = time.monotonic()
    timed_out = False
    with log.open("xb") as stream:
        child = subprocess.Popen(command, cwd=cwd, stdout=stream, stderr=stream,
                                 env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
                                 start_new_session=True)
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                break
            if time.monotonic() - started >= timeout:
                timed_out = True
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status, usage = os.wait4(child.pid, 0)
                break
            time.sleep(0.05)
        child.returncode = os.waitstatus_to_exitcode(status)
    return {
        "status": "TIMEOUT" if timed_out else "EXITED",
        "exit_code": child.returncode, "timeout_seconds": timeout,
        "wall_seconds": round(time.monotonic() - started, 6),
        "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 6),
        "peak_rss_kib": usage.ru_maxrss,
        "disk_bytes": None, "transfer_bytes": None,
        "memory_metric": "Linux wait4 ru_maxrss for reaped process",
    }


def execute_baseline(args, fixture, report):
    inputs, repo, tools, out = (p.resolve() for p in (
        args.inputs, args.source_repo, args.tools, args.out))
    validate_isolation(os.getuid(), args.runner_uid, os.readlink("/proc/self/ns/net"),
                       args.parent_netns, all(_readonly(p) for p in (inputs, repo, tools)))
    for key in ("release_sha", "source_sha"):
        sha = fixture[key]
        if _git(repo, "rev-parse", "--verify", sha + "^{commit}").decode().strip() != sha:
            raise ValueError("historical Git identity mismatch")
    parents = [line[7:] for line in _git(repo, "cat-file", "-p", fixture["release_sha"])
               .decode().split("\n\n", 1)[0].splitlines() if line.startswith("parent ")]
    if parents != [fixture["predecessor_release_sha"]]:
        raise ValueError("historical predecessor mismatch")
    manifest, _ = verify_fixture_assets(fixture, inputs, release_sha=args.release_sha)
    report["asset_bytes_verified"] = True
    report["isolation"] = {"non_root": True, "network_namespace": True,
                           "read_only_inputs_source_tools": True}
    tool_digests = {}
    for name in TOOLS:
        path = tools / name
        if not os.access(path, os.X_OK):
            raise ValueError("missing executable tool")
        tool_digests[name] = hash_file(path, MAX_BYTES)
    report["tool_digests"] = tool_digests
    with regular_input(args.env_file) as stream:
        env = parse_replay_env(stream.read(65537))
    with tempfile.TemporaryDirectory(prefix=".wave15a-private-", dir=out.parent) as tmp:
        root = Path(tmp)
        frozen = root / "restored"
        restored = restore_inputs(manifest, inputs, repo, frozen)
        from v41_riswhois import verify_bundle
        verify_bundle(frozen / "v41-riswhois-inputs.tar.gz", frozen / "ris")
        report["restored_files"] = len(restored)
        raw_identity = {name: hash_file(frozen / name, MAX_BYTES) for name in restored}
        if raw_identity[PROVENANCE] != manifest["assets"][PROVENANCE]:
            raise ValueError("restored baseline provenance mismatch")
        archive = root / "source.tar"
        with archive.open("xb") as stream:
            _git(repo, "archive", fixture["source_sha"], ".github", stdout=stream)
        source = root / "historical"
        source.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(source, filter="data")
        report["historical_source_tree"] = _git(
            repo, "rev-parse", fixture["source_sha"] + ":.github").decode().strip()

        def attempt(seconds):
            work = root / f"attempt-{seconds}"
            shutil.copytree(frozen, work)
            shutil.copytree(source / ".github", work / ".github")
            values = {**env, "OFFLINE_RIS": str(work / "ris"),
                      "OFFLINE_TOOLS": str(tools), "V41_REVIEW_AS_OF": fixture["review_as_of"],
                      "V42_PIPELINE_MODE": fixture["expected_pipeline"],
                      "V42_BGP_INDEX_ENGINE": "python", "PATH": "/usr/bin:/bin"}
            env_path = root / f"env-{seconds}"
            env_path.write_bytes(b"".join(
                f"{key}={value}\0".encode() for key, value in sorted(values.items())))
            row = _measure(
                ["/bin/bash", ".github/scripts/replay_v41_offline.sh", str(env_path),
                 str(args.runner_uid), args.parent_netns],
                work, root / f"replay-{seconds}.log", seconds)
            row["client_assets"] = None
            try:
                row["raw_inputs_unchanged"] = all(
                    hash_file(work / name, MAX_BYTES) == spec for name, spec in raw_identity.items())
            except (OSError, ValueError):
                row["raw_inputs_unchanged"] = False
            if not row["raw_inputs_unchanged"]:
                row["status"] = "ERROR"
                row["reason"] = "baseline input bytes changed"
            elif row["status"] == "TIMEOUT":
                row["reason"] = "replay deadline exceeded"
            elif row["exit_code"] != 0:
                row["status"] = "ERROR"
                row["reason"] = "historical replay exited nonzero"
            else:
                clients = compare_client_files(manifest, work)
                row["client_assets"] = clients
                if set(clients) == set(CORE) and all(item["match"] for item in clients.values()):
                    row["status"] = "BASELINE_CLIENT_PARITY"
                    row["reason"] = "four client binaries and four sidecars match"
                else:
                    row["status"] = "NO_GO"
                    row["reason"] = "historical replay client mismatch"
            return row

        report["attempts"] = run_with_retry(attempt)
        last = report["attempts"][-1]
        report["status"] = last["status"]
        report["reason"] = last["reason"]
        report["client_assets"] = last["client_assets"]
        if any(hash_file(tools / name, MAX_BYTES) != spec for name, spec in tool_digests.items()):
            raise ValueError("offline tool bytes changed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--case", choices=("baseline",), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--source-repo", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--runner-uid", type=int, required=True)
    parser.add_argument("--parent-netns", required=True)
    parser.add_argument("--env-file", type=Path, required=True)
    args = parser.parse_args(argv)
    validate_output(args.out, (args.inputs, args.source_repo, args.tools))
    fixture = load_fixture(args.fixture, args.fixture_id)
    args.out.mkdir(mode=0o700)
    report = baseline_result(fixture)
    try:
        execute_baseline(args, fixture, report)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, tarfile.TarError) as exc:
        report.update(status="ERROR", reason=type(exc).__name__, client_assets=None)
    (args.out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["status"])
    return int(report["status"] != "BASELINE_CLIENT_PARITY")


if __name__ == "__main__":
    raise SystemExit(main())
