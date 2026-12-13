#!/usr/bin/env python3
"""Pinned input identity checks for the read-only Wave 15A replay matrix.

The baseline uses historical source and independently pinned snapshot bytes.
No routing admission or publication occurs here.
"""
import argparse
import csv
from datetime import UTC, date, datetime, timedelta
import hashlib
import ipaddress
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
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


def baseline_result(fixture, case="baseline"):
    return {
        "schema": "v42-wave15a-v1", "case": case, "status": "NOT_RUN",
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



def logical_workspace_bytes(root):
    """Snapshot logical bytes of regular files, excluding symlinks and duplicate inodes."""
    seen = set()
    total = 0
    try:
        for directory, _, files in os.walk(root, followlinks=False):
            for name in files:
                path = Path(directory) / name
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                key = (info.st_dev, info.st_ino)
                if key not in seen:
                    seen.add(key)
                    total += info.st_size
    except OSError:
        return None
    return total


def namespace_counters():
    """Read Linux network-namespace byte counters; not upstream payload sizes."""
    try:
        result = {}
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
            name, _, fields = line.partition(":")
            values = fields.split()
            if len(values) != 16 or name.strip() in result:
                return None
            result[name.strip()] = (int(values[0]), int(values[8]))
        return result or None
    except (OSError, ValueError):
        return None


def transfer_delta(before, after):
    if not before or not after or before.keys() != after.keys():
        return None
    deltas = [new - old for name in before for old, new in zip(before[name], after[name], strict=True)]
    return sum(deltas) if all(value >= 0 for value in deltas) else None


def _measure(command, cwd, log, timeout, *, extra_env=None):
    disk_before = logical_workspace_bytes(log.parent)
    network_before = namespace_counters()
    started = time.monotonic()
    timed_out = False
    with log.open("xb") as stream:
        child = subprocess.Popen(command, cwd=cwd, stdout=stream, stderr=stream,
                                 env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", **(extra_env or {})},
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
    wall = round(time.monotonic() - started, 6)
    disk_after = logical_workspace_bytes(log.parent)
    transfer = transfer_delta(network_before, namespace_counters())
    return {
        "status": "TIMEOUT" if timed_out else "EXITED",
        "exit_code": child.returncode, "timeout_seconds": timeout,
        "wall_seconds": wall,
        "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 6),
        "peak_rss_kib": usage.ru_maxrss,
        "disk_bytes": disk_after, "disk_before_bytes": disk_before,
        "disk_delta_bytes": disk_after - disk_before if disk_after is not None and disk_before is not None else None,
        "disk_metric": "logical regular-file bytes in private scratch root; not peak or physical I/O",
        "disk_input_block_ops": usage.ru_inblock, "disk_output_block_ops": usage.ru_oublock,
        "transfer_bytes": transfer,
        "transfer_metric": "namespace interface RX+TX delta (loopback counted both ways); not upstream download size",
        "memory_metric": "Linux wait4 ru_maxrss for reaped process",
    }



# A–E are raw omissions, not materialized one-at-a-time LOO. Keep PRIVATE
# and all mandatory sources in every variant, including the combined case.
RAW_OMISSIONS = {
    "A": ("v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"),
    "B": ("loyalsoldier-ru.dat", "loyalsoldier-by.dat"),
    "C": ("hydra-geoip.dat",),
    "D": ("w1zardz-ru-ipv4.txt",),
}
RAW_OMISSIONS["E"] = tuple(name for names in RAW_OMISSIONS.values() for name in names)
RAW_OMISSIONS["G"] = (*RAW_OMISSIONS["E"], "antifilter-ip.lst", "antifilter-ipresolve.lst",
                      "antifilter-ipsum.lst", "antifilter-community.lst", "refilter-ipsum.lst",
                      "geoip_RU_v38_approved_blocked_baseline.txt",
                      "geoip_RU_v38_pinned_antifilter-ip.lst",
                      "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
                      "geoip_RU_v38_pinned_antifilter-subnet.lst")
IANA_DERIVED = ("geoip_RU_iana_non_global_prefixes.txt", "geoip_RU_iana_global_exceptions.txt")


def omit_raw_sources(root, case):
    """Remove exactly the scenario files and derive a separate provenance TSV."""
    from bundle_v41_registry_inputs import HEADER
    names = RAW_OMISSIONS[case]
    provenance = root / PROVENANCE
    original = hash_file(provenance, MAX_PROVENANCE)
    with regular_input(provenance) as stream:
        text = stream.read(MAX_PROVENANCE + 1)
    if len(text) > MAX_PROVENANCE:
        raise ValueError("oversized variant provenance")
    rows = list(csv.reader(StringIO(text.decode("utf-8")), delimiter="\t"))
    if not rows or rows[0] != HEADER or any(len(row) != len(HEADER) for row in rows[1:]):
        raise ValueError("invalid baseline provenance")
    if any(sum(row[1] == name for row in rows[1:]) != 1 for name in names):
        raise ValueError("omitted source does not have unique baseline provenance")
    removed = {name: hash_file(root / name, MAX_BYTES) for name in names}
    buffer = StringIO(newline="")
    writer = csv.writer(buffer, delimiter="\t", lineterminator="\n")
    writer.writerows([rows[0], *(row for row in rows[1:] if row[1] not in names)])
    # The caller creates a private variant, never passes the frozen original.
    for name in names:
        (root / name).unlink()
    provenance.write_text(buffer.getvalue(), encoding="utf-8")
    return {"removed": removed, "baseline_provenance": original,
            "variant_provenance": hash_file(provenance, MAX_PROVENANCE)}


def missing_extract_input(log, omitted):
    """Only an exact missing-source error from the real extractor is a hook refusal."""
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 8192))
        lines = stream.read().decode("utf-8", errors="replace").splitlines()
    return next((name for name in omitted
                 if f"open {name}: no such file or directory" in lines), None)


def execute_raw_omission(case, frozen, baseline, tools, root):
    """Run the pinned Go extraction stage with a genuinely absent raw input."""
    def attempt(seconds):
        work = root / f"variant-{case}-{seconds}"
        shutil.copytree(frozen, work)
        for name in IANA_DERIVED:
            shutil.copy2(baseline / name, work / name)
        provenance = omit_raw_sources(work, case)
        log = root / f"variant-{case}-{seconds}.log"
        if case == "G":
            from audit_v42_source_loo import BLOCKED_INPUTS, blocked_argv
            reviewed = BLOCKED_INPUTS["confirmed-ip-records"]
            (work / reviewed).parent.mkdir(parents=True)
            shutil.copy2(baseline / reviewed, work / reviewed)
            row = _measure(
                ["/usr/bin/python3",
                 str(baseline / ".github/scripts/prepare_blocked_sources_v41.py"),
                 *blocked_argv()[1:]], work, log, seconds)
            row.update(stage="blocked-preparation", provenance=provenance, delta=None)
            if row["status"] == "TIMEOUT":
                row["reason"] = "blocked preparation deadline exceeded"
            elif row["exit_code"] != 0:
                blocked = missing_preparer_input(log, provenance["removed"])
                if blocked:
                    row.update(status="requires_builder_hook", blocked_file=blocked,
                               reason="pinned blocked preparer requires omitted historical/advisory feed")
                else:
                    row.update(status="ERROR", reason="unexpected blocked preparer failure")
            else:
                row.update(status="NOT_MEASURED",
                           reason="blocked preparation accepted omission; full variant replay not implemented")
            return row
        row = _measure(
            [str(tools / TOOLS[0]), "extract", ".", "normalized"],
            work, log, seconds, extra_env={"V42_PIPELINE_MODE": "v42"})
        row.update(stage="extract", provenance=provenance, delta=None)
        if row["status"] == "TIMEOUT":
            row["reason"] = "extract deadline exceeded"
        elif row["exit_code"] != 0:
            blocked = missing_extract_input(log, provenance["removed"])
            if blocked is not None:
                row.update(status="requires_builder_hook", blocked_file=blocked,
                           reason="pinned Go extractor requires omitted advisory source")
            else:
                row.update(status="ERROR", reason="unexpected extractor failure")
        else:
            # A future extractor might accept the omission. This is not
            # evidence that overlay, guards, clients or protected sets match.
            row.update(status="NOT_MEASURED",
                       reason="extract accepted omission; full variant replay not implemented")
        return row

    return run_with_retry(attempt)




RESOLVER_LIVE = "antifilter-ipresolve.lst"
RESOLVER_HISTORICAL = "geoip_RU_v38_pinned_antifilter-ipresolve.lst"
RESOLVER_CASES = {"F-materialized": "resolver-only", "F-raw": "antifilter-ipresolve-raw",
                  "L-ris-loss": "ris-raw"}
RESOLVER_PREP_CASES = ("F-alias", "F-no-alias")


def setup_resolver_variant(work, alias):
    """Use real historical bytes, or an independent empty live feed; never edit history."""
    live, historical = work / RESOLVER_LIVE, work / RESOLVER_HISTORICAL
    original = hash_file(live, MAX_BYTES)
    pinned = hash_file(historical, MAX_BYTES)
    if alias and original != pinned:
        raise ValueError("historical alias would replace a different observed digest")
    live.unlink()
    if alias:
        os.link(historical, live)
    else:
        live.write_bytes(b"")
    if live.samefile(historical) != alias or hash_file(historical, MAX_BYTES) != pinned:
        raise ValueError("resolver alias isolation failed")
    # Diagnostic provenance is separate, not a replacement release identity.
    variant = {
        "source": RESOLVER_LIVE, "baseline": original, "historical": pinned,
        "variant": hash_file(live, MAX_BYTES), "samefile": alias,
        "variant_kind": "historical-alias" if alias else "empty-live-observation",
        "baseline_provenance": hash_file(work / PROVENANCE, MAX_PROVENANCE),
    }
    (work / "wave15a-variant-provenance.json").write_text(
        json.dumps(variant, sort_keys=True) + "\n", encoding="utf-8")
    variant["variant_provenance"] = hash_file(work / "wave15a-variant-provenance.json", MAX_PROVENANCE)
    return variant


def execute_resolver_preparer(case, baseline, root):
    """Exercise the exact historical preparer, both samefile and independent-empty paths."""
    from audit_v42_source_loo import BLOCKED_INPUTS, BLOCKED_OUTPUTS, blocked_argv
    from build_v41_overlay import parse_blocked_base
    from audit_v42_source_loo import difference

    def attempt(seconds):
        work = root / f"variant-{case}-{seconds}"
        work.mkdir()
        for name in set(BLOCKED_INPUTS.values()) | {PROVENANCE}:
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(baseline / name, target)
        variant = setup_resolver_variant(work, case == "F-alias")
        command = ["/usr/bin/python3",
                   str(baseline / ".github/scripts/prepare_blocked_sources_v41.py"),
                   *blocked_argv()[1:]]
        row = _measure(command, work, root / f"{case}-{seconds}.log", seconds)
        row.update(stage="blocked-preparation", provenance=variant, delta=None)
        if row["status"] == "TIMEOUT":
            row["reason"] = "blocked preparation deadline exceeded"
        elif row["exit_code"] != 0:
            row.update(status="ERROR", reason="historical blocked preparer failed")
        else:
            with (work / BLOCKED_OUTPUTS["stats"]).open(encoding="utf-8") as stream:
                rows = [item for item in csv.DictReader(stream, delimiter="\t")
                        if item["SOURCE"] == RESOLVER_LIVE]
            expected = "AVAILABLE" if case == "F-alias" else "EMPTY_FALLBACK_V38_PINNED_BASELINE"
            if len(rows) != 1 or rows[0]["STATUS"] != expected:
                row.update(status="ERROR", reason="unexpected resolver preparation status")
                return row
            row["resolver_status"] = expected
            row["prepared_delta"] = {
                key: difference(parse_blocked_base(baseline / BLOCKED_OUTPUTS[key]),
                                parse_blocked_base(work / BLOCKED_OUTPUTS[key]))
                for key in ("approved", "exact-approved", "resolved-approved")
            }
            row.update(status="MEASURED_PARTIAL",
                       reason="prepared masks measured; full routing/client parity not established")
        return row

    return run_with_retry(attempt)


def execute_resolver_oracle(case, baseline, tools, root, fixture):
    """Reuse the existing Go index and LOO oracle. Bind comparison to the pinned DAT."""
    source = RESOLVER_CASES[case]
    index = root / "resolver-index"
    go_tool = tools / TOOLS[0]
    args = [str(go_tool), "bgp-index", "--ipverse-archive", "as-ip-blocks.tar.gz",
            "--rir-ru-asns", "geoip_RU_registered_asns.txt",
            "--rir-by-kz-asns", "geoip_BY_KZ_registered_asns.txt",
            "--company-asns", "geoip_RU_company_asns.txt",
            "--global-asns", ".github/data/v41-global-infrastructure-asns.tsv",
            "--out-dir", str(index), "--min-peers", "5", "--min-ris-ipv6-prefixlen", "12"]
    for family in (4, 6):
        path = baseline / f"ris/riswhoisdump.IPv{family}.gz"
        if path.is_file():
            args.extend((f"--ris-ipv{family}", str(path)))
    index_row = _measure(args, baseline, root / "resolver-index.log", 300)
    if index_row["status"] == "TIMEOUT" or index_row["exit_code"] != 0:
        index_row.update(stage="bgp-index", status="TIMEOUT" if index_row["status"] == "TIMEOUT" else "ERROR",
                         reason="Go index not established")
        return index_row, []
    index_row.update(stage="bgp-index", status="MEASURED")

    # Current diagnostic oracle may not exist in older source; it must independently
    # reproduce the pinned baseline DAT or refuse. Historical replay precedes this.
    oracle = Path(__file__).resolve().with_name("audit_v42_source_loo.py")

    def attempt(seconds):
        output = root / f"resolver-oracle-{seconds}.json"
        command = ["/usr/bin/python3", str(oracle), "--root", str(baseline),
                   "--expected-dat-sha256", fixture["assets"]["geoip_RU.dat"]["sha256"],
                   "--review-as-of", fixture["review_as_of"], "--source", source,
                   "--bgp-index-dir", str(index), "--go-tool", str(go_tool),
                   "--workers", "1", "--scenario-timeout", str(seconds), "--output", str(output)]
        # The oracle runs baseline and variant as separate timed children.
        row = _measure(command, baseline, root / f"resolver-oracle-{seconds}.log", seconds * 2 + 60)
        row.update(stage="loo-oracle", scenario_timeout_seconds=seconds, delta=None)
        if row["status"] == "TIMEOUT":
            row["reason"] = "outer oracle deadline exceeded"
            return row
        if not output.is_file():
            row.update(status="ERROR", reason="oracle emitted no report")
            return row
        doc = _bounded_json(output, 1024 * 1024)
        measured = doc.get("sources", {}).get(source, {})
        baseline_row = doc.get("baseline", {})
        status = measured.get("status", baseline_row.get("status"))
        # Never copy raw stderr or private state into the uploaded report.
        fields = ("status", "reason", "ru", "private", "masks", "active_invariants", "baseline_mask_overlaps",
                  "active_invariants_pass", "baseline_mandatory_invariants_pass", "guard_status",
                  "raw_isolation", "wall_seconds", "max_rss_kb")
        row["oracle"] = {key: measured[key] for key in fields if key in measured}
        row["oracle_baseline_dat"] = baseline_row.get("dat_sha256")
        if status == "timeout":
            row.update(status="TIMEOUT", reason="oracle child timed out")
        elif (status == "requires_builder_hook" and row["exit_code"] == 0
              and row["oracle_baseline_dat"] == fixture["assets"]["geoip_RU.dat"]["sha256"]):
            row.update(status="requires_builder_hook", reason="oracle reported explicit builder hook")
        elif (status == "measured" and row["exit_code"] == 0
              and row["oracle_baseline_dat"] == fixture["assets"]["geoip_RU.dat"]["sha256"]):
            row.update(status="MEASURED_PARTIAL",
                       reason="LOO interval subsets measured; protected/raw P08/client parity not established")
            row["delta"] = {key: measured[key] for key in ("ru", "private", "masks")}
        else:
            row.update(status="ERROR", reason="oracle baseline or variant failed")
        return row

    return index_row, run_with_retry(attempt)




def missing_preparer_input(log, omitted):
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 8192))
        lines = stream.read().decode("utf-8", errors="replace").splitlines()
    return next((name for name in omitted if
                 f"FileNotFoundError: [Errno 2] No such file or directory: '{name}'" in lines), None)


INTEGRITY_CASES = {
    "I-same-length": ("v2fly-geoip.dat", "flip"),
    "I-truncation": ("v2fly-geoip.dat", "truncate"),
    "I-sidecar": ("v2fly-geoip.dat.sha256sum", "sidecar"),
    "I-critical": ("loyalsoldier-private.dat", "flip"),
}
TRANSPORT_CASES = {"H-by": "dat/by.dat", "H-ru": "dat/ru.dat"}


def mutate_verified_file(path, kind):
    before = hash_file(path, MAX_BYTES)
    if before["bytes"] < 2:
        raise ValueError("corruption probe needs at least two real bytes")
    with path.open("r+b") as stream:
        if kind == "truncate":
            stream.truncate(before["bytes"] - 1)
        elif kind in ("flip", "sidecar"):
            pos = 0 if kind == "sidecar" else before["bytes"] // 2
            stream.seek(pos)
            value = stream.read(1)[0]
            stream.seek(pos)
            stream.write(bytes([ord("1") if value == ord("0") else ord("0")])
                         if kind == "sidecar" else bytes([value ^ 1]))
        else:
            raise ValueError("unknown corruption type")
    after = hash_file(path, MAX_BYTES)
    if before["sha256"] == after["sha256"] or after["bytes"] != before["bytes"] - int(kind == "truncate"):
        raise ValueError("corruption probe did not produce expected byte change")
    return {"before": before, "after": after, "mutation": kind}


# Exercise the historical downloader itself with a deterministic local transport.
# The synthetic transport metadata is not a claim about upstream identity or
# real network egress. All served file bytes are from a verified real snapshot.
TRANSPORT_PROBE = """
import hashlib
import json
from pathlib import Path
import shutil
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import download_v41_upstream_sources as d
source, out, mode = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
group = json.loads((Path(sys.argv[1]).parent / "data/v41-upstream-sources.json").read_text())
repo = "v2fly/geoip" if mode == "I-sidecar" else "Loyalsoldier/geoip"
group = next(g for g in group if g["repository"] == repo)
names = group["files"]
urls = {name: "https://fixture.invalid/" + path for name, path in names.items()}
denied = {"H-by": "loyalsoldier-by.dat", "H-ru": "loyalsoldier-ru.dat"}.get(mode)
catalog = out / "catalog.json"
provenance = out / "provenance.tsv"
def resolve(selected, _get):
    for name in selected["files"]:
        raw = (source / name).read_bytes()
        yield name, urls[name], len(raw), None, hashlib.sha256(raw).hexdigest()
def transfer(url, path, cap, *, metadata=False):
    name = next(name for name, value in urls.items() if value == url)
    if name == denied:
        raise d.TransferError(url)
    if (source / name).stat().st_size > cap:
        raise ValueError("fixture transfer cap exceeded")
    shutil.copyfile(source / name, path)
with patch.object(d, "resolve", resolve):
    if denied:
        # Positive control on exactly the allowed PRIVATE path on the same origin.
        control = dict(group, files={"loyalsoldier-private.dat": names["loyalsoldier-private.dat"]})
        catalog.write_text(json.dumps([control]))
        d.fetch(catalog, provenance, out, transfer=transfer, profile="v42")
        if (out / "loyalsoldier-private.dat").read_bytes() != (source / "loyalsoldier-private.dat").read_bytes():
            raise ValueError("PRIVATE positive control failed")
        print("PRIVATE_PATH_CONTROL: PASS", flush=True)
    catalog.write_text(json.dumps([group]))
    d.fetch(catalog, provenance, out, transfer=transfer, profile="v42")
"""


def log_markers(log):
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 16384))
        return stream.read().decode("utf-8", errors="replace").splitlines()


def integrity_marker(case):
    if case == "I-sidecar":
        return "ValueError: v2fly checksum sidecar does not match its GeoIP DAT"
    return f"ValueError: invalid raw input or checksum: {INTEGRITY_CASES[case][0]}"


def execute_integrity_or_transport(case, baseline, root):
    def attempt(seconds):
        work = root / f"variant-{case}-{seconds}"
        work.mkdir()
        scripts = baseline / ".github/scripts"
        log = root / f"{case}-{seconds}.log"
        evidence = None
        if case in INTEGRITY_CASES:
            name, mutation = INTEGRITY_CASES[case]
            if case == "I-sidecar":
                for filename in ("v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"):
                    shutil.copy2(baseline / filename, work / filename)
            else:
                from v42_reports import FILES
                from v42_sources import EXTRACT_RETIRED
                for source, filename in FILES.items():
                    if source not in EXTRACT_RETIRED:
                        shutil.copy2(baseline / filename, work / filename)
                shutil.copytree(baseline / "normalized", work / "normalized")
            evidence = mutate_verified_file(work / name, mutation)
            evidence.update(file=name, baseline_provenance=hash_file(baseline / PROVENANCE, MAX_PROVENANCE))
            (work / "wave15a-variant-provenance.json").write_text(
                json.dumps(evidence, sort_keys=True) + "\n")
            evidence["variant_provenance"] = hash_file(
                work / "wave15a-variant-provenance.json", MAX_PROVENANCE)
        if case == "I-sidecar" or case in TRANSPORT_CASES:
            out = work / "download-output"
            out.mkdir()
            source = work if case == "I-sidecar" else baseline
            row = _measure(["/usr/bin/python3", "-c", TRANSPORT_PROBE,
                            str(scripts), str(source), str(out), case], work, log, seconds)
            row.update(stage="upstream-downloader-local-transport", actual_network_egress=False)
            lines = log_markers(log)
            if case == "I-sidecar":
                expected = integrity_marker(case) in lines
            else:
                path = TRANSPORT_CASES[case]
                expected = ("PRIVATE_PATH_CONTROL: PASS" in lines
                            and any(line.endswith("upstream transfer failed: https://fixture.invalid/" + path)
                                    for line in lines))
                row["private_path_control"] = "PRIVATE_PATH_CONTROL: PASS" in lines
        else:
            row = _measure(["/usr/bin/python3", "-c",
                            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                            "from v42_reports import reports; reports(Path('normalized'))",
                            str(scripts)], work, log, seconds)
            row.update(stage="reports")
            expected = integrity_marker(case) in log_markers(log)
        row.update(provenance=evidence, delta=None)
        if row["status"] == "TIMEOUT":
            row["reason"] = "integrity/transport deadline exceeded"
        elif row["exit_code"] != 0 and expected:
            if case in TRANSPORT_CASES:
                row.update(status="requires_builder_hook", denied_path=path,
                           reason="historical downloader rejects denied RU/BY transfer; local transport only")
            else:
                row.update(status="INTEGRITY_REJECTED", rejection_marker=integrity_marker(case),
                           reason="historical input integrity gate rejected altered real bytes")
        elif row["exit_code"] == 0:
            row.update(status="NO_GO", reason="unexpected acceptance of altered/denied input")
        else:
            row.update(status="ERROR", reason="unexpected integrity/transport failure")
        return row

    return run_with_retry(attempt)




PRIVATE_CASES = ("K-built-in", "K-iana-only")
BGP_CASES = ("L-ipverse-missing", "L-fallback")


def historical_builtin_private(path):
    """Read only the literal built-in set from the pinned historical Go source."""
    text = path.read_text(encoding="utf-8")
    matches = re.findall(
        r"(?ms)^func insertBuiltInPrivate\(t \*ipTrie\) \{\s*for _, value := range \[\]string\{(.*?)\n\s*\} \{",
        text)
    if len(matches) != 1:
        raise ValueError("unrecognized historical built-in PRIVATE function")
    body = matches[0]
    tokens = re.findall(r'"([0-9a-fA-F.:/]+)"', body)
    if re.sub(r'"[0-9a-fA-F.:/]+"|[\s,]', "", body):
        raise ValueError("nonliteral historical PRIVATE declaration")
    nets = {ipaddress.ip_network(value, strict=True) for value in tokens}
    if len(nets) != len(tokens) or {n.version for n in nets} != {4, 6}:
        raise ValueError("invalid historical built-in PRIVATE set")
    return nets


def private_probe(case, baseline, out, sing_box):
    from audit_v42_source_loo import difference, overlaps
    from build_v41_iana_special_prefixes import read_required_registry
    from build_v41_overlay import parse_geoip_dat, subtract_networks
    from build_v41_srs import compile_and_verify
    out.mkdir()
    private, exceptions = set(), set()
    for family in (4, 6):
        non_global, reachable = read_required_registry(
            baseline / f"iana-ipv{family}-special-registry.csv", family)
        private.update(non_global)
        exceptions.update(reachable)
    builtins = historical_builtin_private(baseline / ".github/scripts/geoip-v37-builder/main.go")
    candidate = subtract_networks(private | (builtins if case == "K-built-in" else set()), exceptions)
    categories = parse_geoip_dat(baseline / "geoip_RU.dat")
    if set(categories) != {"RU", "PRIVATE"}:
        raise ValueError("unexpected baseline DAT categories")
    # RU is intentionally held fixed: this is only a PRIVATE contract test.
    compile_and_verify(str(sing_box), out, {"RU": categories["RU"], "PRIVATE": candidate})
    clients = {}
    for name in ("geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum",
                 "geoip_RU.srs", "geoip_RU.srs.sha256sum"):
        expected = hash_file(baseline / name, MAX_BYTES)
        actual = hash_file(out / name, MAX_BYTES)
        clients[name] = {"expected": expected, "actual": actual, "match": expected == actual}
    return {"private": difference(categories["PRIVATE"], candidate),
            "ru_overlap_with_candidate_private": overlaps(categories["RU"], candidate),
            "client_assets": clients, "srs_compile_decode_interval_parity": True,
            "scope": "PRIVATE-only candidate; RU fixed; no DAT/MRS/guard replay"}


def bgp_fallback_probe(baseline):
    """Compare actual selected regional origins, not a replacement routing policy."""
    from audit_v42_source_loo import difference
    from audit_v42_wave12_moas_origin_drift import read_ipverse as exact_ipverse
    from check_v41_bgp_observations import read_ipverse
    from extract_ru_asn_prefixes_v41 import read_rir_asns
    from v41_riswhois import MIN_PEERS, parse_dump
    archive = baseline / "as-ip-blocks.tar.gz"
    identity = hash_file(archive, MAX_BYTES)
    selected = (read_rir_asns(baseline / "geoip_RU_registered_asns.txt", "RU")
                | read_rir_asns(baseline / "geoip_BY_KZ_registered_asns.txt", "BY/KZ"))
    observed = read_ipverse(archive, selected)
    ipverse_sets = {family: set().union(*(v[family] for v in observed.values()))
                    for family in (4, 6)}
    ris_selected = {}
    ris_complete = {}
    metadata = _bounded_json(baseline / "ris/riswhois-manifest.json", 1024 * 1024)
    freshness = {}
    for family in (4, 6):
        path = baseline / f"ris/riswhoisdump.IPv{family}.gz"
        spec = metadata["sources"][str(family)]
        if spec.get("status") != "available" or hash_file(path, MAX_BYTES) != {
            "bytes": spec["bytes"], "sha256": spec["sha256"]
        }:
            raise ValueError("RIS fallback comparison requires verified available inputs")
        routes, _ = parse_dump(path, family, retain=lambda _, origin: origin in selected)
        ris_selected[family] = {net for net, origins in routes.items()
                                if any(peers >= MIN_PEERS for peers in origins.values())}
        targets = ipverse_sets[family] | ris_selected[family]
        ris_complete[family], _ = parse_dump(path, family, retain=lambda net, _, targets=targets: net in targets)
        freshness[str(family)] = {key: spec.get(key) for key in
                                  ("sha256", "fetched_at", "last_modified", "status")}
    targets = set().union(*ipverse_sets.values(), *ris_selected.values())
    exact = exact_ipverse(archive, identity["sha256"], targets)
    origin_comparison = {}
    for family in (4, 6):
        nets = ipverse_sets[family] | ris_selected[family]
        counts = {"exact_prefixes": len(nets), "both_exact": 0, "different_origin_sets": 0,
                  "ipverse_moas": 0, "ris_moas": 0, "ris_low_visibility_only": 0,
                  "ipverse_only_exact": 0, "ris_only_exact": 0}
        for net in nets:
            left = exact.get(net, set())
            peers = ris_complete[family].get(net, {})
            right = set(peers)
            counts["ipverse_moas"] += len(left) > 1
            counts["ris_moas"] += len(right) > 1
            counts["ris_low_visibility_only"] += bool(right) and max(peers.values()) < MIN_PEERS
            if left and right:
                counts["both_exact"] += 1
                counts["different_origin_sets"] += left != right
            elif left:
                counts["ipverse_only_exact"] += 1
            elif right:
                counts["ris_only_exact"] += 1
        origin_comparison[str(family)] = counts
    return {"regional_origin_intervals": difference(set().union(*ipverse_sets.values()),
                                                    set().union(*ris_selected.values())),
            "origin_sets": origin_comparison, "minimum_ris_peers": MIN_PEERS,
            "selected_asns": len(selected), "ipverse_identity": identity,
            "ris_observations": freshness,
            "ipverse_observation_time": None, "freshness_status": "NOT_ESTABLISHED",
            "independent_lineage": None, "lineage_status": "NOT_ESTABLISHED",
            "scope": "regional RIR ASNs only; no company/protected/guard replacement approval"}


def execute_private_or_bgp(case, baseline, tools, root):
    def attempt(seconds):
        work = root / f"variant-{case}-{seconds}"
        work.mkdir()
        log = root / f"{case}-{seconds}.log"
        if case == "L-ipverse-missing":
            # Real RIS/RIR remain available; deliberately point only ipverse at an absent path.
            command = [str(tools / TOOLS[0]), "bgp-index",
                       "--ipverse-archive", str(work / "absent-ipverse.tar.gz"),
                       "--rir-ru-asns", "geoip_RU_registered_asns.txt",
                       "--rir-by-kz-asns", "geoip_BY_KZ_registered_asns.txt",
                       "--company-asns", "geoip_RU_company_asns.txt",
                       "--global-asns", ".github/data/v41-global-infrastructure-asns.tsv",
                       "--out-dir", str(work / "index"), "--min-peers", "5",
                       "--min-ris-ipv6-prefixlen", "12"]
            for family in (4, 6):
                command.extend((f"--ris-ipv{family}", f"ris/riswhoisdump.IPv{family}.gz"))
            row = _measure(command, baseline, log, seconds)
            row.update(stage="bgp-index", delta=None)
            if row["status"] == "TIMEOUT":
                row["reason"] = "index deadline exceeded"
            elif row["exit_code"] != 0 and any(
                "open ipverse archive:" in line and "absent-ipverse.tar.gz" in line
                and "no such file or directory" in line for line in log_markers(log)
            ):
                row.update(status="requires_builder_hook", blocked_file="absent-ipverse.tar.gz",
                           reason="Go index requires ipverse archive")
            else:
                row.update(status="ERROR", reason="unexpected index result")
            return row
        output = work / "result.json"
        # A separate measured worker writes aggregate JSON only.
        script = (
            "import json,sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
            "from audit_v42_wave15a import private_probe,bgp_fallback_probe; "
            "case,base,out,tool=sys.argv[2:6]; "
            "result=private_probe(case,Path(base),Path(out).parent/'srs',Path(tool)) "
            "if case.startswith('K-') else bgp_fallback_probe(Path(base)); "
            "Path(out).write_text(json.dumps(result,sort_keys=True)+'\\n')"
        )
        row = _measure(["/usr/bin/python3", "-c", script,
                        str(Path(__file__).resolve().parent), case, str(baseline),
                        str(output), str(tools / "sing-box")], work, log, seconds)
        row.update(stage="private-srs" if case.startswith("K-") else "bgp-fallback-comparison",
                   delta=None)
        if row["status"] == "TIMEOUT":
            row["reason"] = "diagnostic deadline exceeded"
        elif row["exit_code"] != 0 or not output.is_file():
            row.update(status="ERROR", reason="diagnostic worker failed")
        else:
            evidence = _bounded_json(output, 1024 * 1024)
            row.update(status="MEASURED_PARTIAL", evidence=evidence,
                       reason="diagnostic subset only; replacement not authorized")
            row["delta"] = {"private": evidence["private"]} if case.startswith("K-") else None
        return row

    return run_with_retry(attempt)




def stale_age(observed_at, as_of, ttl_hours):
    if type(ttl_hours) is not int or ttl_hours <= 0:
        raise ValueError("invalid diagnostic TTL")
    observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    if observed.tzinfo is None:
        raise ValueError("observation must be timezone-aware")
    reference = datetime.combine(date.fromisoformat(as_of), datetime.min.time(), tzinfo=UTC)
    age = reference - observed
    if age < timedelta(0):
        raise ValueError("observation is in the future")
    return age.total_seconds(), age >= timedelta(hours=ttl_hours)


def execute_stale_probe(baseline, fixture, root):
    """Original old digest is real; the diagnostic TTL is not a production TTL."""
    pin = fixture["stale_probe"]
    if pin["file"] != "v2fly-geoip.dat" or pin["production_ttl"] is not None:
        raise ValueError("unexpected stale probe contract")
    if hash_file(baseline / pin["file"], MAX_BYTES) != {
        "sha256": pin["sha256"], "bytes": pin["bytes"]
    }:
        raise ValueError("stale historical observation does not match actual bytes")
    age, expired = stale_age(pin["observed_at"], fixture["review_as_of"], pin["diagnostic_ttl_hours"])
    if not expired:
        raise ValueError("stale diagnostic control is not expired")
    with (baseline / PROVENANCE).open(encoding="utf-8") as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t")
                if row["LOCAL_FILE"] == pin["file"]]
    if (len(rows) != 1 or rows[0]["SHA256"] != pin["sha256"]
            or int(rows[0]["BYTES"]) != pin["bytes"]):
        raise ValueError("stale observation not bound to verified baseline")

    def attempt(seconds):
        work = root / f"variant-J-{seconds}"
        work.mkdir()
        observation = {**pin, "as_of_utc_date": fixture["review_as_of"],
                       "age_seconds_at_utc_midnight": age, "expired_under_diagnostic_ttl": expired}
        path = work / "wave15a-variant-provenance.json"
        path.write_text(json.dumps(observation, sort_keys=True) + "\n")
        observation["variant_provenance"] = hash_file(path, MAX_PROVENANCE)
        row = _measure(["/usr/bin/python3", "-c",
                        "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                        "from v42_reports import reports; reports(Path('normalized'))",
                        str(baseline / ".github/scripts")], baseline, work / "reports.log", seconds)
        row.update(stage="reports", observation=observation, delta=None,
                   production_ttl_gate_exercised=False)
        if row["status"] == "TIMEOUT":
            row["reason"] = "reports deadline exceeded"
        elif row["exit_code"] != 0:
            row.update(status="ERROR", reason="historical reports failed")
        else:
            row.update(status="MEASURED_PARTIAL",
                       reason="real old digest accepted by byte gate; no observation-time TTL interface")
        return row

    return run_with_retry(attempt)


def baseline_guards(published, replay):
    """Compare manifest-bound guard evidence, not a substitute for interval parity."""
    p10 = "global_infrastructure_guard"
    p11 = "unobserved_non_regional_ipv6_guard"
    result = {}
    for name, key, fields in (
        ("P10", p10, ("mode", "mask_sha256", "removed_addresses")),
        ("P11", p11, ("status", "mask_sha256", "removed_addresses")),
    ):
        if key not in published and key not in replay:
            result[name] = {"status": "N/A_HISTORICAL"}
            continue
        old, new = published.get(key, {}), replay.get(key, {})
        match = all(field in old and field in new and old[field] == new[field] for field in fields)
        result[name] = {"status": "MATCH" if match else "MISMATCH",
                        "published": {field: old.get(field) for field in fields},
                        "replay": {field: new.get(field) for field in fields}}
    return result


def expected_pairs(registry):
    doc = _bounded_json(registry, MAX_FIXTURE_BYTES)
    cases = (*RAW_OMISSIONS, *RESOLVER_CASES, *RESOLVER_PREP_CASES,
             *INTEGRITY_CASES, *TRANSPORT_CASES, *PRIVATE_CASES, *BGP_CASES, "J")
    result = {}
    for key in doc["fixtures"]:
        fixture = load_fixture(registry, key)
        for case in ("baseline", *cases) if fixture["role"] == "core-baseline" else ("baseline",):
            result[(key, case)] = fixture
    return result


def aggregate_reports(directory, expected, run_id, attempt, pr_head):
    """Require one bound report per expected pair. No diagnostic subset permits cutover."""
    rows, errors = {}, []
    pairs = {f"wave15a-{fid}-{case}": (fid, case) for fid, case in expected}
    for path in sorted(directory.glob("wave15a-*/report.json")):
        pair = pairs.get(path.parent.name)
        try:
            report = _bounded_json(path, 1024 * 1024)
            execution = report["execution"]
            key = (execution["FIXTURE_ID"], report["case"])
            if pair != key:
                raise ValueError("unexpected report pair or artifact name")
            if key in rows:
                raise ValueError("duplicate report pair")
            fixture = expected[key]
            if (execution["CASE_ID"] != key[1] or execution["GITHUB_RUN_ID"] != run_id
                    or execution["GITHUB_RUN_ATTEMPT"] != attempt or execution["PR_HEAD"] != pr_head):
                raise ValueError("report identity mismatch")
            _verify_report(report, fixture, key[1])
            rows[key] = report["status"]
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            errors.append({"artifact": path.parent.name, "pair": list(pair) if pair else None, "error": str(exc)})
    missing = sorted(set(expected) - set(rows))
    return {"schema": "v42-wave15a-aggregate-v1",
            "status": "COMPLETE_DIAGNOSTIC_NO_GO" if not missing and not errors else "BLOCKED_INCOMPLETE",
            "cutover_gate": "NO_GO", "expected_pairs": len(expected), "accepted_reports": len(rows),
            "missing": [list(pair) for pair in missing], "errors": errors,
            "results": [{"fixture": f, "case": c, "status": status}
                        for (f, c), status in sorted(rows.items())],
            "execution": {"run": run_id, "attempt": attempt, "head": pr_head}}


def aggregate_main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args(argv)
    result = aggregate_reports(args.reports, expected_pairs(args.fixture),
                               args.run_id, args.attempt, args.head)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(result["status"], result["accepted_reports"], "/", result["expected_pairs"])
    for row in result["results"]:
        print("WAVE15A_RESULT", row["fixture"], row["case"], row["status"])
    return int(result["status"] != "COMPLETE_DIAGNOSTIC_NO_GO")



def profile_schedule(case):
    allowed = (*RAW_OMISSIONS, *RESOLVER_CASES, *RESOLVER_PREP_CASES,
               *INTEGRITY_CASES, *TRANSPORT_CASES, *PRIVATE_CASES, *BGP_CASES, "J")
    if case not in allowed:
        raise ValueError("profile requires one diagnostic variant")
    return [
        {"pair": pair, "arm": arm, "cache": cache,
         "case": "baseline" if arm == "control" else case,
         "directory": f"pair-{pair}-{arm}-{cache}"}
        for pair in range(1, 4)
        for arm in (("control", "variant") if pair % 2 else ("variant", "control"))
        for cache in ("cold", "warm")
    ]


def profile_execution(run, attempt, head):
    if (not all(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value)
                for value in (run, attempt)) or not _valid_digest(head, SHA1)):
        raise ValueError("invalid profile run, attempt or HEAD")
    return {"run": run, "attempt": attempt, "head": head}


def verify_profile_measurement(row):
    for key in ("wall_seconds", "cpu_seconds"):
        value = row[key]
        if type(value) not in (int, float) or not 0 <= value < float("inf"):
            raise ValueError(f"invalid profile metric: {key}")
    for key in ("peak_rss_kib", "disk_bytes", "disk_before_bytes", "disk_input_block_ops",
                "disk_output_block_ops", "transfer_bytes", "timeout_seconds"):
        if type(row[key]) is not int or row[key] < 0:
            raise ValueError(f"invalid profile metric: {key}")
    if (row["timeout_seconds"] == 0 or type(row["exit_code"]) is not int
            or type(row["disk_delta_bytes"]) is not int
            or row["disk_delta_bytes"] != row["disk_bytes"] - row["disk_before_bytes"]):
        raise ValueError("invalid profile timeout, exit code or disk delta")
    for key in ("stage", "disk_metric", "memory_metric", "transfer_metric"):
        if not isinstance(row[key], str) or not row[key].strip():
            raise ValueError(f"missing profile measurement scope: {key}")


PARITY = "BASELINE_CLIENT_PARITY"
HOOK = "requires_builder_hook"
PARTIAL = "MEASURED_PARTIAL"
REJECTED = "INTEGRITY_REJECTED"
TRANSPORT_STAGE = "upstream-downloader-local-transport"


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _same_json(left, right):
    # Numeric and boolean equality in Python is too permissive for nested evidence.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _file(spec):
    _require(_identity(spec, MAX_BYTES) == spec, "invalid evidence file identity")
    return spec


def _clients(clients, fixture, *, candidate=False):
    names = {name for name in CORE if not candidate or '.srs' in name}
    _require(isinstance(clients, dict) and set(clients) == names, "incomplete client set")
    for name, item in clients.items():
        expected = _identity(fixture['assets'][name], MAX_BYTES)
        match = _file(item['actual']) == expected
        _require(_file(item['expected']) == expected and item['match'] is match,
                 f"inconsistent client identity: {name}")
        # Only PRIVATE changes in K; compile/decode parity is not byte parity.
        _require(match or (candidate and name.startswith('geoip_PRIVATE.')), f"client mismatch: {name}")


def _counts(value):
    _require(isinstance(value, dict) and set(value) == {'ipv4', 'ipv6'}, 'missing address family')
    for family, row in value.items():
        addresses = row['addresses']
        _require(isinstance(addresses, str) and re.fullmatch(r'0|[1-9][0-9]{0,38}', addresses)
                 and type(row['intervals']) is int and type(row['cidrs']) is int
                 and 0 <= row['intervals'] <= row['cidrs'] <= int(addresses) <= 2**(32 if family == 'ipv4' else 128)
                 and bool(row['intervals']) == bool(int(addresses)) == bool(row['cidrs']),
                 'invalid interval summary')


def _difference(value):
    _require(isinstance(value, dict) and set(value) == {'ipv4', 'ipv6'}, 'missing delta family')
    for key in ('loss', 'gain', 'intersection'):
        _counts({family: row[key] for family, row in value.items()})


def _provenance(row, fixture):
    proof = row['provenance']
    _require(_file(proof['baseline_provenance']) == _identity(fixture['assets'][PROVENANCE], MAX_PROVENANCE),
             'baseline provenance mismatch')
    _file(proof['variant_provenance'])
    return proof


def _verify_integrity(case, row, fixture):
    name, mutation = INTEGRITY_CASES[case]
    proof = _provenance(row, fixture)
    before, after = _file(proof['before']), _file(proof['after'])
    _require(proof['file'] == name and proof['mutation'] == mutation and before['bytes'] >= 2
             and before['sha256'] != after['sha256']
             and after['bytes'] == before['bytes'] - int(mutation == 'truncate'), 'invalid corruption evidence')
    _require(row['rejection_marker'] == integrity_marker(case), 'expected rejection not established')
    if case == 'I-sidecar':
        _require(row['actual_network_egress'] is False, 'sidecar requires local transport')


def _verify_resolver_prep(case, row, fixture):
    proof = _provenance(row, fixture)
    alias = case == 'F-alias'
    _require(proof['source'] == RESOLVER_LIVE and proof['samefile'] is alias, 'resolver identity mismatch')
    original, historical = _file(proof['baseline']), _file(proof['historical'])
    if alias:
        _require(row['resolver_status'] == 'AVAILABLE' and proof['variant_kind'] == 'historical-alias'
                 and original == historical == _file(proof['variant']), 'invalid resolver alias')
    else:
        _require(row['resolver_status'] == 'EMPTY_FALLBACK_V38_PINNED_BASELINE'
                 and proof['variant_kind'] == 'empty-live-observation' and type(proof['variant']['bytes']) is int
                 and proof['variant'] == {'bytes': 0, 'sha256': hashlib.sha256(b'').hexdigest()},
                 'invalid empty resolver fallback')
    for key in ('approved', 'exact-approved', 'resolved-approved'):
        _difference(row['prepared_delta'][key])


def _verify_oracle(case, row, fixture):
    oracle = row['oracle']
    _require(row['oracle_baseline_dat'] == fixture['assets']['geoip_RU.dat']['sha256'], 'oracle baseline mismatch')
    if row['status'] == HOOK:
        _require(case == 'L-ris-loss' and oracle['status'] == HOOK and isinstance(oracle['reason'], str)
                 and oracle['reason'].strip(), 'unsupported oracle hook')
        return None
    _require(oracle['status'] == 'measured' and oracle['active_invariants_pass'] is True
             and type(oracle['baseline_mandatory_invariants_pass']) is bool, 'invalid oracle outcome')
    for layer in ('ru', 'private'):
        _difference(oracle[layer])
    for mask in ('P08', 'P09', 'P10', 'P11', 'mandatory'):
        _difference(oracle['masks'][mask])
    for group, keys in [('active_invariants', ('private', 'hard')),
                        ('baseline_mask_overlaps', ('private', 'mandatory_hard', 'effective_hard', 'P09', 'P10', 'P11'))]:
        for key in keys:
            _counts(oracle[group][key])
    for key in ('global-guard', 'unobserved-ipv6-guard'):
        state = oracle['guard_status'][key]['status']
        _require(isinstance(state, str) and state.strip(), 'missing guard observation')
    fixed = oracle['baseline_mask_overlaps']
    clear = all(item['addresses'] == '0' for key in ('private', 'mandatory_hard') for item in fixed[key].values())
    _require(oracle['baseline_mandatory_invariants_pass'] is clear, 'contradictory baseline overlaps')
    if case == 'L-ris-loss':
        _require(oracle['raw_isolation']['guard_input'] == 'explicitly unavailable', 'RIS not isolated')
    for counts in oracle['active_invariants'].values():
        _require(all(item['addresses'] == '0' for item in counts.values()), 'active invariant violated')
    if case == 'F-raw':
        _require(oracle['raw_isolation']['fallback'] == 'EMPTY_FALLBACK_V38_PINNED_BASELINE',
                 'missing resolver fallback')
    if case != 'F-materialized':
        method = 'raw-empty-feed-and-blocked-reprepare' if case == 'F-raw' else 'unknown-ris-bundle-no-dump-bytes'
        _require(oracle['raw_isolation']['method'] == method, 'missing raw isolation')
    return {key: oracle[key] for key in ('ru', 'private', 'masks')}


def _verify_fallback(evidence, fixture):
    _difference(evidence['regional_origin_intervals'])
    _require(_file(evidence['ipverse_identity']) == _identity(fixture['assets']['as-ip-blocks.tar.gz'], MAX_BYTES)
             and type(evidence['selected_asns']) is int and evidence['selected_asns'] > 0
             and type(evidence['minimum_ris_peers']) is int and evidence['minimum_ris_peers'] > 0
             and evidence['freshness_status'] == evidence['lineage_status'] == 'NOT_ESTABLISHED'
             and evidence['independent_lineage'] is None and evidence['ipverse_observation_time'] is None,
             'invalid fallback scope')
    for af in ('4', '6'):
        obs = evidence['ris_observations'][af]
        counts = evidence['origin_sets'][af]
        _require(obs['status'] == 'available' and _valid_digest(obs['sha256'], SHA256)
                 and all(type(counts[key]) is int and counts[key] >= 0 for key in (
                     'exact_prefixes', 'both_exact', 'different_origin_sets', 'ipverse_moas', 'ris_moas',
                     'ris_low_visibility_only', 'ipverse_only_exact', 'ris_only_exact')),
                 'invalid regional origin comparison')
        _require(counts['exact_prefixes'] == counts['both_exact'] + counts['ipverse_only_exact'] + counts['ris_only_exact']
                 and counts['different_origin_sets'] <= counts['both_exact'], 'inconsistent origin sets')


def _variant_contract(case):
    # stage, accepted terminal statuses, whether a nonzero exit is required
    if case in RAW_OMISSIONS:
        return ('blocked-preparation' if case == 'G' else 'extract'), (HOOK,), True
    if case in RESOLVER_PREP_CASES:
        return 'blocked-preparation', (PARTIAL,), False
    if case in RESOLVER_CASES:
        return 'loo-oracle', (PARTIAL, HOOK), False
    if case in TRANSPORT_CASES:
        return TRANSPORT_STAGE, (HOOK,), True
    if case in INTEGRITY_CASES:
        return (TRANSPORT_STAGE if case == 'I-sidecar' else 'reports'), (REJECTED,), True
    if case in PRIVATE_CASES:
        return 'private-srs', (PARTIAL,), False
    if case == 'J':
        return 'reports', (PARTIAL,), False
    if case == 'L-ipverse-missing':
        return 'bgp-index', (HOOK,), True
    if case == 'L-fallback':
        return 'bgp-fallback-comparison', (PARTIAL,), False
    raise ValueError('unknown diagnostic case')


def _variant_delta(case, row, fixture):
    """Validate terminal evidence and derive the only allowed top-level delta."""
    if case in RAW_OMISSIONS:
        removed = _provenance(row, fixture)['removed']
        _require(isinstance(removed, dict) and set(removed) == set(RAW_OMISSIONS[case])
                 and row['blocked_file'] in removed,
                 'wrong omitted file')
        for spec in removed.values():
            _file(spec)
    elif case in RESOLVER_PREP_CASES:
        _verify_resolver_prep(case, row, fixture)
    elif case in RESOLVER_CASES:
        return _verify_oracle(case, row, fixture)
    elif case in TRANSPORT_CASES:
        _require(row['actual_network_egress'] is False and row['private_path_control'] is True
                 and row['denied_path'] == TRANSPORT_CASES[case], 'missing local transfer refusal')
    elif case in INTEGRITY_CASES:
        _verify_integrity(case, row, fixture)
    elif case in PRIVATE_CASES:
        evidence = row['evidence']
        _difference(evidence['private'])
        _counts(evidence['ru_overlap_with_candidate_private'])
        _require(evidence['srs_compile_decode_interval_parity'] is True, 'missing SRS read-back')
        _clients(evidence['client_assets'], fixture, candidate=True)
        return {'private': evidence['private']}
    elif case == 'J':
        pin = fixture['stale_probe']
        age, expired = stale_age(pin['observed_at'], fixture['review_as_of'], pin['diagnostic_ttl_hours'])
        obs = row['observation']
        _file(obs['variant_provenance'])
        _require(row['production_ttl_gate_exercised'] is False and expired
                 and obs['expired_under_diagnostic_ttl'] is True and obs['age_seconds_at_utc_midnight'] == age
                 and obs['as_of_utc_date'] == fixture['review_as_of']
                 and all(obs[key] == value for key, value in pin.items()), 'invalid stale probe')
    elif case == 'L-ipverse-missing':
        _require(row['blocked_file'] == 'absent-ipverse.tar.gz', 'wrong missing archive')
    elif case == 'L-fallback':
        _verify_fallback(row['evidence'], fixture)
    return None


def _verify_attempts(rows, status, stage):
    _require(isinstance(rows, list) and len(rows) in (1, 2), 'expected one attempt or one retry')
    for i, row in enumerate(rows):
        verify_profile_measurement(row)
        budget = (300, 600)[i]
        if stage == 'loo-oracle':
            _require(type(row['scenario_timeout_seconds']) is int and row['scenario_timeout_seconds'] == budget,
                     'invalid oracle scenario deadline')
            budget = 2 * budget + 60
        _require(row['stage'] == stage and row['timeout_seconds'] == budget, 'incorrect stage or deadline')
        expected = status if i == len(rows) - 1 else 'TIMEOUT'
        _require(row['status'] == expected, 'unexpected final status or retry without timeout')
        if expected == 'TIMEOUT':
            _require(row.get('delta') is None and 'rejection_marker' not in row, 'terminal evidence on timeout')
            if stage == 'offline-replay':
                _require(row['raw_inputs_unchanged'] is True and row['client_assets'] is None,
                         'invalid replay timeout')
    return rows[-1]


def _verify_report(report, fixture, case):
    """One producer contract; execution/directory binding stays with each consumer."""
    _require(report['schema'] == 'v42-wave15a-v1' and report['case'] == case
             and report['release_manifest_sha256'] == fixture['release_manifest']['sha256']
             and all(report['identity'][k] == fixture[k] for k in (
                 'snapshot_tag', 'release_sha', 'source_sha', 'review_as_of', 'predecessor_release_sha', 'source_profile'))
             and report['asset_bytes_verified'] is True, 'fixture identity mismatch')
    _require(all(report['isolation'][key] is True for key in (
        'non_root', 'network_namespace', 'read_only_inputs_source_tools')), 'missing isolation evidence')
    tools = report['tool_digests']
    _require(isinstance(tools, dict) and set(tools) == set(TOOLS), 'invalid tool set')
    for tool in tools.values():
        _file(tool)
    _require(case in RESOLVER_CASES or 'index' not in report, 'unexpected index')
    baseline = _verify_attempts(report['attempts'], PARITY, 'offline-replay')
    clients = report['client_assets' if case == 'baseline' else 'baseline_client_assets']
    _clients(clients, fixture)
    _require(baseline['exit_code'] == 0 and baseline['raw_inputs_unchanged'] is True
             and _same_json(baseline['client_assets'], clients) and baseline['guards'] == report['guards'],
             'inconsistent baseline attempt')
    guards = report['guards']
    p10 = guards['P10']
    _require(p10['status'] == 'MATCH' and p10['published'] == p10['replay'] == fixture['historical_p10'],
             'P10 mismatch')
    p11 = guards['P11']
    if fixture['role'] == 'core-baseline':
        _require(p11['status'] == 'MATCH' and p11['published'] == p11['replay']
                 and p11['published']['status'] == 'applied' and _valid_digest(p11['published']['mask_sha256'], SHA256)
                 and re.fullmatch(r'0|[1-9][0-9]*', p11['published']['removed_addresses']), 'P11 mismatch')
    else:
        _require(p11 == {'status': 'N/A_HISTORICAL'} and case == 'baseline', 'unexpected legacy guard or case')
    status = report['status']
    if case == 'baseline':
        _require(status == PARITY and 'variant_attempts' not in report and report['delta'] is None
                 and report['delta_status'] == 'NOT_MEASURED' and report.get('cutover_gate', 'NO_GO') == 'NO_GO',
                 'inconsistent baseline report')
        return
    stage, allowed, refusal = _variant_contract(case)
    _require(report['baseline_status'] == PARITY and report['client_assets'] is None and report['cutover_gate'] == 'NO_GO'
             and status in allowed, 'status not allowed for this diagnostic')
    if case in RESOLVER_CASES:
        index = _verify_attempts([report['index']], 'MEASURED', 'bgp-index')
        _require(index['exit_code'] == 0, 'failed oracle index')
    last = _verify_attempts(report['variant_attempts'], status, stage)
    _require((last['exit_code'] > 0 if refusal else last['exit_code'] == 0), 'unexpected variant exit code')
    delta = _variant_delta(case, last, fixture)
    _require(report['delta_status'] == ('PARTIAL' if delta is not None else 'NOT_MEASURED')
             and _same_json(report['delta'], delta) and _same_json(last['delta'], delta),
             'inconsistent variant delta')


def profile_summary(root, fixture, case, execution):
    runs, errors = [], []
    execution = profile_execution(execution.get("run"), execution.get("attempt"), execution.get("head"))
    common_tools = None
    for entry in profile_schedule(case):
        try:
            report = _bounded_json(root / entry["directory"] / "report.json", 1024 * 1024)
            if report.get("execution") != {**execution, "directory": entry["directory"]}:
                raise ValueError("profile arm is not bound to this run, attempt, HEAD and directory")
            _verify_report(report, fixture, entry["case"])
            tools = report["tool_digests"]
            if common_tools is None:
                common_tools = tools
            elif tools != common_tools:
                raise ValueError("profile tool identity drift")
            # Keep attempts and per-stage timing, never raw inputs or derived CIDR files.
            runs.append({**entry, "status": report["status"], "baseline_attempts": report["attempts"],
                         "execution": report["execution"],
                         "variant_attempts": report.get("variant_attempts", []),
                         "index": report.get("index"), "guards": report.get("guards"),
                         "delta_status": report["delta_status"]})
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            errors.append({"directory": entry["directory"], "error": str(exc)})
    return {"schema": "v42-wave15a-profile-v1", "case": case,
            "status": "PROFILE_COMPLETE_DIAGNOSTIC_NO_GO" if len(runs) == 12 and not errors else "BLOCKED_PROFILE",
            "cutover_gate": "NO_GO", "workers": 1, "pairs": 3, "runs": runs, "errors": errors,
            "execution": execution,
            "identity": baseline_result(fixture)["identity"], "tool_digests": common_tools,
            "cache_scope": "cold: Linux drop_caches before whole arm; warm: immediate next arm run; fresh workspace each",
            "comparison_scope": "diagnostic stages; early gate refusal is not an equivalent full replay speedup"}


def profile_cli(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--case", required=True)
    parser.add_argument("--reports", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    fixture = load_fixture(args.fixture, args.fixture_id)
    if fixture["role"] != "core-baseline":
        parser.error("profile requires a Core fixture")
    schedule = profile_schedule(args.case)
    if args.reports is None and args.out is None:
        print(json.dumps(schedule))
        return 0
    if args.reports is None or args.out is None:
        parser.error("both --reports and --out are required")
    execution = profile_execution(os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT"),
                                  os.environ.get("GITHUB_SHA"))
    report = profile_summary(args.reports, fixture, args.case, execution)
    report["runner"] = {"cpu_count": os.cpu_count(), "kernel": os.uname().release,
                        "memory_total_bytes": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
                        **{key: os.environ.get(key) for key in ("RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")}}
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["status"], len(report["runs"]), "/ 12")
    return int(report["status"] != "PROFILE_COMPLETE_DIAGNOSTIC_NO_GO")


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
    manifest, published_policy = verify_fixture_assets(fixture, inputs, release_sha=args.release_sha)
    report["asset_bytes_verified"] = True
    report["snapshot_asset_payload_bytes"] = fixture["release_manifest"]["bytes"] + sum(
        spec["bytes"] for spec in fixture["assets"].values())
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
            row["stage"] = "offline-replay"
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
                    replay_policy = _bounded_json(work / POLICY, MAX_POLICY_BYTES)
                    row["guards"] = baseline_guards(published_policy, replay_policy)
                    if any(item["status"] == "MISMATCH" for item in row["guards"].values()):
                        row["status"] = "NO_GO"
                        row["reason"] = "historical guard manifest evidence mismatch"
                    else:
                        row["status"] = "BASELINE_CLIENT_PARITY"
                        row["reason"] = "four client binaries and four sidecars match; guard manifest fields match"
                else:
                    row["status"] = "NO_GO"
                    row["reason"] = "historical replay client mismatch"
            return row

        report["attempts"] = run_with_retry(attempt)
        last = report["attempts"][-1]
        report["status"] = last["status"]
        report["reason"] = last["reason"]
        report["client_assets"] = last["client_assets"]
        report["guards"] = last.get("guards")
        if args.case != "baseline":
            report["baseline_status"] = report["status"]
            report["baseline_client_assets"] = report["client_assets"]
            report["client_assets"] = None
            if report["baseline_status"] == "BASELINE_CLIENT_PARITY":
                work = root / f"attempt-{last['timeout_seconds']}"
                if args.case in RAW_OMISSIONS:
                    report["variant_attempts"] = execute_raw_omission(args.case, frozen, work, tools, root)
                elif args.case in RESOLVER_PREP_CASES:
                    report["variant_attempts"] = execute_resolver_preparer(args.case, work, root)
                elif args.case in INTEGRITY_CASES or args.case in TRANSPORT_CASES:
                    report["variant_attempts"] = execute_integrity_or_transport(args.case, work, root)
                elif args.case in PRIVATE_CASES or args.case in BGP_CASES:
                    report["variant_attempts"] = execute_private_or_bgp(args.case, work, tools, root)
                elif args.case == "J":
                    report["variant_attempts"] = execute_stale_probe(work, fixture, root)
                else:
                    index_row, attempts = execute_resolver_oracle(args.case, work, tools, root, fixture)
                    report["index"] = index_row
                    report["variant_attempts"] = attempts or [index_row]
                variant = report["variant_attempts"][-1]
                report.update(status=variant["status"], reason=variant["reason"],
                              cutover_gate="NO_GO", delta=variant.get("delta"),
                              delta_status="PARTIAL" if variant.get("delta") is not None else "NOT_MEASURED")
            else:
                report.update(status="BLOCKED_BASELINE", reason="baseline client parity not proven")
        if any(hash_file(tools / name, MAX_BYTES) != spec for name, spec in tool_digests.items()):
            raise ValueError("offline tool bytes changed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--case", choices=("baseline", *RAW_OMISSIONS, *RESOLVER_CASES, *RESOLVER_PREP_CASES,
                                          *INTEGRITY_CASES, *TRANSPORT_CASES, *PRIVATE_CASES, *BGP_CASES, "J"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--source-repo", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--runner-uid", type=int, required=True)
    parser.add_argument("--parent-netns", required=True)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--profile-context", type=json.loads)
    args = parser.parse_args(argv)
    validate_output(args.out, (args.inputs, args.source_repo, args.tools))
    fixture = load_fixture(args.fixture, args.fixture_id)
    if args.case != "baseline" and fixture["role"] != "core-baseline":
        parser.error("raw omission cases require a Core fixture")
    args.out.mkdir(mode=0o700)
    report = baseline_result(fixture, args.case)
    try:
        if args.profile_context is not None:
            context = args.profile_context
            if (not isinstance(context, dict) or set(context) != {"run", "attempt", "head", "directory"}
                    or context["directory"] != args.out.name
                    or not re.fullmatch(r"pair-[1-3]-(?:control|variant)-(?:cold|warm)", args.out.name)):
                raise ValueError("invalid profile arm context")
            report["execution"] = {
                **profile_execution(context["run"], context["attempt"], context["head"]),
                "directory": context["directory"],
            }
        execute_baseline(args, fixture, report)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, tarfile.TarError) as exc:
        report.update(status="ERROR", reason=type(exc).__name__, client_assets=None)
    (args.out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["status"])
    return int(report["status"] not in {"BASELINE_CLIENT_PARITY", "requires_builder_hook", "MEASURED_PARTIAL", "INTEGRITY_REJECTED"})


if __name__ == "__main__":
    if sys.argv[1:2] == ["--profile"]:
        raise SystemExit(profile_cli(sys.argv[2:]))
    if sys.argv[1:2] == ["--aggregate"]:
        raise SystemExit(aggregate_main(sys.argv[2:]))
    raise SystemExit(main())
