#!/usr/bin/env python3
"""Pinned input identity checks for the read-only Wave 15A replay matrix.

This module establishes fixture integrity only. It does not admit routes,
execute a replay, or certify a diagnostic result.
"""
from datetime import date
import hashlib
from io import BytesIO
import json
import re

from v41_release_manifest import MANIFEST, MAX_BYTES, RIS_SCHEMA, RIS_SNAPSHOT
from verify_v41_snapshot_replay import (
    MAX_PROVENANCE, PROVENANCE, hash_file, load_manifest, regular_input, unique_object,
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
