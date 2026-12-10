#!/usr/bin/env python3
"""Validate one immutable v41 publication generation."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MANIFEST = "geoip_RU_v41_release_manifest.json"
MARKER = "geoip_RU_ipverse_snapshot_tag.txt"
AUTO_TAG = re.compile(r"geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}")
MANUAL_TAG = re.compile(r"v41\.(0|[1-9][0-9]{0,5})")
SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


@dataclass(frozen=True)
class Generation:
    sha: str
    digest: str
    run_id: int
    attempt: int
    tag: str
    source_sha: str

    @property
    def token(self) -> str:
        return f"{self.sha}:{self.digest}:{self.run_id}:{self.attempt}:{self.tag}"


def valid_tag(tag: str) -> bool:
    return bool(AUTO_TAG.fullmatch(tag) or MANUAL_TAG.fullmatch(tag))


def manifest_generation(repo: str, sha: str, tag: str, raw: bytes) -> Generation:
    if not REPO.fullmatch(repo) or not SHA.fullmatch(sha) or not valid_tag(tag):
        raise ValueError("invalid repository, release SHA or snapshot tag")
    if not 0 < len(raw) <= 16384:
        raise ValueError("invalid release manifest size")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("invalid release manifest")
    source = data.get("source_commit")
    attempt = data.get("run_attempt")
    run_url = data.get("workflow_run")
    match = re.fullmatch(
        rf"https://github\.com/{re.escape(repo)}/actions/runs/([1-9][0-9]{{0,19}})",
        run_url if isinstance(run_url, str) else "",
    )
    if not isinstance(source, str) or not SHA.fullmatch(source) or not match:
        raise ValueError("invalid manifest source commit or workflow run")
    if type(attempt) is not int or not 1 <= attempt <= 9999999999:
        raise ValueError("invalid manifest run attempt")
    run_id = int(match.group(1))
    if AUTO_TAG.fullmatch(tag) and tag != f"geoip-v41-snapshot-{run_id}.{attempt}":
        raise ValueError("automatic snapshot tag differs from manifest identity")
    return Generation(sha, hashlib.sha256(raw).hexdigest(), run_id, attempt, tag, source)


def verify_generation(
    repo: str, sha: str, tag: str, raw: bytes, marker: bytes,
    snapshot_manifest: bytes, tag_ref: dict, run: dict,
) -> Generation:
    generation = manifest_generation(repo, sha, tag, raw)
    if marker != (tag + "\n").encode("ascii"):
        raise ValueError("snapshot marker differs from selected tag")
    obj = tag_ref.get("object") or {}
    if tag_ref.get("ref") != f"refs/tags/{tag}" or obj.get("type") != "commit" or obj.get("sha") != sha:
        raise ValueError("snapshot tag does not point to the exact release commit")
    if raw != snapshot_manifest:
        raise ValueError("snapshot manifest digest differs from release manifest")
    if (
        run.get("id") != generation.run_id
        or run.get("run_attempt") != generation.attempt
        or run.get("head_sha") != generation.source_sha
        or run.get("head_branch") != "main"
        or run.get("path") != ".github/workflows/geoip-v41.yml"
        or run.get("event") not in {"push", "schedule", "workflow_dispatch"}
    ):
        raise ValueError("manifest is not bound to the originating production workflow attempt")
    if MANUAL_TAG.fullmatch(tag) and run.get("event") != "workflow_dispatch":
        raise ValueError("manual snapshot tag requires a manual production run")
    return generation


def api_json(path: str) -> dict:
    result = subprocess.run(
        ["gh", "api", path], check=True, capture_output=True, timeout=30,
    )
    payload = json.loads(result.stdout)
    if not isinstance(payload, dict):
        raise ValueError("unexpected GitHub API payload")
    return payload


def fetch_small(url: str, timeout: float = 15.0) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "GeoIP-v41-generation"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(16385)
    if len(data) > 16384:
        raise ValueError("oversized generation metadata")
    return data


def read_generation(repo: str, sha: str, tag: str, raw: bytes, *, fetch=fetch_small, api=api_json) -> Generation:
    generation = manifest_generation(repo, sha, tag, raw)
    base = f"https://raw.githubusercontent.com/{repo}/{sha}"
    marker = fetch(f"{base}/{MARKER}", 15.0)
    snapshot_manifest = fetch(f"https://github.com/{repo}/releases/download/{tag}/{MANIFEST}", 15.0)
    tag_ref = api(f"repos/{repo}/git/ref/tags/{tag}")
    run = api(f"repos/{repo}/actions/runs/{generation.run_id}/attempts/{generation.attempt}")
    return verify_generation(repo, sha, tag, raw, marker, snapshot_manifest, tag_ref, run)


REPAIR_NONCE = re.compile(r"[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}")
REPAIR_PREFIX = "v41-generation-repair "


def select_repair_run(runs: list, nonce: str) -> int | None:
    """A delayed or reordered list is safe; never infer identity from ordering."""
    if not REPAIR_NONCE.fullmatch(nonce):
        raise ValueError("invalid repair nonce")
    if not isinstance(runs, list):
        raise ValueError("invalid run listing")
    matches = []
    for run in runs:
        if (run.get("displayTitle") == REPAIR_PREFIX + nonce
                and run.get("event") == "workflow_dispatch"
                and run.get("headBranch") == "main"):
            run_id = run.get("databaseId")
            if type(run_id) is not int or run_id <= 0:
                raise ValueError("invalid repair run ID")
            matches.append(run_id)
    if len(matches) > 1:
        raise ValueError("ambiguous repair dispatch nonce")
    return matches[0] if matches else None


def verify_current_repair(repo: str, identity: str, *, fetch=fetch_small, api=api_json) -> tuple[Generation, bytes]:
    """Bind the repair worker to the requested generation while holding publisher concurrency."""
    fields = identity.split(":")
    if len(fields) != 5 or not REPO.fullmatch(repo):
        raise ValueError("invalid repair identity")
    sha, digest, run_id, attempt, tag = fields
    if (not SHA.fullmatch(sha) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
            or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt) or not valid_tag(tag)):
        raise ValueError("invalid repair identity fields")
    ref = api(f"repos/{repo}/git/ref/heads/release")
    if (ref.get("ref") != "refs/heads/release"
            or (ref.get("object") or {}).get("type") != "commit"
            or (ref.get("object") or {}).get("sha") != sha):
        raise ValueError("repair expected release SHA is no longer current")
    raw = fetch(f"https://raw.githubusercontent.com/{repo}/{sha}/{MANIFEST}", 15.0)
    generation = read_generation(repo, sha, tag, raw, fetch=fetch, api=api)
    if generation.token != identity:
        raise ValueError("repair manifest digest or generation differs from dispatch")
    rolling = fetch(f"https://github.com/{repo}/releases/download/latest-geoip-client-v41/{MANIFEST}", 15.0)
    if rolling != raw:
        raise ValueError("repair requires the same verified rolling manifest")
    return generation, raw


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    select = subs.add_parser("select-repair-run")
    select.add_argument("listing", type=Path)
    select.add_argument("nonce")
    verify = subs.add_parser("verify-repair")
    verify.add_argument("repo")
    verify.add_argument("identity")
    verify.add_argument("nonce")
    verify.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "select-repair-run":
            run_id = select_repair_run(json.loads(args.listing.read_bytes()), args.nonce)
            if run_id is not None:
                print(run_id)
        else:
            if not REPAIR_NONCE.fullmatch(args.nonce):
                raise ValueError("invalid repair nonce")
            generation, raw = verify_current_repair(args.repo, args.identity)
            args.directory.mkdir(parents=True, exist_ok=True)
            (args.directory / MANIFEST).write_bytes(raw)
            print(generation.token)
    except (ValueError, OSError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
