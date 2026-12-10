#!/usr/bin/env python3
"""Validate one immutable v41 publication generation."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import urllib.request
from dataclasses import dataclass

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
