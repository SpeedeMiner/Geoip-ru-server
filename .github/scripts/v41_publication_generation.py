#!/usr/bin/env python3
"""Validate one immutable v41 publication generation."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from v41_release_manifest import describe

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
    if raw != snapshot_manifest:
        raise ValueError("snapshot manifest digest differs from release manifest")
    return verify_staged_generation(repo, sha, tag, raw, marker, tag_ref, run)


def verify_staged_generation(repo: str, sha: str, tag: str, raw: bytes, marker: bytes, tag_ref: dict, run: dict) -> Generation:
    generation = manifest_generation(repo, sha, tag, raw)
    if marker != (tag + "\n").encode("ascii"):
        raise ValueError("snapshot marker differs from selected tag")
    obj = tag_ref.get("object") or {}
    if tag_ref.get("ref") != f"refs/tags/{tag}" or obj.get("type") != "commit" or obj.get("sha") != sha:
        raise ValueError("snapshot tag does not point to the exact release commit")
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



PENDING_REF = "refs/heads/v41-publication-pending"
ARTIFACT_NAME = "geoip-direct-rukzby-v41-candidate"


def candidate_tag(repo: str, raw: bytes, requested: str) -> Generation:
    document = json.loads(raw)
    url = document.get("workflow_run", "")
    run_id = url.rsplit("/", 1)[-1]
    tag = requested or f"geoip-v41-snapshot-{run_id}.{document.get('run_attempt')}"
    return manifest_generation(repo, "0" * 40, tag, raw)


def discover_pending(repo: str, sha: str, *, fetch=fetch_small, api=api_json) -> dict:
    """The pending ref is the durable transaction record. Its immutable commit binds the artifact."""
    if not REPO.fullmatch(repo) or not SHA.fullmatch(sha):
        raise ValueError("invalid pending commit")
    base = f"https://raw.githubusercontent.com/{repo}/{sha}"
    marker = fetch(f"{base}/{MARKER}", 15.0)
    tag = marker.decode("ascii").rstrip("\n")
    raw = fetch(f"{base}/{MANIFEST}", 15.0)
    generation = manifest_generation(repo, sha, tag, raw)
    run = api(f"repos/{repo}/actions/runs/{generation.run_id}/attempts/{generation.attempt}")
    tag_ref = api(f"repos/{repo}/git/ref/tags/{tag}")
    verify_staged_generation(repo, sha, tag, raw, marker, tag_ref, run)
    commit = api(f"repos/{repo}/git/commits/{sha}")
    parents = commit.get("parents") or []
    if len(parents) != 1 or not SHA.fullmatch(parents[0].get("sha", "")):
        raise ValueError("pending generation does not have exactly one parent")
    parent = parents[0]["sha"]
    if commit.get("sha") != sha:
        raise ValueError("pending commit identity differs")
    message = commit.get("message", "")
    artifact = re.findall(r"^V41-Candidate-Artifact: ([1-9][0-9]{0,19})$", message, re.M)
    digests = re.findall(r"^V41-Manifest-SHA256: ([0-9a-f]{64})$", message, re.M)
    if len(artifact) != 1 or digests != [generation.digest]:
        raise ValueError("pending commit lacks the original artifact or manifest binding")
    metadata = api(f"repos/{repo}/actions/artifacts/{artifact[0]}")
    if (metadata.get("id") != int(artifact[0]) or metadata.get("name") != ARTIFACT_NAME
            or metadata.get("expired") is not False
            or (metadata.get("workflow_run") or {}).get("id") != generation.run_id):
        raise ValueError("original candidate artifact unavailable or belongs to another run")
    release = api(f"repos/{repo}/git/ref/heads/release")
    if (release.get("object") or {}).get("sha") not in {sha, parent}:
        raise ValueError("pending generation has a stale release CAS parent")
    tree_sha = (commit.get("tree") or {}).get("sha", "")
    if not SHA.fullmatch(tree_sha):
        raise ValueError("pending generation tree missing")
    tree = api(f"repos/{repo}/git/trees/{tree_sha}")
    if tree.get("truncated"):
        raise ValueError("pending generation tree is truncated")
    mode = "v42" if any(e.get("path") == "normalized" and e.get("type") == "tree" for e in tree.get("tree", [])) else "legacy"
    return {"pending_sha": sha, "pending_tag": tag, "pending_run_id": str(generation.run_id),
            "pending_parent": parent, "pending_artifact_id": artifact[0], "pending_mode": mode,
            "pending_digest": generation.digest}



def release_api(path: str, *, allow_missing: bool = False):
    result = subprocess.run(["gh", "api", path], check=False, capture_output=True, timeout=45)
    if result.returncode:
        # A network/auth/rate-limit failure is not proof of absence.
        if allow_missing and b"(HTTP 404)" in result.stderr:
            return None
        raise ValueError(f"release API request failed: {path}")
    return json.loads(result.stdout)


def release_view(repo: str, tag: str) -> dict | None:
    prefix = f"repos/{repo}/releases"
    metadata = release_api(f"{prefix}/tags/{tag}", allow_missing=True)
    if metadata is None:
        # GET by tag may not return drafts. Search bounded pages by exact tag
        # before attempting any create; fail closed if the listing is incomplete.
        matches = []
        for page in range(1, 21):
            rows = release_api(f"{prefix}?per_page=100&page={page}")
            if not isinstance(rows, list):
                raise ValueError("invalid release listing")
            matches.extend(row for row in rows if row.get("tag_name") == tag)
            if len(rows) < 100:
                break
        else:
            raise ValueError("release listing exceeded recovery bound")
        if not matches:
            return None
        if len(matches) != 1:
            raise ValueError("ambiguous snapshot release tag")
        metadata = matches[0]
    if not isinstance(metadata, dict) or type(metadata.get("id")) is not int:
        raise ValueError("invalid release metadata")
    assets = []
    for page in range(1, 11):
        rows = release_api(f"{prefix}/{metadata['id']}/assets?per_page=100&page={page}")
        if not isinstance(rows, list):
            raise ValueError("invalid release asset listing")
        assets.extend(rows)
        if len(rows) < 100:
            break
    else:
        raise ValueError("release asset listing exceeded recovery bound")
    return {"tagName": metadata.get("tag_name"), "isDraft": metadata.get("draft"),
            "isPrerelease": metadata.get("prerelease"), "assets": assets}


def release_command(repo: str, *args: str) -> None:
    """The response is advisory: the next observation determines the result."""
    try:
        result = subprocess.run(["gh", "release", *args, "--repo", repo], check=False, timeout=300)
        if result.returncode:
            print("Release write response not confirmed; verifying remote state")
    except subprocess.TimeoutExpired:
        print("Release write response timed out; verifying remote state")


def asset_map(metadata: dict, tag: str) -> dict:
    if metadata.get("tagName") != tag or metadata.get("isPrerelease") is not False:
        raise ValueError("release metadata tag or prerelease state differs")
    assets = metadata.get("assets")
    if not isinstance(assets, list):
        raise ValueError("release inventory unavailable")
    result = {}
    for asset in assets:
        name = asset.get("name")
        if not isinstance(name, str) or name in result:
            raise ValueError("invalid or duplicate release asset")
        result[name] = asset
    return result


def verify_release_asset(repo: str, tag: str, path: Path, asset: dict, *, expected=None) -> None:
    if expected is None:
        expected = describe(path)
    if asset.get("size") != expected["bytes"] or asset.get("state") not in {None, "uploaded"}:
        raise ValueError(f"release asset size or upload state mismatch: {path.name}")
    digest = asset.get("digest")
    if digest:
        if digest != "sha256:" + expected["sha256"]:
            raise ValueError(f"release asset digest mismatch: {path.name}")
        return
    # Older assets or gh versions may omit the server digest. Verify actual bytes.
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run(["gh", "release", "download", tag, "--repo", repo,
                        "--pattern", path.name, "--dir", temp], check=True, timeout=300)
        if describe(Path(temp) / path.name, cap=expected["bytes"]) != expected:
            raise ValueError(f"release asset bytes mismatch: {path.name}")


class SnapshotAssetVerifier:
    """One local digest per immutable staged file; never cache a remote observation."""

    def __init__(self, paths, expected_assets=None):
        if expected_assets is not None and set(expected_assets) != {path.name for path in paths}:
            raise ValueError("local snapshot inventory differs from manifest")
        self.files = {}
        for path in paths:
            identity = self.identity(path)
            expected = describe(path)
            if self.identity(path) != identity or expected["bytes"] != identity[2]:
                raise ValueError(f"local snapshot asset changed while hashing: {path.name}")
            if expected_assets is not None and expected != expected_assets[path.name]:
                raise ValueError(f"local snapshot asset differs from manifest: {path.name}")
            self.files[path] = (identity, expected)

    @staticmethod
    def identity(path):
        info = path.stat()
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)

    def check(self, path):
        identity, expected = self.files[path]
        if self.identity(path) != identity:
            raise ValueError(f"local snapshot asset changed: {path.name}")
        return expected

    def verify(self, repo, tag, path, asset):
        verify_release_asset(repo, tag, path, asset, expected=self.check(path))
        self.check(path)


def observe_snapshot(read, ready, *, sleep, delays=(0, 2, 4, 8, 8, 8)):
    """Wait only for read visibility; never repeat a mutation on an absent read."""
    for delay in delays:
        if delay:
            sleep(delay)
        metadata = read()
        if metadata is not None and ready(metadata):
            return metadata
    return None


def reconcile_snapshot(tag: str, paths: list[Path], *, read, create, upload, publish, verify,
                       sleep=time.sleep) -> None:
    """Create only missing assets, verify existing assets, and never replace a snapshot."""
    if not valid_tag(tag):
        raise ValueError("invalid snapshot tag")
    expected = {path.name: path for path in paths}
    if not expected or len(expected) != len(paths):
        raise ValueError("invalid snapshot inventory")
    def checked_assets(metadata):
        assets = asset_map(metadata, tag)
        if type(metadata.get("isDraft")) is not bool:
            raise ValueError("invalid snapshot draft state")
        if set(assets) - set(expected):
            raise ValueError("unexpected existing snapshot asset")
        if metadata["isDraft"] is False and set(assets) != set(expected):
            raise ValueError("published snapshot inventory differs; refusing mutation")
        return assets

    def ready(metadata):
        checked_assets(metadata)
        return True

    # A previously interrupted create may still be propagating. Check absence
    # more than once before the single create attempt for this invocation.
    metadata = observe_snapshot(read, ready, sleep=sleep, delays=(0, 2, 4))
    if metadata is None:
        create()
        metadata = observe_snapshot(read, ready, sleep=sleep)
    if metadata is None:
        raise ValueError("snapshot creation not observed")
    existing = checked_assets(metadata)
    for name, asset in existing.items():
        verify(expected[name], asset)
    missing = [path for name, path in expected.items() if name not in existing]
    if missing:
        # One write attempt, even if the transport reports failure. A partial
        # batch leaves the draft unpublished; the next invocation reconciles
        # the freshly observed missing set without replacing any asset.
        upload(missing)

        def assets_ready(metadata):
            assets = checked_assets(metadata)
            return set(assets) == set(expected) and all(
                asset.get("state") in {None, "uploaded"} for asset in assets.values()
            )

        metadata = observe_snapshot(read, assets_ready, sleep=sleep)
        if metadata is None:
            raise ValueError("snapshot asset write not observed: incomplete inventory")
        for name, asset in checked_assets(metadata).items():
            verify(expected[name], asset)
    # Final readback must be complete before exposing a draft.
    metadata = observe_snapshot(read, lambda view: set(checked_assets(view)) == set(expected), sleep=sleep)
    if metadata is None:
        raise ValueError("snapshot asset inventory incomplete")
    existing = checked_assets(metadata)
    for name, path in expected.items():
        verify(path, existing[name])
    if metadata.get("isDraft") is True:
        publish()
        metadata = observe_snapshot(
            read, lambda view: ready(view) and view["isDraft"] is False
            and set(checked_assets(view)) == set(expected), sleep=sleep,
        )
    if metadata is None or metadata.get("isDraft") is not False:
        raise ValueError("snapshot publication not observed")
    existing = checked_assets(metadata)
    if set(existing) != set(expected):
        raise ValueError("final snapshot asset inventory differs")
    for name, path in expected.items():
        verify(path, existing[name])


def reconcile_snapshot_live(repo: str, tag: str, paths: list[Path], *,
                            check_ref=lambda: None, sleep=time.sleep, expected_assets=None) -> None:
    if not REPO.fullmatch(repo):
        raise ValueError("invalid repository")
    expected = {path.name: path for path in paths}
    if not valid_tag(tag) or not expected or len(expected) != len(paths):
        raise ValueError("invalid snapshot inventory")
    verifier = SnapshotAssetVerifier(paths, expected_assets)

    def read():
        view = release_view(repo, tag)
        if view is not None:
            assets = asset_map(view, tag)
            if type(view.get("isDraft")) is not bool:
                raise ValueError("invalid snapshot draft state")
            if set(assets) - set(expected):
                raise ValueError("unexpected existing snapshot asset")
            if not view["isDraft"] and set(assets) != set(expected):
                raise ValueError("published snapshot inventory differs; refusing mutation")
        return view

    def verify(path, asset):
        verifier.verify(repo, tag, path, asset)

    def before_write():
        check_ref()
        view = read()
        if view is not None:
            for name, asset in asset_map(view, tag).items():
                verify(expected[name], asset)
        return view

    def create():
        if before_write() is None:
            release_command(repo, "create", tag, "--verify-tag", "--latest=false", "--draft",
                            "--title", f"GeoIP v41 snapshot {tag}",
                            "--notes", "Validated snapshot. Existing assets are never replaced.")

    def upload(requested):
        view = before_write()
        if view is None:
            raise ValueError("snapshot draft disappeared before upload")
        assets = asset_map(view, tag)
        missing = [path for path in requested if path.name not in assets]
        if not missing:
            return  # A concurrent successful upload is verified, never replaced.
        if view["isDraft"] is not True:
            raise ValueError("refusing to upload to a published snapshot")
        for path in missing:
            verifier.check(path)
        release_command(repo, "upload", tag, *(str(path) for path in missing))

    def publish():
        view = before_write()
        if view is None or set(asset_map(view, tag)) != set(expected):
            raise ValueError("snapshot draft inventory differs before publication")
        if view["isDraft"] is True:
            release_command(repo, "edit", tag, "--draft=false", "--latest=false")

    check_ref()
    reconcile_snapshot(tag, paths, read=read, create=create, upload=upload,
                       publish=publish, verify=verify, sleep=sleep)
    check_ref()


ROLLING_COMMON = (
    "geoip_RU.dat",
    "geoip_RU.dat.sha256sum",
    "geoip_RU.srs",
    "geoip_RU.srs.sha256sum",
    "geoip_PRIVATE.srs",
    "geoip_PRIVATE.srs.sha256sum",
    "geoip_RU.mrs",
    "geoip_RU.mrs.sha256sum",
    "geoip_RU_categories.txt",
    "geoip_RU_sources.txt",
    "geoip_RU_source_counts.txt",
    "geoip_RU_category_audit.tsv",
    "geoip_RU_quality_report.txt",
    "geoip_RU_v41_manifest.json",
    "geoip_RU_v41_release_manifest.json",
    "geoip_RU_v41_block_inputs.sha256sum",
    "hydra-geoip.dat",
    "geoip_RU_v41_source_metrics.tsv",
    "geoip_RU_v41_prefix_provenance.tsv",
    "geoip_RU_v41_blocked_provenance.tsv",
    "geoip_RU_v41_blocked_ip_exclusions.txt",
    "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum",
    "geoip_RU_company_asn_bgp_prefixes.txt",
    "geoip_RU_company_asn_core_bgp_prefixes.txt",
    "geoip_RU_shared_infrastructure_bgp_prefixes.txt",
    "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt",
    "geoip_RU_company_asn_policy.tsv",
    "geoip_RU_company_asn_registry.sha256sum",
    "geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
    "geoip_RU_blocked_ipresolve_resolver_only.txt",
    "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "geoip_RU_v38_pinned_antifilter-subnet.lst",
    "geoip_RU_v37_base_quality_report.txt",
    "geoip_RU_BY_KZ_rir_registered_prefixes.tsv",
    "geoip_RU_BY_KZ_rir_stats.txt",
    "geoip_RU_BY_KZ_asn_manifest.txt",
    "geoip_RU_company_asn_manifest.tsv",
    "geoip_RU_company_asns.txt",
    "geoip_RU_BY_KZ_asn_stats.txt",
    "geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
    "geoip_RU_registered_asns.txt",
    "geoip_BY_KZ_registered_asns.txt",
    "geoip_RU_blocked_ip_exclusions.txt",
    "geoip_RU_blocked_ip_exclusions.txt.sha256sum",
    "geoip_RU_blocked_review_candidates.tsv",
    "geoip_RU_blocked_source_stats.txt",
    "geoip_RU_blocked_sources.sha256",
    "geoip_RU_input_provenance.tsv",
    "geoip_RU_input_provenance.tsv.sha256sum",
    "geoip_RU_v41_upstream_inputs.sha256sum",
    "antifilter-ip.lst",
    "antifilter-ipresolve.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt",
    "antifilter-subnet.lst",
    "antifilter-ipsum.lst",
    "antifilter-community.lst",
    "refilter-ipsum.lst",
    "w1zardz-ru-ipv4.txt",
    "geoip_RU_rir_registered_prefixes.txt",
    "geoip_RU_rir_stats.txt",
    "geoip_RU_global_bgp_prefixes.txt",
)
ROLLING_LEGACY = (
    "geoip_RU_v37_additional_provenance.tsv",
    "kyoresuas-ru-standard-ipv4.txt",
    "kyoresuas-ru-standard-ipv6.txt",
    "kyoresuas-services.json",
    "hxehex-ipwhitelist.txt",
    "escapingworm-operator-cidr.txt",
)


def rolling_paths(mode: str) -> tuple[str, ...]:
    if mode == "legacy":
        return ROLLING_COMMON + ROLLING_LEGACY
    if mode == "v42":
        return ROLLING_COMMON + ("normalized/manifest.json",)
    raise ValueError("invalid rolling inventory mode")


def verify_rolling_inventory(repo: str, root: Path, mode: str) -> None:
    if not REPO.fullmatch(repo):
        raise ValueError("invalid repository")
    tag = "latest-geoip-client-v41"
    metadata = release_view(repo, tag)
    if metadata is None or metadata.get("isDraft") is not False:
        raise ValueError("rolling release unavailable")
    assets = asset_map(metadata, tag)
    for name in rolling_paths(mode):
        path = root / name
        if path.name not in assets:
            raise ValueError(f"rolling asset missing: {path.name}")
        verify_release_asset(repo, tag, path, assets[path.name])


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
    candidate = subs.add_parser("candidate-tag")
    candidate.add_argument("repo")
    candidate.add_argument("manifest", type=Path)
    candidate.add_argument("requested")
    pending = subs.add_parser("discover-pending")
    pending.add_argument("repo")
    pending.add_argument("sha")
    snapshot = subs.add_parser("reconcile-snapshot")
    snapshot.add_argument("repo")
    snapshot.add_argument("tag")
    snapshot.add_argument("paths", type=Path, nargs="+")
    rolling = subs.add_parser("verify-rolling-inventory")
    rolling.add_argument("repo")
    rolling.add_argument("root", type=Path)
    rolling.add_argument("mode")
    paths = subs.add_parser("rolling-paths")
    paths.add_argument("mode")
    args = parser.parse_args()
    try:
        if args.action == "select-repair-run":
            run_id = select_repair_run(json.loads(args.listing.read_bytes()), args.nonce)
            if run_id is not None:
                print(run_id)
        elif args.action == "candidate-tag":
            gen = candidate_tag(args.repo, args.manifest.read_bytes(), args.requested)
            print(f"{gen.tag}:{gen.run_id}:{gen.attempt}:{gen.source_sha}:{gen.digest}")
        elif args.action == "discover-pending":
            for key, value in discover_pending(args.repo, args.sha).items():
                print(f"{key}={value}")
        elif args.action == "reconcile-snapshot":
            reconcile_snapshot_live(args.repo, args.tag, args.paths)
        elif args.action == "verify-rolling-inventory":
            verify_rolling_inventory(args.repo, args.root, args.mode)
        elif args.action == "rolling-paths":
            for name in rolling_paths(args.mode):
                print(f"candidate/{name}")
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
