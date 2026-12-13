#!/usr/bin/env python3
"""Exact historical snapshot transport; never a live source or publication fallback."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from v41_release_manifest import MANIFEST, MAX_BYTES
from verify_v41_snapshot_replay import hash_file, load_manifest, unique_object

REPO = "SpeedeMiner/Geoip-ru-server"
TAG = "locked-inputs-cas"
API = f"repos/{REPO}/releases"
PUBLIC = f"https://github.com/{REPO}/releases/download"
RAW = f"https://raw.githubusercontent.com/{REPO}"
MAX_TOTAL = 2 * 1024**3
MAX_ASSETS = 900
MAX_INDEX = 32768
ORPHAN_AGE = timedelta(days=7)
HASH = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
SNAPSHOT = re.compile(r"(?:geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(?:0|[1-9][0-9]{0,5}))")
OBJECT = re.compile(r"sha256-([0-9a-f]{64})")
INDEX = re.compile(r"snapshot-([0-9a-f]{40})-([0-9a-f]{64})\.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def validate_pin(tag, commit, digest):
    require(SNAPSHOT.fullmatch(tag) and COMMIT.fullmatch(commit) and HASH.fullmatch(digest),
            "exact snapshot tag, release commit and independent manifest SHA-256 required")


def object_name(spec):
    return "sha256-" + spec["sha256"]


def index_name(commit, digest):
    return f"snapshot-{commit}-{digest}.json"


def public_fetch(url, dest, cap):
    # No auth, no fallback, and only caller-constructed HTTPS URLs.
    require(url.startswith((PUBLIC + "/", RAW + "/", "https://api.github.com/repos/" + REPO + "/")),
            "unexpected transport URL")
    subprocess.run(
        ["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
         "--max-time", "180", "--retry", "2", "--retry-max-time", "180",
         "--max-filesize", str(cap), "--output", str(dest), url],
        check=True, timeout=240,
    )
    require(0 < dest.stat().st_size <= cap, "empty or oversized transport response")


def verified_fetch(fetch, url, dest, spec):
    fetch(url, dest, spec["bytes"])
    require(hash_file(dest, spec["bytes"]) == spec, f"asset identity mismatch: {dest.name}")


def pinned_index(tag, commit, digest, work, fetch=public_fetch):
    validate_pin(tag, commit, digest)
    ref = work / "ref.json"
    fetch(f"https://api.github.com/repos/{REPO}/git/ref/tags/{tag}", ref, MAX_INDEX)
    identity = parse_json(ref.read_bytes())
    require(identity.get("ref") == f"refs/tags/{tag}"
            and identity.get("object", {}).get("type") == "commit"
            and identity["object"].get("sha") == commit, "snapshot tag target mismatch")
    manifest_path = work / MANIFEST
    fetch(f"{RAW}/{commit}/{MANIFEST}", manifest_path, 16384)
    manifest = load_manifest(manifest_path, digest)
    if tag.startswith("geoip-v41-snapshot-"):
        run, attempt = tag.removeprefix("geoip-v41-snapshot-").split(".")
        require(manifest.get("workflow_run") == f"https://github.com/{REPO}/actions/runs/{run}"
                and manifest.get("run_attempt") == int(attempt), "snapshot run identity mismatch")
    entries = dict(manifest["assets"])
    entries[MANIFEST] = hash_file(manifest_path, 16384)
    return {"schema": 1, "snapshot_tag": tag, "release_commit": commit,
            "release_manifest_sha256": digest, "source_commit": manifest["source_commit"],
            "objects": entries}


def parse_index(raw, name):
    require(0 < len(raw) <= MAX_INDEX and INDEX.fullmatch(name), "invalid index name or size")
    data = parse_json(raw)
    require(isinstance(data, dict) and set(data) == {
        "schema", "snapshot_tag", "release_commit", "release_manifest_sha256", "source_commit", "objects"
    } and type(data["schema"]) is int and data["schema"] == 1 and raw == canonical(data),
            "invalid canonical index")
    validate_pin(data["snapshot_tag"], data["release_commit"], data["release_manifest_sha256"])
    require(name == index_name(data["release_commit"], data["release_manifest_sha256"])
            and COMMIT.fullmatch(data["source_commit"]), "index identity mismatch")
    entries = data["objects"]
    require(isinstance(entries, dict) and 1 <= len(entries) <= 32, "invalid object inventory")
    for filename, spec in entries.items():
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", filename)
                and isinstance(spec, dict) and set(spec) == {"bytes", "sha256"}
                and type(spec["bytes"]) is int and 0 < spec["bytes"] <= MAX_BYTES
                and HASH.fullmatch(spec["sha256"]), "invalid index object")
    require(entries.get(MANIFEST, {}).get("sha256") == data["release_manifest_sha256"],
            "index does not bind original manifest")
    return data


def restore(tag, commit, digest, output, fetch=public_fetch):
    """Restore exact published assets atomically; no live or original-release fallback."""
    output = Path(output).absolute()
    require(not os.path.lexists(output) and output.parent.is_dir(), "output must be new")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        expected = pinned_index(tag, commit, digest, work, fetch)
        name = index_name(commit, digest)
        remote = work / name
        fetch(f"{PUBLIC}/{TAG}/{name}", remote, MAX_INDEX)
        require(parse_index(remote.read_bytes(), name) == expected, "CAS index differs from trusted manifest")
        stage = work / "output"
        stage.mkdir()
        for filename, spec in expected["objects"].items():
            verified_fetch(fetch, f"{PUBLIC}/{TAG}/{object_name(spec)}", stage / filename, spec)
        require(not os.path.lexists(output), "output appeared during restore")
        stage.rename(output)


def gh(*args):
    return subprocess.run(["gh", *args], check=True, text=True, capture_output=True, timeout=180).stdout


def require_writer():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and COMMIT.fullmatch(os.environ.get("GITHUB_SHA", ""))
            and os.environ.get("GITHUB_WORKFLOW_REF") ==
            f"{REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
            "CAS write requires trusted main dispatch")


def inventory(create=False):
    try:
        release = parse_json(gh("api", f"{API}/tags/{TAG}"))
    except subprocess.CalledProcessError as exc:
        if not create or "HTTP 404" not in (exc.stderr or ""):
            raise
        gh("release", "create", TAG, "--repo", REPO, "--target", os.environ["GITHUB_SHA"],
           "--prerelease", "--latest=false", "--title", "Locked GeoIP inputs CAS",
           "--notes", "Historical replay only; not a live source or client release.")
        release = parse_json(gh("api", f"{API}/tags/{TAG}"))
    require(release.get("tag_name") == TAG and release.get("prerelease") is True
            and release.get("draft") is False and release.get("immutable") is False
            and type(release.get("id")) is int, "unexpected service release identity")
    pages = parse_json(gh("api", "--paginate", "--slurp",
                          f"{API}/{release['id']}/assets?per_page=100"))
    assets = {}
    for page in pages:
        for asset in page:
            name = asset["name"]
            require((OBJECT.fullmatch(name) or INDEX.fullmatch(name)) and name not in assets
                    and type(asset["id"]) is int and type(asset["size"]) is int
                    and 0 <= asset["size"] <= MAX_BYTES, "unexpected CAS inventory")
            assets[name] = asset
    return assets


def matches(asset, spec):
    return (asset.get("state") == "uploaded" and asset["size"] == spec["bytes"]
            and asset.get("digest") == "sha256:" + spec["sha256"])


def referenced_objects(assets, work, fetch=public_fetch):
    refs = set()
    for name, asset in assets.items():
        if INDEX.fullmatch(name):
            require(asset.get("state") == "uploaded" and 0 < asset["size"] <= MAX_INDEX
                    and isinstance(asset.get("digest"), str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", asset["digest"]),
                    "invalid stored manifest metadata")
            path = work / name
            verified_fetch(fetch, f"{PUBLIC}/{TAG}/{name}", path,
                           {"bytes": asset["size"], "sha256": asset["digest"][7:]})
            data = parse_index(path.read_bytes(), name)
            for spec in data["objects"].values():
                obj = object_name(spec)
                require(obj in assets and matches(assets[obj], spec), "broken stored snapshot; GC refused")
                refs.add(obj)
    return refs


def orphan_names(assets, refs, pending, now):
    result = []
    for name, asset in assets.items():
        if OBJECT.fullmatch(name) and name not in refs and name not in pending:
            created = datetime.fromisoformat(asset["created_at"].replace("Z", "+00:00"))
            require(created.tzinfo is not None, "invalid asset timestamp")
            if now - created > ORPHAN_AGE:
                result.append(name)
    return sorted(result)


def capacity(assets, pending):
    new = {name: spec for name, spec in pending.items() if name not in assets}
    require(len(assets) + len(new) <= MAX_ASSETS and
            sum(a["size"] for a in assets.values()) + sum(s["bytes"] for s in new.values()) <= MAX_TOTAL,
            "CAS capacity exceeded; approved snapshots must not be deleted")
    return new


def seed(tag, commit, digest, fetch=public_fetch):
    require_writer()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        expected = pinned_index(tag, commit, digest, work, fetch)
        staged = work / "stage"
        staged.mkdir()
        pending = {}
        for filename, spec in expected["objects"].items():
            obj = object_name(spec)
            if obj not in pending:
                verified_fetch(fetch, f"{PUBLIC}/{tag}/{filename}", staged / obj, spec)
                pending[obj] = spec
        name = index_name(commit, digest)
        path = staged / name
        path.write_bytes(canonical(expected))
        parse_index(path.read_bytes(), name)
        pending[name] = hash_file(path, MAX_INDEX)
        assets = inventory(create=True)
        refs = referenced_objects(assets, work, fetch)
        # Verify all preexisting pending bytes before any write or cleanup.
        for obj, spec in pending.items():
            if obj in assets:
                require(matches(assets[obj], spec), "existing object differs; no overwrite")
                verified_fetch(fetch, f"{PUBLIC}/{TAG}/{obj}", work / ("check-" + obj), spec)
        for obj in orphan_names(assets, refs, pending, datetime.now(timezone.utc)):
            current = inventory()
            require(current == assets, "CAS inventory changed during cleanup")
            gh("api", "--method", "DELETE", f"{API}/assets/{assets[obj]['id']}")
            del assets[obj]
        new = capacity(assets, pending)
        # Objects first, canonical manifest last; no --clobber, no client refs.
        for obj in pending:
            if obj != name and obj in new:
                gh("release", "upload", TAG, str(staged / obj), "--repo", REPO)
                verified_fetch(fetch, f"{PUBLIC}/{TAG}/{obj}", work / ("uploaded-" + obj), pending[obj])
        if name in new:
            gh("release", "upload", TAG, str(path), "--repo", REPO)
        restore(tag, commit, digest, work / "readback", fetch)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("seed", "restore"))
    parser.add_argument("--snapshot-tag", required=True)
    parser.add_argument("--release-commit", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    pin = (args.snapshot_tag, args.release_commit, args.manifest_sha256)
    if args.mode == "seed":
        require(args.output is None, "seed does not accept output")
        seed(*pin)
    else:
        require(args.output is not None, "restore requires new output")
        restore(*pin, args.output)
    print(f"LOCKED_INPUTS_CAS {args.mode}: verified {args.manifest_sha256}")


if __name__ == "__main__":
    main()
