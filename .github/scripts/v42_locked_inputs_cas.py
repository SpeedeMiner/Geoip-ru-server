#!/usr/bin/env python3
"""Exact historical snapshot transport; never a live source or publication fallback."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from v41_release_manifest import MANIFEST, MAX_BYTES
from verify_v41_snapshot_replay import SCHEMAS, hash_file, load_manifest, unique_object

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
HTTP_REQUESTS = 0
GIT_REF_LOOKUPS = 0
# Append only independently reviewed public-export production snapshot pins.
# No deployment or export approval is implied by PR acceptance fixtures.
APPROVED_SEED_PINS = frozenset({
    # PR #171: independently verified public production snapshot, exact pin.
    ("geoip-v41-snapshot-49141398004.1",
     "a98546dfc097dbbc289a2a5f60dcda0709000e08",
     "acc130a23d194b1d19d4a99f11a947342d35e0d951e98352cb947e1f3e5d6556"),
})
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


def public_tag_commit(tag, work):
    """Read the exact advertised tag ref via public HTTPS Git, without REST or auth."""
    global GIT_REF_LOOKUPS
    require(SNAPSHOT.fullmatch(tag), "invalid snapshot tag")
    ref = f"refs/tags/{tag}"
    # CI already has Git; this is a ref advertisement, not a clone or checkout.
    # Do not inherit credential helpers, URL rewrites, proxy or token settings.
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_COUNT": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false"}
    GIT_REF_LOOKUPS += 1
    result = subprocess.run(
        ["git", "-c", "credential.helper=", "-c", "http.followRedirects=false",
         "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
         "ls-remote", "--exit-code", "--refs", f"https://github.com/{REPO}.git", ref],
        cwd=work, env=env, check=False, capture_output=True, text=True, timeout=60,
    )
    require(result.returncode == 0, "public Git tag lookup failed")
    lines = result.stdout.splitlines()
    require(len(lines) == 1, "unexpected public Git ref inventory")
    sha, sep, actual = lines[0].partition("\t")
    require(sep and actual == ref and COMMIT.fullmatch(sha), "unexpected public Git ref identity")
    # --refs excludes peeled ^{} entries. An annotated tag advertises its tag
    # object SHA, not the independently pinned release commit SHA, and fails.
    return sha


def public_fetch(url, dest, cap, *, allow_missing=False):
    global HTTP_REQUESTS
    # Never forward credentials or follow an unchecked Location header.
    require(url.startswith((PUBLIC + "/", RAW + "/")),
            "unexpected transport URL")
    for _ in range(5):
        target = urlsplit(url)
        require(target.scheme == "https" and target.netloc in {
            "github.com", "raw.githubusercontent.com",
            "release-assets.githubusercontent.com", "objects.githubusercontent.com",
        } and not target.fragment, "unexpected transport host")
        HTTP_REQUESTS += 1
        response = subprocess.run(
            ["curl", "--disable", "--silent", "--show-error",
             "--proto", "=https", "--connect-timeout", "20", "--max-time", "180",
             "--max-filesize", str(cap), "--output", str(dest),
             "--write-out", "%{http_code}\\n%{redirect_url}", url],
            check=True, capture_output=True, text=True, timeout=200,
        ).stdout
        status, redirect = response.split("\n", 1)
        if status in {"301", "302", "303", "307", "308"}:
            require(bool(redirect), "missing redirect URL")
            url = redirect
            continue
        if status == "404" and allow_missing:
            return False
        require(status == "200", f"public transport HTTP {status}")
        require(0 < dest.stat().st_size <= cap, "empty or oversized transport response")
        return True
    raise ValueError("too many public transport redirects")


def verified_fetch(fetch, url, dest, spec):
    fetch(url, dest, spec["bytes"])
    require(hash_file(dest, spec["bytes"]) == spec, f"asset identity mismatch: {dest.name}")


def pinned_index(tag, commit, digest, work, fetch=public_fetch):
    validate_pin(tag, commit, digest)
    if fetch is public_fetch:
        require(public_tag_commit(tag, work) == commit, "snapshot tag target mismatch")
    else:
        # Explicit injected transports are used by offline fixtures and the
        # authenticated read-only historical acceptance fixture.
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
    require(isinstance(entries, dict) and any(set(entries) == set(names) | {MANIFEST}
            for _, names in SCHEMAS.values()), "invalid object inventory")
    for filename, spec in entries.items():
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", filename)
                and isinstance(spec, dict) and set(spec) == {"bytes", "sha256"}
                and type(spec["bytes"]) is int and 0 < spec["bytes"] <= MAX_BYTES
                and HASH.fullmatch(spec["sha256"]), "invalid index object")
    require(entries.get(MANIFEST, {}).get("sha256") == data["release_manifest_sha256"]
            and entries[MANIFEST]["bytes"] <= 16384,
            "index does not bind original manifest")
    return data


def restore(tag, commit, digest, output, fetch=public_fetch):
    """Verify all published assets before claiming a new output; no fallback."""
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
        # mkdir is an exclusive claim even if an empty destination raced us.
        output.mkdir(mode=0o700)
        try:
            for path in stage.iterdir():
                os.link(path, output / path.name)
        except OSError:
            shutil.rmtree(output)
            raise


def gh(*args):
    return subprocess.run(["gh", *args], check=True, text=True, capture_output=True, timeout=180).stdout


def require_writer():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO
            and os.environ.get("GITHUB_EVENT_NAME") in {"workflow_dispatch", "workflow_run"}
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and COMMIT.fullmatch(os.environ.get("GITHUB_SHA", ""))
            and os.environ.get("GITHUB_WORKFLOW_REF") ==
            f"{REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
            "CAS write requires trusted main workflow")


def service_release_exists():
    """Use the writer's existing GitHub token for metadata only, never public bytes."""
    result = subprocess.run(
        ["gh", "api", "--include", "--method", "GET", f"{API}/tags/{TAG}"],
        check=False, capture_output=True, text=True, timeout=180,
    )
    lines = result.stdout.splitlines()
    match = re.fullmatch(r"HTTP/\d(?:\.\d)? (\d{3})(?: [^\r\n]*)?", lines[0]) if lines else None
    require(match is not None, "missing service release HTTP status")
    status = match.group(1)
    if status == "404" and result.returncode == 1:
        return False
    require(status == "200" and result.returncode == 0,
            f"service release metadata HTTP {status}")
    return True


def inventory(create=False):
    if create:
        if not service_release_exists():
            gh("release", "create", TAG, "--repo", REPO, "--target", os.environ["GITHUB_SHA"],
               "--prerelease", "--latest=false", "--title", "Locked GeoIP inputs CAS",
               "--notes", "Historical replay only; not a live source or client release.")
    release = parse_json(gh("api", f"{API}/tags/{TAG}"))
    require(release.get("tag_name") == TAG and release.get("prerelease") is True
            and release.get("draft") is False and release.get("immutable") is False
            and type(release.get("id")) is int and release["id"] > 0, "unexpected service release identity")
    pages = parse_json(gh("api", "--paginate", "--slurp",
                          f"{API}/{release['id']}/assets?per_page=100"))
    require(isinstance(pages, list) and pages and all(isinstance(page, list) for page in pages),
            "invalid paginated inventory")
    assets = {}
    ids = set()
    for page in pages:
        for asset in page:
            name = asset["name"]
            require((OBJECT.fullmatch(name) or INDEX.fullmatch(name)) and name not in assets
                    and type(asset["id"]) is int and asset["id"] > 0 and asset["id"] not in ids
                    and type(asset["size"]) is int and 0 <= asset["size"] <= MAX_BYTES
                    and asset.get("state") in {"uploaded", "starter"}, "unexpected CAS inventory")
            ids.add(asset["id"])
            # Downloads change GitHub's download_count; it is not identity.
            # Keep only stable fields needed for race, integrity and age checks.
            assets[name] = {key: asset.get(key) for key in (
                "id", "size", "state", "digest", "created_at", "updated_at")}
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
            # An altered index must not hide references to approved objects.
            expected = pinned_index(data["snapshot_tag"], data["release_commit"],
                                    data["release_manifest_sha256"], work, fetch)
            require(data == expected, "stored index differs from pinned manifest; GC refused")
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
            updated = datetime.fromisoformat(asset["updated_at"].replace("Z", "+00:00"))
            require(created.tzinfo is not None and updated.tzinfo is not None
                    and created <= updated <= now, "invalid asset timestamp")
            if now - updated > ORPHAN_AGE:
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
    validate_pin(tag, commit, digest)
    automatic = os.environ.get("GITHUB_EVENT_NAME") == "workflow_run"
    require(automatic or (tag, commit, digest) in APPROVED_SEED_PINS,
            "snapshot is not approved for public CAS export")
    started = time.monotonic()
    request_start = HTTP_REQUESTS
    ref_start = GIT_REF_LOOKUPS
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        expected = pinned_index(tag, commit, digest, work, fetch)
        staged = work / "stage"
        staged.mkdir()
        pending = {}
        for filename, spec in expected["objects"].items():
            obj = object_name(spec)
            # Deduplicate CAS storage, never skip verification of original aliases.
            if obj in pending:
                require(pending[obj] == spec, "conflicting original asset identity")
                duplicate = work / "duplicate-asset"
                verified_fetch(fetch, f"{PUBLIC}/{tag}/{filename}", duplicate, spec)
                duplicate.unlink()
            else:
                verified_fetch(fetch, f"{PUBLIC}/{tag}/{filename}", staged / obj, spec)
                pending[obj] = spec
        if automatic:
            from v42_cas_auto_seed import authorize_export
            try:
                authorize_export(expected, staged)
            except Exception:
                raise ValueError("automatic public CAS export policy rejected snapshot") from None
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
        orphans = orphan_names(assets, refs, pending, datetime.now(timezone.utc))
        # Reject impossible quota before deleting anything.
        new = capacity({n: a for n, a in assets.items() if n not in orphans}, pending)
        for obj in orphans:
            require(inventory() == assets, "CAS inventory changed during cleanup")
            gh("api", "--method", "DELETE", f"{API}/assets/{assets[obj]['id']}")
            del assets[obj]
        # Objects first, canonical manifest last; no --clobber, no client refs.
        for obj in [n for n in pending if n != name] + [name]:
            require(inventory() == assets, "CAS inventory changed before upload")
            if obj not in new:
                continue
            gh("release", "upload", TAG, str(staged / obj), "--repo", REPO)
            current = inventory()
            require(set(current) == set(assets) | {obj}
                    and all(current[n] == a for n, a in assets.items())
                    and matches(current[obj], pending[obj]), "CAS inventory changed after upload")
            verified_fetch(fetch, f"{PUBLIC}/{TAG}/{obj}", work / ("uploaded-" + obj), pending[obj])
            assets = current
        restore(tag, commit, digest, work / "readback", fetch)
        total = sum(a["size"] for a in assets.values())
        print(f"CAS inventory: {len(assets)} assets, {total} bytes")
        print(f"CAS seed wall_seconds={time.monotonic() - started:.3f} "
              f"public_http_attempts={HTTP_REQUESTS - request_start} "
              f"public_git_ref_lookups={GIT_REF_LOOKUPS - ref_start} "
              f"original_bytes={sum(x['bytes'] for x in expected['objects'].values())} "
              f"unique_object_bytes={sum(x['bytes'] for n, x in pending.items() if n != name)}")
        if len(assets) * 5 >= MAX_ASSETS * 4 or total * 5 >= MAX_TOTAL * 4:
            print("::warning::CAS inventory at or above 80% capacity")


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
