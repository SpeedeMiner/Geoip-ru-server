#!/usr/bin/env python3
"""CAS bootstrap read-only acceptance: A first, C on feed drift. Never used in production."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import zipfile

import build_v41_overlay as overlay
import v42_locked_inputs_cas as cas
from verify_v41_snapshot_replay import load_manifest, restore_inputs, SCHEMAS, PROVENANCE
from v41_riswhois import verify_bundle
from v41_release_manifest import MANIFEST, RIS_INPUTS

BASE = "dee69a0469e23904ae86ab9b97e01afedf0f7aff"
TAG = "geoip-v41-snapshot-49154659300.1"
RELEASE = "f47d791395d93ccc331bdef0504c00ac508f50a5"
PIN = "e492388354e8f3888ec26ca225ef28354ac788fed50a3cf92df26ea193fa7699"
REPLAY_VARS = """V42_PIPELINE_MODE NORMALIZED_DIR RETENTION_TABLE
  V41_ADVISORY_DUPES AFRINIC_STATS APNIC_STATS ARIN_STATS ASN_MANIFEST ASN_STATS BLOCKED_BASELINE_INPUT
  BLOCKED_CHECKSUMS_INPUT BLOCKED_COMMUNITY_INPUT BLOCKED_IPRESOLVE_INPUT
  BLOCKED_IPRESOLVE_ONLY_INPUT BLOCKED_IPSUM_INPUT BLOCKED_IP_EXACT_INPUT
  BLOCKED_IP_INPUT BLOCKED_IP_RAW_INPUT BLOCKED_IP_SHA_FILE BLOCKED_REFILTER_INPUT
  BLOCKED_REVIEW_INPUT BLOCKED_STATS_INPUT BLOCKED_SUBNET_INPUT BY_KZ_ASN_REGISTRY
  CATEGORY_AUDIT CATEGORY_FILE COMPANY_ASN_MANIFEST COMPANY_ASN_POLICY
  COMPANY_ASN_PREFIXES COMPANY_ASN_REGISTRY CORE_COMPANY_PREFIXES DAVOYAN_INPUT
  DIGNE_INPUT ESCAPINGWORM_OPERATOR_INPUT GLOBAL_BGP_PREFIX_INPUT GOLUKON_INPUT
  GRIMBIRD_INPUT HXEHEX_INPUT HXEHEX_IP_INPUT HYDRA_INPUT IANA_PRIVATE_PREFIX_INPUT
  IANA_REACHABLE_PREFIX_INPUT IANA_V4_CSV IANA_V6_CSV INPUT_PROVENANCE
  INPUT_PROVENANCE_SHA IPVERSE_BGP_ARCHIVE KIRILL_INPUT KY_SERVICES_INPUT
  KY_STANDARD_V4_INPUT KY_STANDARD_V6_INPUT LACNIC_STATS LOYALSOLDIER_BY_INPUT
  LOYALSOLDIER_PRIVATE_INPUT LOYALSOLDIER_RU_INPUT OFFLINE_RIS OFFLINE_TOOLS OUTPUT_FILE
  OUTPUT_SHA_FILE PROVENANCE_FILE QUALITY_REPORT REGIONAL_ORIGIN_PREFIXES RIPENCC_STATS
  RIR_PREFIX_INPUT RIR_RUKZBY_PREFIX_INPUT RIR_RUKZBY_STATS RIR_STATS RU_ASN_REGISTRY
  RU_PREFIX_INPUT SHARED_INFRASTRUCTURE_PREFIXES SOURCE_COUNTS SOURCE_FILE
  TELEGRAM_OFFICIAL_INPUT V2FLY_INPUT V38_PINNED_IPRESOLVE_INPUT V38_PINNED_IP_INPUT
  V38_PINNED_SUBNET_INPUT V41_BLOCKED_FILE V41_BLOCKED_PROVENANCE V41_BLOCKED_SHA
  V41_MANIFEST V41_METRICS V41_OUTPUT_FILE V41_PREFIX_PROVENANCE V41_QUALITY_REPORT
  V41_REVIEW_AS_OF W1ZARDZ_INPUT
  PATH""".split()
CAP = 512 * 1024**2


def run(*args, cwd=None, env=None):
    subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=True, timeout=2400)


def api(path):
    return json.loads(cas.gh("api", path))


def candidate_artifact(head, work, branch):
    cas.require(bool(branch), "missing PR head branch")
    # The build runs independently of this workflow; don't accept a stale
    # candidate or compare different live inputs as though they were frozen.
    # Full Build serializes PR runs; queue time is not a replay failure.
    deadline = time.monotonic() + 7200
    reported = None
    while time.monotonic() < deadline:
        runs = api(f"repos/{cas.REPO}/actions/workflows/geoip-v41.yml/runs?event=pull_request&head_sha={head}&per_page=100")
        matches = [r for r in runs["workflow_runs"] if r["head_sha"] == head
                   and r["event"] == "pull_request" and r["head_branch"] == branch]
        if matches:
            current = max(matches, key=lambda r: (r["id"], r["run_attempt"]))
            status = (current["id"], current["status"])
            if status != reported:
                print(f"CAS_WAIT_FULL_BUILD run={status[0]} status={status[1]}", flush=True)
                reported = status
            if current["status"] == "completed":
                cas.require(current["conclusion"] == "success", "exact HEAD Full Build failed")
                result = api(f"repos/{cas.REPO}/actions/runs/{current['id']}/artifacts?per_page=100")
                artifacts = [a for a in result["artifacts"] if a["name"] == "geoip-direct-rukzby-v41-candidate"
                             and not a["expired"]]
                cas.require(len(artifacts) == 1, "missing or ambiguous live candidate")
                asset = artifacts[0]
                digest = asset.get("digest", "")
                cas.require(digest.startswith("sha256:") and cas.HASH.fullmatch(digest[7:])
                            and 0 < asset["size_in_bytes"] <= CAP, "invalid candidate artifact identity")
                path = work / "candidate.zip"
                # Binary artifact is streamed to disk, not emitted to the log.
                with path.open("xb") as stream:
                    subprocess.run(["gh", "api", f"repos/{cas.REPO}/actions/artifacts/{asset['id']}/zip"],
                                   stdout=stream, check=True, timeout=240)
                cas.require(cas.hash_file(path, CAP) == {
                    "bytes": asset["size_in_bytes"], "sha256": digest[7:]}, "candidate ZIP identity mismatch")
                print(f"CAS_ACCEPTANCE_LIVE run={current['id']} artifact={asset['id']} sha256={digest[7:]}", flush=True)
                return path
        elif reported != (None, "not_found"):
            print("CAS_WAIT_FULL_BUILD: no matching exact HEAD/branch run yet", flush=True)
            reported = (None, "not_found")
        time.sleep(30)
    raise ValueError("exact HEAD Full Build did not complete before acceptance deadline")


def extract_candidate(path, output):
    output.mkdir()
    with zipfile.ZipFile(path) as archive:
        entries = {}
        for item in archive.infolist():
            cas.require(item.filename not in entries, "duplicate candidate ZIP member")
            entries[item.filename] = item
        allowed = {MANIFEST} | set().union(*(set(names) for _, names in SCHEMAS.values()))
        cas.require(MANIFEST in entries, "candidate has no manifest")
        for name in sorted(allowed & entries.keys()):
            item = entries[name]
            cap = 16384 if name == MANIFEST else cas.MAX_BYTES
            cas.require(0 < item.file_size <= cap and not item.is_dir(), "invalid candidate member size")
            with archive.open(item) as src, (output / name).open("xb") as dst:
                remaining = cap
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    remaining -= len(chunk)
                    cas.require(remaining >= 0, "candidate member exceeds bound")
                    dst.write(chunk)
    digest = cas.hash_file(output / MANIFEST, 16384)["sha256"]
    manifest = load_manifest(output / MANIFEST, digest)
    for name, spec in manifest["assets"].items():
        cas.require(cas.hash_file(output / name, spec["bytes"]) == spec, "candidate asset identity mismatch")
    return digest, manifest


def historical_fixture(work):
    # Authenticated READ-ONLY GitHub API is used to acquire the fixture.
    # The independent pin remains authoritative. This is not a service
    # fallback or a public no-token readback.
    started = time.monotonic()
    pin_dir = work / "pin"
    pin_dir.mkdir()
    requests = 0
    ref_url = f"https://api.github.com/repos/{cas.REPO}/git/ref/tags/{TAG}"
    manifest_url = f"{cas.RAW}/{RELEASE}/{MANIFEST}"
    pinned = {}

    def read_api(endpoint, dest, cap, accept=None):
        nonlocal requests
        requests += 1
        args = ["gh", "api", endpoint]
        if accept:
            args.extend(["-H", f"Accept: {accept}"])
        with dest.open("wb") as stream:
            subprocess.run(args, stdout=stream, check=True, timeout=240)
        cas.require(0 < dest.stat().st_size <= cap, "fixture API response exceeds bound")

    def pin_fetch(url, dest, cap):
        if url not in pinned:
            if url == ref_url:
                read_api(f"repos/{cas.REPO}/git/ref/tags/{TAG}", dest, cap)
            elif url == manifest_url:
                read_api(f"repos/{cas.REPO}/contents/{MANIFEST}?ref={RELEASE}", dest, cap,
                         "application/vnd.github.raw+json")
            else:
                raise ValueError("unexpected fixture pin URL")
            pinned[url] = dest.read_bytes()
        else:
            cas.require(len(pinned[url]) <= cap, "fixture pin exceeds bound")
            dest.write_bytes(pinned[url])

    index = cas.pinned_index(TAG, RELEASE, PIN, pin_dir, pin_fetch)
    release_path = work / "release.json"
    read_api(f"repos/{cas.REPO}/releases/tags/{TAG}", release_path, 1024 * 1024)
    release = cas.parse_json(release_path.read_bytes())
    cas.require(release["tag_name"] == TAG and release["draft"] is False, "wrong fixture release")
    assets = {a["name"]: a for a in release["assets"]}
    cas.require(len(assets) == len(release["assets"]), "duplicate fixture release assets")
    objects = work / "objects"
    objects.mkdir()
    total = 0
    for name, spec in index["objects"].items():
        asset = assets[name]
        cas.require(type(asset["id"]) is int and asset["id"] > 0 and cas.matches(asset, spec),
                    "fixture release asset metadata differs from pin")
        dest = objects / cas.object_name(spec)
        target = work / "duplicate-asset" if dest.exists() else dest
        read_api(f"repos/{cas.REPO}/releases/assets/{asset['id']}", target, spec["bytes"],
                 "application/octet-stream")
        cas.require(cas.hash_file(target, spec["bytes"]) == spec, "fixture release asset bytes differ from pin")
        if target != dest:
            target.unlink()
        else:
            total += spec["bytes"]
    (objects / cas.index_name(RELEASE, PIN)).write_bytes(cas.canonical(index))

    def fetch(url, dest, cap):
        prefix = f"{cas.PUBLIC}/{cas.TAG}/"
        if url.startswith(prefix):
            name = url.removeprefix(prefix)
            cas.require(cas.OBJECT.fullmatch(name) or cas.INDEX.fullmatch(name), "unexpected fixture object")
            source = objects / name
            cas.require(0 < source.stat().st_size <= cap, "fixture object exceeds bound")
            shutil.copyfile(source, dest)
        else:
            cas.require(url in pinned, "fixture attempted upstream fallback")
            pin_fetch(url, dest, cap)

    restored = work / "production"
    cas.restore(TAG, RELEASE, PIN, restored, fetch)
    print(f"CAS_LOCAL_FIXTURE: PASS assets={len(index['objects'])} unique={len(list(objects.iterdir())) - 1} "
          f"unique_bytes={total} original_bytes={sum(x['bytes'] for x in index['objects'].values())} "
          f"read_api_calls={requests} wall_seconds={time.monotonic() - started:.3f} "
          f"manifest={PIN}", flush=True)
    return restored


def raw_feeds(root):
    result = {p.name: cas.hash_file(p, CAP) for p in root.iterdir()
              if p.name not in {PROVENANCE, RIS_INPUTS}}
    ris = root / "ris"
    metadata = verify_bundle(root / RIS_INPUTS, ris)
    complete = True
    for family in (4, 6):
        name = f"riswhoisdump.IPv{family}.gz"
        status = metadata["sources"][str(family)]["status"]
        result[f"{name}:status"] = status
        if status != "available":
            complete = False
            continue
        result[name] = cas.hash_file(ris / name, CAP)
        digest = hashlib.sha256()
        size = 0
        with gzip.open(ris / name, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                size += len(chunk)
                cas.require(size <= 2 * 1024**3, "RIS decompressed bound exceeded")
                digest.update(chunk)
        cas.require(size > 0, "empty decompressed RIS input")
        result[f"{name}:unpacked"] = {"bytes": size, "sha256": digest.hexdigest()}
    return result, complete


def delta(before, after):
    old = overlay.parse_geoip_dat(before / "geoip_RU.dat")
    new = overlay.parse_geoip_dat(after / "geoip_RU.dat")
    for category in ("RU", "PRIVATE"):
        for family in (4, 6):
            a = overlay.intervals(old[category], family)
            b = overlay.intervals(new[category], family)
            added = sum(hi - lo + 1 for lo, hi in overlay.subtract(b, a))
            removed = sum(hi - lo + 1 for lo, hi in overlay.subtract(a, b))
            print(f"CAS_DELTA {category} IPv{family} added={added} removed={removed}", flush=True)
            cas.require(added == removed == 0, "nonzero coverage delta")


def replay(source, catalog, production, work, side):
    root = work / f"replay-{side}"
    scripts = source / ".github/scripts"
    manifest = production / MANIFEST
    verifier = scripts / "verify_v41_snapshot_replay.py"
    run(sys.executable, verifier, "--manifest", manifest, "--manifest-sha256", PIN,
        "restore-inputs", "--inputs", production, "--source-repo", catalog, "--output", root)
    shutil.copytree(source / ".github", root / ".github")
    verify_bundle(root / RIS_INPUTS, root / "ris")
    tools = work / f"tools-{side}"
    tools.mkdir()
    for name in ("sing-box", "mihomo"):
        shutil.copy2(work.parent / "cas-compilers" / name, tools / name)
    run("go", "build", "-mod=readonly", "-buildvcs=false", "-o",
        tools / "geoip-direct-ru-by-kz-v37-builder", ".", cwd=scripts / "geoip-v37-builder",
        env={**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off"})
    policy = production / os.environ["V41_MANIFEST"]
    date = json.loads(policy.read_bytes())["review_as_of"]
    cas.require(date == "2026-12-13", "unexpected frozen review_as_of")
    run(sys.executable, root / ".github/scripts/v42_hold.py", "--repository", cas.REPO,
        "--replay-policy-manifest", policy, "--output", root / "hold", cwd=root)
    env = {key: os.environ[key] for key in REPLAY_VARS if key not in {"OFFLINE_RIS", "OFFLINE_TOOLS", "V41_REVIEW_AS_OF"}}
    env.update(OFFLINE_RIS=str(root / "ris"), OFFLINE_TOOLS=str(tools), V41_REVIEW_AS_OF=date)
    if (root / "hold/context.json").is_file():
        env["V42_HOLD_INPUTS"] = str(root / "hold")
    env_file = work / f"env-{side}"
    env_file.write_bytes(b"".join(f"{k}={v}".encode() + b"\0" for k, v in env.items()))
    run("sudo", "unshare", "--net", "--", "setpriv", f"--reuid={os.getuid()}", f"--regid={os.getgid()}",
        "--init-groups", "--no-new-privs", "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "/bin/bash",
        ".github/scripts/replay_v41_offline.sh", env_file, str(os.getuid()), os.readlink("/proc/self/ns/net"), cwd=root)
    run(sys.executable, verifier, "--manifest", manifest, "--manifest-sha256", PIN, "compare-client", "--replay", root)
    # Existing compiler scripts enforce cross-format parity. Check hard masks
    # and HOLD again using the independently replayed output.
    run(sys.executable, "-c", """
import json, os
from pathlib import Path
import build_v41_overlay as b
from v41_corporate_priority import read_mandatory
from validate_v41_telegram import read_telegram_feed
from v42_hold import verify_hold
p = lambda name: Path(os.environ[name])
dat = b.parse_geoip_dat(p("V41_OUTPUT_FILE"))
hard = read_mandatory(p("BLOCKED_IP_EXACT_INPUT"), read_telegram_feed(p("TELEGRAM_OFFICIAL_INPUT")))
verify_hold(p("RETENTION_TABLE"), json.loads(p("V41_MANIFEST").read_bytes()), reduced=True)
for family in (4, 6):
    for mask in (dat["PRIVATE"], hard, b.parse_blocked_base(p("V41_BLOCKED_FILE"))):
        if b.intersect(b.intervals(dat["RU"], family), b.intervals(mask, family)):
            raise ValueError("RU intersects mandatory exclusion")
print("CAS_REPLAY_INVARIANTS: PASS RU_PRIVATE=0 RU_HARD=0 HOLD_verified")
""", cwd=root, env={**env, "PYTHONPATH": str(root / ".github/scripts")})
    print(f"CAS_REPLAY {side}: PASS", flush=True)
    return root


def main():
    global BASE, TAG, RELEASE, PIN
    # The earlier bootstrap pin remains unchanged for historical audit users.
    # Auto-seed acceptance uses a separately pinned successful production snapshot.
    if os.environ["GITHUB_HEAD_REF"] == "feat/v42-cas-auto-seed":
        BASE = "120aea749fde7bc868fea485f479c70667145c5c"
        TAG = "geoip-v41-snapshot-49164480883.1"
        RELEASE = "8245b4fe9dc145b0286de5686702f9dd825edae7"
        PIN = "d1b487daf1c26203a8b58e2d6625ba5b77798924754579f163bb67531d4378a8"
    workspace = Path(os.environ["GITHUB_WORKSPACE"])
    work = Path(os.environ["RUNNER_TEMP"]) / "cas-acceptance"
    work.mkdir()
    head = os.environ["PR_HEAD"]
    pr_base = os.environ["PR_BASE"]
    cas.require(cas.COMMIT.fullmatch(pr_base) and cas.COMMIT.fullmatch(head), "invalid PR identity")
    if os.environ["GITHUB_HEAD_REF"] != "feat/v42-cas-auto-seed":
        cas.require(pr_base == BASE, "control snapshot no longer matches main")
    for folder, expected in (("base", pr_base), ("head", head), ("merge", os.environ["GITHUB_SHA"])):
        actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(workspace / folder),
                                          "rev-parse", "HEAD"], text=True).strip()
        cas.require(actual == expected, "checkout commit mismatch")
    # Exercise the actual public path and authenticated service metadata GET
    # before expensive A/C. No service creation or publication in PR CI.
    for tag, commit, digest in sorted(cas.APPROVED_SEED_PINS):
        probe = work / "public-pin"
        probe.mkdir(exist_ok=True)
        cas.pinned_index(tag, commit, digest, probe)
        print("CAS_PUBLIC_PIN_TRANSPORT: PASS", flush=True)
    exists = cas.service_release_exists()
    print(f"CAS_SERVICE_METADATA_READ: PASS exists={exists}", flush=True)
    production = historical_fixture(work)
    prod_manifest = load_manifest(production / MANIFEST, PIN)
    cas.require(prod_manifest["source_commit"] == BASE, "snapshot source differs from independent pin")
    live = work / "live"
    live_pin, live_manifest = extract_candidate(candidate_artifact(head, work, os.environ["GITHUB_HEAD_REF"]), live)
    os.environ.pop("GH_TOKEN", None)
    os.environ.pop("GITHUB_TOKEN", None)
    cas.require(live_manifest["source_commit"] in {head, os.environ["GITHUB_SHA"]}, "wrong candidate source")
    live_catalog = workspace / ("head" if live_manifest["source_commit"] == head else "merge")
    old_raw, new_raw = work / "raw-production", work / "raw-live"
    restore_inputs(prod_manifest, production, workspace / "base", old_raw)
    restore_inputs(live_manifest, live, live_catalog, new_raw)
    a, complete_a = raw_feeds(old_raw)
    b, complete_b = raw_feeds(new_raw)
    differences = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
    print(f"CAS_METHOD_A feeds={len(a)} candidate_feeds={len(b)} differences={len(differences)} "
          f"complete={complete_a and complete_b} candidate_manifest={live_pin}", flush=True)
    if not differences and complete_a and complete_b and pr_base == BASE:
        delta(production, live)
        print("CAS_METHOD_A: PASS", flush=True)
        return
    print("CAS_METHOD_A: DRIFT_OR_INCOMPLETE_OR_BASE_ADVANCED; use C, no live-to-live delta", flush=True)
    base = replay(workspace / "base", workspace / "base", production, work, "BASE")
    candidate = replay(workspace / "head", workspace / "base", production, work, "HEAD")
    delta(base, candidate)
    for name in ("geoip_RU.dat", "geoip_RU.srs", "geoip_RU.mrs", "geoip_PRIVATE.srs"):
        cas.require(cas.hash_file(base / name, CAP) == cas.hash_file(candidate / name, CAP),
                    f"frozen client bytes differ: {name}")
    print("CAS_METHOD_C: PASS 4/4 client binaries identical", flush=True)


if __name__ == "__main__":
    main()
