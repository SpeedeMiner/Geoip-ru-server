#!/usr/bin/env python3
"""Resolve a completed production publication; authorize only the known public Core export."""
import csv
import json
import os
from pathlib import Path
import re

from bundle_v41_registry_inputs import BLOCK_MEMBERS, HEADER, MEMBERS, verify
from v41_release_manifest import MANIFEST, RIS_INPUTS, RIS_SCHEMA
from v41_riswhois import verify_bundle
from v42_cas_bootstrap_audit import EXPECTED_PROVENANCE
import v42_locked_inputs_cas as cas
from verify_v41_ipverse_archive import validate_ipverse, verify_archive
from verify_v41_snapshot_replay import IPVERSE, PROVENANCE, load_manifest

WORKFLOW = ".github/workflows/geoip-v41.yml"
COMPLETE_STEP = "Mark publication generation VERIFIED and clear pending ref"
STAGE_STEP = "Stage the versioned snapshot tag"
ID = re.compile(r"[1-9][0-9]{0,19}")
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z "
# This is an explicit proposed public-export policy, not permission inferred
# from public visibility. Only the reviewed source paths may roll versions.
ROLLING_RELEASE = {"hydra-geoip.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"}
ROLLING_COMMIT = {"loyalsoldier-by.dat", "loyalsoldier-private.dat",
                  "loyalsoldier-ru.dat", "w1zardz-ru-ipv4.txt"}


def positive_id(value):
    cas.require(type(value) is int and ID.fullmatch(str(value)), "invalid Actions identity")
    return value


def api(path):
    return json.loads(cas.gh("api", f"repos/{cas.REPO}/{path}"))


def publication_pin(log):
    candidate = re.compile(STAMP + r"PUBLICATION_GENERATION: CANDIDATE_VERIFIED (\S+) (\S+) (\S+)")
    complete = re.compile(STAMP + r"PUBLICATION_GENERATION: VERIFIED (\S+) (\S+)")
    staged = [(i, m.groups()) for i, line in enumerate(log.splitlines())
              if (m := candidate.fullmatch(line))]
    finished = [(i, m.groups()) for i, line in enumerate(log.splitlines())
                if (m := complete.fullmatch(line))]
    cas.require(len(staged) == len(finished) == 1, "missing or ambiguous publication markers")
    index, pin = staged[0]
    end, target = finished[0]
    cas.validate_pin(*pin)
    cas.require(index < end and pin[:2] == target, "publication marker identity mismatch")
    return pin


def eligible_run(run):
    return (run.get("path") in {WORKFLOW, WORKFLOW + "@refs/heads/main"}
            and run.get("head_branch") == "main"
            and run.get("head_repository", {}).get("full_name") == cas.REPO
            and run.get("repository", {}).get("full_name") == cas.REPO
            and run.get("event") in {"push", "schedule", "workflow_dispatch"}
            and run.get("status") == "completed" and run.get("conclusion") == "success")


def resolve(run):
    cas.require(eligible_run(run), "untrusted or incomplete production run")
    run_id, attempt = positive_id(run["id"]), positive_id(run["run_attempt"])
    base = f"actions/runs/{run_id}/attempts/{attempt}"
    actual = api(base)
    cas.require(eligible_run(actual) and actual.get("id") == run_id
                and actual.get("run_attempt") == attempt
                and actual.get("head_sha") == run.get("head_sha"), "production attempt changed")
    jobs = api(base + "/jobs?per_page=100")
    cas.require(jobs["total_count"] == len(jobs["jobs"]), "incomplete production job inventory")
    publish = [job for job in jobs["jobs"] if job["name"] == "publish"]
    cas.require(len(publish) == 1, "missing or ambiguous publication job")
    job = publish[0]
    if job["conclusion"] == "skipped":
        return None
    cas.require(job["status"] == "completed" and job["conclusion"] == "success",
                "publication did not succeed")
    for step_name in (STAGE_STEP, COMPLETE_STEP):
        steps = [step for step in job["steps"] if step["name"] == step_name]
        cas.require(len(steps) == 1 and steps[0]["conclusion"] == "success",
                    "publication verification step did not succeed")
    log = cas.gh("api", f"repos/{cas.REPO}/actions/jobs/{positive_id(job['id'])}/logs")
    tag, commit, digest = publication_pin(log)
    metadata = api(f"commits/{commit}")
    trailers = [line for line in metadata["commit"]["message"].splitlines()
                if line.startswith("V41-Manifest-SHA256:")]
    cas.require(metadata["sha"] == commit and trailers == [f"V41-Manifest-SHA256: {digest}"],
                "release commit manifest digest mismatch")
    # Do not resolve from latest/release. Resumed publication may belong to
    # another original build run; pinned_index independently checks that tag.
    return tag, commit, digest


def allowed_url(name, url, expected):
    pattern = re.escape(expected)
    if name in ROLLING_RELEASE:
        pattern = re.sub(r"/[0-9]{12}/", r"/[0-9]{12}/", pattern)
    elif name in ROLLING_COMMIT:
        pattern = re.sub(r"/[0-9a-f]{40}/", r"/[0-9a-f]{40}/", pattern)
    return re.fullmatch(pattern, url) is not None


def check_export_provenance(path):
    seen = set()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        cas.require(reader.fieldnames == HEADER, "unsupported public export provenance schema")
        for row in reader:
            cas.require(None not in row and all(value is not None for value in row.values()),
                        "malformed public export provenance")
            name = row["LOCAL_FILE"]
            cas.require(name in EXPECTED_PROVENANCE and name not in seen, "unknown public export source")
            label, url = EXPECTED_PROVENANCE[name]
            cas.require(row["SOURCE"] == label and allowed_url(name, row["FETCH_URL"], url)
                        and row["STATUS"] == "downloaded" and cas.HASH.fullmatch(row["SHA256"])
                        and re.fullmatch(r"[1-9][0-9]{0,11}", row["BYTES"]),
                        "unapproved public export source or unavailable input")
            seen.add(name)
    cas.require(seen == set(EXPECTED_PROVENANCE), "incomplete public export inventory")


def authorize_export(index, staged):
    """Validate verified original bytes before the first CAS inventory/write call."""
    def asset(name):
        return staged / cas.object_name(index["objects"][name])

    manifest = load_manifest(asset(MANIFEST), index["release_manifest_sha256"])
    cas.require(manifest["schema"] == RIS_SCHEMA, "unapproved automatic export schema")
    provenance = asset(PROVENANCE)
    check_export_provenance(provenance)
    upstream = tuple(sorted(set(EXPECTED_PROVENANCE) - set(MEMBERS) - set(BLOCK_MEMBERS)
                            - {IPVERSE, "telegram-official-cidrs.txt"})) + ("telegram-official-cidrs.txt",)
    verify_archive(provenance, asset(IPVERSE))
    validate_ipverse(asset(IPVERSE))
    verify(provenance, asset("v41-registry-inputs.tar.gz"), members=MEMBERS)
    verify(provenance, asset("v41-upstream-inputs.tar.gz"), members=upstream)
    verify(provenance, asset("v41-block-inputs.tar.gz"), members=BLOCK_MEMBERS)
    verify_bundle(asset(RIS_INPUTS))


def main():
    try:
        if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
            pin = tuple(os.environ[key] for key in ("SNAPSHOT_TAG", "RELEASE_COMMIT", "MANIFEST_SHA256"))
            cas.validate_pin(*pin)
        else:
            cas.require(os.environ["GITHUB_EVENT_NAME"] == "workflow_run", "unexpected CAS trigger")
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
            pin = resolve(event["workflow_run"])
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            if pin is None:
                print("eligible=false", file=stream)
                print("CAS: SKIP (no publication)")
                return
            print("eligible=true", file=stream)
            for key, value in zip(("snapshot_tag", "release_commit", "manifest_sha256"), pin):
                print(f"{key}={value}", file=stream)
        print("CAS publication pin: VERIFIED")
    except Exception:
        # API logs and input metadata may contain arbitrary text: never echo it.
        raise SystemExit("CAS publication resolution: BLOCKED") from None


if __name__ == "__main__":
    main()
