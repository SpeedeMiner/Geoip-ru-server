#!/usr/bin/env python3
"""Resolve a completed production publication; archive only its verified public snapshot."""
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from bundle_v41_registry_inputs import BLOCK_MEMBERS, HEADER, MEMBERS, selected_members, verify
from v41_release_manifest import MANIFEST, RIS_INPUTS, RIS_SCHEMA
from v41_riswhois import verify_bundle
import v42_locked_inputs_cas as cas
from verify_v41_ipverse_archive import validate_ipverse, verify_archive
from verify_v41_snapshot_replay import CATALOG, IPVERSE, PROVENANCE, catalog_members, load_manifest

WORKFLOW = ".github/workflows/geoip-v41.yml"
COMPLETE_STEP = "Mark publication generation VERIFIED and clear pending ref"
STAGE_STEP = "Stage the versioned snapshot tag"
ID = re.compile(r"[1-9][0-9]{0,19}")
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z "



class ResolutionFailure(ValueError):
    """A safe diagnostic containing only static resolver labels."""


class IncompletePublicationLog(ResolutionFailure):
    """Actions may expose the completed job before its log is available."""


def require(condition, reason):
    if not condition:
        raise ResolutionFailure(reason)


def positive_id(value):
    require(type(value) is int and ID.fullmatch(str(value)), "invalid Actions identity")
    return value


class JobLogRedirect(HTTPRedirectHandler):
    """Follow GitHub's short-lived log download URL without API credentials."""

    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        require(target.scheme == "https" and target.hostname
                and target.username is None and target.password is None
                and target.port in (None, 443), "unsafe publication log redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_job_log(path):
    # The Actions job log endpoint returns a redirect to a signed download.
    # Do not use gh's JSON API transport here, or forward the API token.
    require(re.fullmatch(r"actions/jobs/[1-9][0-9]{0,19}/logs", path),
            "invalid publication job log path")
    request = Request(f"https://api.github.com/repos/{cas.REPO}/{path}", headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "GeoIP-CAS",
    })
    request.add_unredirected_header("Authorization", f"Bearer {os.environ['GH_TOKEN']}")
    limit = 32 * 1024**2
    with build_opener(JobLogRedirect()).open(request, timeout=30) as response:
        require(response.status == 200, "unexpected publication log response")
        raw = response.read(limit + 1)
    require(len(raw) <= limit, "oversized publication job log")
    return raw.decode("utf-8")


def read_evidence(path, decode, stage, fetch=None):
    # Completed attempts and their logs are not necessarily readable at once.
    # Retry transport/availability failures, never contradictory evidence.
    for poll in range(4):
        try:
            raw = fetch(path) if fetch is not None else cas.gh("api", f"repos/{cas.REPO}/{path}")
            return decode(raw)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, URLError, TimeoutError,
                UnicodeError, json.JSONDecodeError, IncompletePublicationLog) as exc:
            reason = type(exc).__name__
            if isinstance(exc, HTTPError):
                reason += f" HTTP {exc.code}"
            elif isinstance(exc, subprocess.CalledProcessError):
                # gh includes HTTP status in stderr. Retain only that code.
                status = re.search(r"\bHTTP ([45][0-9]{2})\b", exc.stderr or "")
                if status:
                    reason += f" HTTP {status[1]}"
            if poll == 3:
                raise ResolutionFailure(f"{stage}: {reason} after 4 reads") from None
            print(f"CAS evidence not ready: {stage} ({reason}); retry {poll + 1}/3")
            time.sleep(10)


def api(path):
    stage = ("release commit metadata" if path.startswith("commits/")
             else "production job inventory" if "/jobs?" in path
             else "production attempt metadata")
    return read_evidence(path, json.loads, stage)


def publication_pin(log):
    candidate = re.compile(STAMP + r"PUBLICATION_GENERATION: CANDIDATE_VERIFIED (\S+) (\S+) (\S+)")
    complete = re.compile(STAMP + r"PUBLICATION_GENERATION: VERIFIED (\S+) (\S+)")
    staged = [(i, m.groups()) for i, line in enumerate(log.splitlines())
              if (m := candidate.fullmatch(line))]
    finished = [(i, m.groups()) for i, line in enumerate(log.splitlines())
                if (m := complete.fullmatch(line))]
    require(len(staged) <= 1 and len(finished) <= 1, "ambiguous publication markers")
    if not staged or not finished:
        raise IncompletePublicationLog("missing publication markers")
    index, pin = staged[0]
    end, target = finished[0]
    try:
        cas.validate_pin(*pin)
    except ValueError:
        raise ResolutionFailure("invalid publication marker pin") from None
    require(index < end and pin[:2] == target, "publication marker identity mismatch")
    return pin


def eligible_run(run):
    return (run.get("path") in {WORKFLOW, WORKFLOW + "@refs/heads/main"}
            and run.get("head_branch") == "main"
            and run.get("head_repository", {}).get("full_name") == cas.REPO
            and run.get("repository", {}).get("full_name") == cas.REPO
            and run.get("event") in {"push", "schedule", "workflow_dispatch"}
            and run.get("status") == "completed" and run.get("conclusion") == "success")


def resolve(run):
    require(eligible_run(run), "untrusted or incomplete production run")
    run_id, attempt = positive_id(run["id"]), positive_id(run["run_attempt"])
    base = f"actions/runs/{run_id}/attempts/{attempt}"
    actual = api(base)
    require(eligible_run(actual) and actual.get("id") == run_id
                and actual.get("run_attempt") == attempt
                and actual.get("head_sha") == run.get("head_sha"), "production attempt changed")
    jobs = api(base + "/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]), "incomplete production job inventory")
    publish = [job for job in jobs["jobs"] if job["name"] == "publish"]
    require(len(publish) == 1, "missing or ambiguous publication job")
    job = publish[0]
    if job["conclusion"] == "skipped":
        return None
    require(job["status"] == "completed" and job["conclusion"] == "success",
                "publication did not succeed")
    for step_name in (STAGE_STEP, COMPLETE_STEP):
        steps = [step for step in job["steps"] if step["name"] == step_name]
        require(len(steps) == 1 and steps[0]["conclusion"] == "success",
                    "publication verification step did not succeed")
    tag, commit, digest = read_evidence(
        f"actions/jobs/{positive_id(job['id'])}/logs", publication_pin, "publication job log",
        fetch=download_job_log,
    )
    metadata = api(f"commits/{commit}")
    trailers = [line for line in metadata["commit"]["message"].splitlines()
                if line.startswith("V41-Manifest-SHA256:")]
    require(metadata["sha"] == commit and trailers == [f"V41-Manifest-SHA256: {digest}"],
                "release commit manifest digest mismatch")
    # Do not resolve from latest/release. Resumed publication may belong to
    # another original build run; pinned_index independently checks that tag.
    return tag, commit, digest


def resolve_dispatch(run_id, attempt, pin):
    if not run_id and not attempt:
        cas.validate_pin(*pin)
        return pin
    require(ID.fullmatch(run_id) and ID.fullmatch(attempt) and not any(pin),
                "exact production run and attempt required without manual pins")
    # Dispatch happens in the final production job, before Actions marks the
    # originating workflow complete. Never substitute the latest attempt.
    path = f"actions/runs/{run_id}/attempts/{attempt}"
    for poll in range(13):
        run = api(path)
        require(run.get("id") == int(run_id) and run.get("run_attempt") == int(attempt),
                    "production attempt changed")
        if run.get("status") == "completed":
            return resolve(run)
        if poll < 12:
            time.sleep(10)
    raise ResolutionFailure("production attempt did not complete before CAS resolution timeout")


def check_export_provenance(path, member_groups):
    """Check the snapshot's own inventory, not a second CAS source allowlist."""
    names = (IPVERSE, *(name for group in member_groups for name in group))
    expected = set(names)
    cas.require(len(expected) == len(names), "colliding public snapshot members")
    seen = set()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        cas.require(reader.fieldnames == HEADER, "unsupported public export provenance schema")
        for row in reader:
            cas.require(None not in row and all(value is not None for value in row.values()),
                        "malformed public export provenance")
            name = row["LOCAL_FILE"]
            cas.require(name in expected and name not in seen, "unexpected or duplicate snapshot member")
            seen.add(name)
    cas.require(seen == expected, "incomplete public snapshot inventory")


def authorize_export(index, staged, fetch=cas.public_fetch):
    """Validate only assets already published in the exact verified public snapshot."""
    def asset(name):
        return staged / cas.object_name(index["objects"][name])

    manifest = load_manifest(asset(MANIFEST), index["release_manifest_sha256"])
    # The owner authorizes future public production sources. Use the source
    # catalog of the original build, including when publication was resumed.
    # Never fetch inputs from provenance URLs or collect Discovery data.
    catalog = staged / "source-catalog.json"
    fetch(f"{cas.RAW}/{manifest['source_commit']}/{CATALOG}", catalog, 65536)
    upstream = catalog_members(catalog.read_bytes())
    provenance = asset(PROVENANCE)
    groups = tuple(selected_members(provenance, members) for members in (MEMBERS, upstream, BLOCK_MEMBERS))
    check_export_provenance(provenance, groups)
    verify_archive(provenance, asset(IPVERSE))
    validate_ipverse(asset(IPVERSE))
    verify(provenance, asset("v41-registry-inputs.tar.gz"), members=groups[0])
    verify(provenance, asset("v41-upstream-inputs.tar.gz"), members=groups[1])
    verify(provenance, asset("v41-block-inputs.tar.gz"), members=groups[2])
    if manifest["schema"] == RIS_SCHEMA:
        verify_bundle(asset(RIS_INPUTS))


def main():
    try:
        require(os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch", "unexpected CAS trigger")
        pin = resolve_dispatch(
            os.environ.get("PRODUCTION_RUN_ID", ""), os.environ.get("PRODUCTION_RUN_ATTEMPT", ""),
            tuple(os.environ.get(key, "") for key in ("SNAPSHOT_TAG", "RELEASE_COMMIT", "MANIFEST_SHA256")),
        )
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            if pin is None:
                print("eligible=false", file=stream)
                print("CAS: SKIP (no publication)")
                return
            print("eligible=true", file=stream)
            for key, value in zip(("snapshot_tag", "release_commit", "manifest_sha256"), pin):
                print(f"{key}={value}", file=stream)
        print("CAS publication pin: VERIFIED")
    except ResolutionFailure as exc:
        raise SystemExit(f"CAS publication resolution: BLOCKED ({exc})") from None
    except Exception as exc:
        # Never echo arbitrary API bodies, subprocess stderr or input values.
        raise SystemExit(f"CAS publication resolution: BLOCKED ({type(exc).__name__})") from None


if __name__ == "__main__":
    main()
