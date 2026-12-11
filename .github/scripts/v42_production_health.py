#!/usr/bin/env python3
"""Production Health Monitor for GeoIP v42 daily build, release, and CDN delivery."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from v42_asn_research import atomic_write
from v41_publication_generation import Generation, MANUAL_TAG, MANIFEST, api_json, read_generation

CLIENT_FILES = (
    "geoip_RU.dat",
    "geoip_RU.srs",
    "geoip_PRIVATE.srs",
    "geoip_RU.mrs",
    "geoip_RU.mrs.sha256sum",
)

HEALTH_STATUSES = frozenset({
    "HEALTHY",
    "BUILD_FAILED",
    "PUBLISH_FAILED",
    "RELEASE_STALE",
    "DELIVERY_MISMATCH",
    "CDN_STALE",
    "SOURCE_UNAVAILABLE",
    "RETRY_PENDING",
    "POLICY_VIOLATION",
    "UNKNOWN_FAILURE",
    "SCHEDULE_MISSING",
    "RUN_IN_PROGRESS",
    "AUTHORIZATION_ERROR",
})

CONFIRMED_TRANSIENT_FAILURES = frozenset({
    "UPSTREAM_TEMPORARY_UNAVAILABLE",
    "UPSTREAM_HTTP_TRANSIENT",
    "NETWORK_TIMEOUT",
})

FAILURE_CLASSES = CONFIRMED_TRANSIENT_FAILURES | frozenset({
    "CORRUPTED_UPSTREAM_DATA",
    "MANDATORY_SOURCE_HEALTH_FAILED",
    "INVALID_INPUT_SIZE",
    "POLICY_GATE_VIOLATION",
    "GLOBAL_GUARD_VIOLATION",
    "TELEGRAM_PRIVATE_VIOLATION",
    "ARTIFACT_PARITY_MISMATCH",
    "PUBLICATION_BOUNDS_VIOLATION",
    "RELEASE_OR_CDN_ERROR",
    "AUTHORIZATION_ERROR",
    "UNKNOWN_FAILURE",
})

DEFAULT_MAX_RELEASE_AGE_HOURS = 30
DEFAULT_MAX_SCHEDULE_AGE_HOURS = 30
DEFAULT_ROLLING_TAG = "latest-geoip-client-v41"
DEFAULT_ISSUE_LABEL = "production-health"
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_WORKFLOW_RUN_RE = re.compile(r"/actions/runs/([1-9][0-9]*)$")


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _default_fetch(url: str, timeout: float = 15.0) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Geoip-ru-server-v42-health/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_health_state(path: Path | None) -> dict[str, Any]:
    """Load persistent production health state or initialize empty state."""
    default: dict[str, Any] = {
        "schema": "v42-production-health-state-v1",
        "updated_at": "",
        "active_incident": None,
        "last_healthy_release": None,
        "history": [],
    }
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default
        data.setdefault("schema", "v42-production-health-state-v1")
        data.setdefault("updated_at", "")
        data.setdefault("active_incident", None)
        data.setdefault("last_healthy_release", None)
        if not isinstance(data.get("history"), list):
            data["history"] = []
        return data
    except (OSError, ValueError):
        return default


def save_health_state(path: Path | None, state: dict[str, Any], *, now: datetime | None = None) -> None:
    """Atomically persist production health state."""
    if path is None:
        return
    state["updated_at"] = (now or datetime.now(timezone.utc)).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def classify_failure_reason(
    latest_run: dict[str, Any] | None,
    run_jobs: list[dict[str, Any]] | None = None,
    failed_log_excerpt: str = "",
) -> dict[str, Any]:
    """Deterministically classify a failed production run into a specific failure class."""
    run = latest_run or {}
    run_id = run.get("databaseId") or run.get("id")
    event = str(run.get("event") or "")
    run_attempt = int(run.get("attempt") or run.get("run_attempt") or 1)
    head_sha = str(run.get("headSha") or run.get("head_sha") or "")

    failed_jobs: list[str] = []
    failed_steps: list[str] = []
    for job in run_jobs or []:
        if not isinstance(job, dict):
            continue
        if str(job.get("conclusion") or "").lower() == "failure":
            jname = str(job.get("name") or "")
            if jname:
                failed_jobs.append(jname)
            for step in job.get("steps") or []:
                if isinstance(step, dict) and str(step.get("conclusion") or "").lower() == "failure":
                    sname = str(step.get("name") or "")
                    if sname:
                        failed_steps.append(sname)

    combined = " ".join([
        str(run.get("failure_reason") or ""),
        " ".join(failed_jobs),
        " ".join(failed_steps),
        failed_log_excerpt or "",
    ]).lower()

    failure_class = "UNKNOWN_FAILURE"
    if re.search(r'"source_health"\s*:\s*\{[^}]*"semantic_status"\s*:\s*"fail"', combined):
        failure_class = "MANDATORY_SOURCE_HEALTH_FAILED"
    elif any(tok in combined for tok in ("401", "403", "bad credentials", "resource not accessible", "permission denied", "authorization")):
        failure_class = "AUTHORIZATION_ERROR"
    elif any(tok in combined for tok in ("telegram", "private violation", "geoip_private", "private.mrs")):
        failure_class = "TELEGRAM_PRIVATE_VIOLATION"
    elif any(tok in combined for tok in ("global guard", "global_guard", "global_infrastructure_guard", "global infrastructure")):
        failure_class = "GLOBAL_GUARD_VIOLATION"
    elif any(tok in combined for tok in ("dat/srs/mrs", "srs/mrs", "parity", "checksum sidecar", "sha256 mismatch")):
        failure_class = "ARTIFACT_PARITY_MISMATCH"
    elif any(tok in combined for tok in ("bounds", "ipv4_count", "cidr_count", "publication bounds")):
        failure_class = "PUBLICATION_BOUNDS_VIOLATION"
    elif any(tok in combined for tok in ("policy", "hard policy gate", "gate", "fixture")):
        failure_class = "POLICY_GATE_VIOLATION"
    elif any(tok in combined for tok in ("corrupt", "invalid json", "malformed", "truncated", "invalid cidr", "parse error")):
        failure_class = "CORRUPTED_UPSTREAM_DATA"
    elif any(tok in combined for tok in ("input size", "oversize", "empty asset", "min_bytes", "max_bytes", "too small", "too large")):
        failure_class = "INVALID_INPUT_SIZE"
    elif "publish" in failed_jobs and "build" not in failed_jobs:
        failure_class = "RELEASE_OR_CDN_ERROR"
    elif any(tok in combined for tok in ("jsdelivr", "cdn", "gh release", "release upload")):
        failure_class = "RELEASE_OR_CDN_ERROR"
    elif any(tok in combined for tok in ("timeout", "timed out", "connection timed out", "read timed out", "etimedout")):
        failure_class = "NETWORK_TIMEOUT"
    elif re.search(r"\b(429|502|503|504)\b", combined) or any(tok in combined for tok in ("too many requests", "bad gateway", "service unavailable", "gateway timeout")):
        failure_class = "UPSTREAM_HTTP_TRANSIENT"
    elif any(tok in combined for tok in ("upstream unavailable", "connection reset", "temporary failure in name resolution", "econnreset", "503")):
        failure_class = "UPSTREAM_TEMPORARY_UNAVAILABLE"

    return {
        "run_id": run_id,
        "event": event,
        "run_attempt": run_attempt,
        "head_sha": head_sha,
        "failed_jobs": failed_jobs,
        "failed_steps": failed_steps,
        "failure_class": failure_class,
        "is_confirmed_transient": failure_class in CONFIRMED_TRANSIENT_FAILURES,
    }


def compute_incident_fingerprint(
    *,
    status: str,
    failure_class: str = "",
    failed_job: str = "",
    failed_step: str = "",
    head_sha: str = "",
    snapshot_tag: str = "",
) -> str:
    """Compute stable incident fingerprint across retry run IDs."""
    payload = {
        "status": status,
        "failure_class": failure_class or status,
        "failed_job": failed_job,
        "failed_step": failed_step,
        "head_sha": head_sha,
        "snapshot_tag": snapshot_tag if status in {"CDN_STALE", "DELIVERY_MISMATCH", "RELEASE_STALE"} else "",
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def _extract_asset_map(release_obj: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not isinstance(release_obj, dict):
        return {}
    raw_assets = release_obj.get("assets")
    out: dict[str, dict[str, Any]] = {}
    if isinstance(raw_assets, list):
        for item in raw_assets:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"])] = item
    elif isinstance(raw_assets, dict):
        for name, item in raw_assets.items():
            if isinstance(item, dict):
                out[str(name)] = item
    return out


def evaluate_production_health(
    *,
    repo: str = "SpeedeMiner/Geoip-ru-server",
    latest_run: dict[str, Any] | None = None,
    recent_runs: list[dict[str, Any]] | None = None,
    run_jobs: list[dict[str, Any]] | None = None,
    failed_log_excerpt: str = "",
    rolling_release: dict[str, Any] | None = None,
    snapshot_release: dict[str, Any] | None = None,
    snapshot_tag: str | None = None,
    release_manifest: dict[str, Any] | None = None,
    ipv6_guard: dict[str, Any] | None = None,
    branch_hashes: dict[str, dict[str, str]] | None = None,
    jsdelivr_hashes: dict[str, str] | None = None,
    github_release_hashes: dict[str, str] | None = None,
    snapshot_hashes: dict[str, str] | None = None,
    source_errors: dict[str, Any] | None = None,
    health_state: dict[str, Any] | None = None,
    max_release_age_hours: int = DEFAULT_MAX_RELEASE_AGE_HOURS,
    max_schedule_age_hours: int = DEFAULT_MAX_SCHEDULE_AGE_HOURS,
    prior_retries: int = 0,
    require_manifest_identity: bool = False,
    generation: Generation | None = None,
    generation_error: str = "",
    pending_sha: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate end-to-end production build, publication, and CDN delivery health."""
    current = now or datetime.now(timezone.utc)
    issues: list[str] = []
    recovery_action = "NONE"
    status = "HEALTHY"
    failure_info: dict[str, Any] = {
        "run_id": None,
        "event": "",
        "run_attempt": 1,
        "head_sha": "",
        "failed_jobs": [],
        "failed_steps": [],
        "failure_class": "",
        "is_confirmed_transient": False,
    }

    # Determine effective prior retries from persistent state + CLI argument
    active_inc = (health_state or {}).get("active_incident")
    effective_build_retries = int(prior_retries)
    effective_cdn_retries = int(prior_retries)
    if isinstance(active_inc, dict):
        effective_build_retries = max(effective_build_retries, int(active_inc.get("retry_count") or 0))
        if generation is None or active_inc.get("generation") == generation.token:
            effective_cdn_retries = max(effective_cdn_retries, int(active_inc.get("cdn_repair_count") or 0))

    if generation is not None and (health_state or {}).get("cdn_repair_generation") == generation.token:
        effective_cdn_retries = max(effective_cdn_retries, int((health_state or {}).get("cdn_repair_generation_count") or 0))

    # 0. Check in-progress production runs & daily schedule cadence
    active_run_in_progress = False
    if recent_runs is not None:
        non_pr_runs = [r for r in recent_runs if isinstance(r, dict) and str(r.get("event") or "") != "pull_request"]
        for r in non_pr_runs:
            r_st = str(r.get("status") or "").lower()
            if r_st in {"queued", "in_progress", "waiting", "pending", "requested"}:
                active_run_in_progress = True
                break

        schedule_runs = [r for r in non_pr_runs if str(r.get("event") or "") == "schedule"]
        recent_schedule_ok = False
        for sr in schedule_runs:
            sr_dt = _parse_iso(sr.get("createdAt") or sr.get("created_at"))
            if sr_dt is not None and (current - sr_dt) <= timedelta(hours=max_schedule_age_hours):
                recent_schedule_ok = True
                break
        if not recent_schedule_ok and not active_run_in_progress:
            issues.append(f"Daily scheduled geoip-v41.yml run missing within {max_schedule_age_hours}h")
            status = "SCHEDULE_MISSING"

    # 1. Check latest daily geoip-v41.yml run & jobs
    if latest_run is not None:
        run_status = str(latest_run.get("status") or "").lower()
        conclusion = str(latest_run.get("conclusion") or "").lower()
        run_id = latest_run.get("databaseId") or latest_run.get("id")
        if run_status in {"queued", "in_progress", "waiting", "pending", "requested"}:
            active_run_in_progress = True
            if status == "HEALTHY":
                status = "RUN_IN_PROGRESS"
        elif run_status == "completed" and conclusion != "success":
            failure_info = classify_failure_reason(latest_run, run_jobs, failed_log_excerpt)
            f_class = failure_info["failure_class"]
            failed_jobs = failure_info["failed_jobs"]

            if f_class == "AUTHORIZATION_ERROR":
                status = "AUTHORIZATION_ERROR"
                issues.append(f"Authorization failure in run {run_id}: {f_class}")
            elif f_class in {
                "POLICY_GATE_VIOLATION",
                "GLOBAL_GUARD_VIOLATION",
                "TELEGRAM_PRIVATE_VIOLATION",
                "ARTIFACT_PARITY_MISMATCH",
                "PUBLICATION_BOUNDS_VIOLATION",
                "MANDATORY_SOURCE_HEALTH_FAILED",
            }:
                status = "POLICY_VIOLATION"
                issues.append(f"Production gate/policy violation in run {run_id}: {f_class}")
            elif "publish" in failed_jobs and "build" not in failed_jobs:
                status = "PUBLISH_FAILED"
                issues.append(f"Latest production run {run_id} failed in publish job ({f_class})")
            elif failure_info["is_confirmed_transient"]:
                if active_run_in_progress:
                    status = "RUN_IN_PROGRESS"
                    issues.append(f"Transient failure {f_class} in run {run_id}; another run is already in progress")
                elif effective_build_retries >= 1:
                    status = "BUILD_FAILED"
                    issues.append(f"Production build failed in run {run_id} ({f_class}; retry budget exhausted)")
                else:
                    status = "RETRY_PENDING"
                    recovery_action = "RETRY_BUILD"
                    issues.append(f"Confirmed transient failure in run {run_id} ({f_class}; scheduling bounded retry)")
            elif f_class == "UNKNOWN_FAILURE":
                status = "UNKNOWN_FAILURE"
                issues.append(f"Production run {run_id} failed with unknown cause (jobs={failed_jobs})")
            else:
                status = "BUILD_FAILED"
                issues.append(f"Production build failed in run {run_id} ({f_class}, jobs={failed_jobs})")

    # 2. Check rolling release & release age (anti-spoofing: check ALL 5 mandatory assets)
    if rolling_release is not None:
        rolling_assets = _extract_asset_map(rolling_release)
        if rolling_assets:
            missing_rolling = [fname for fname in CLIENT_FILES if fname not in rolling_assets]
            if missing_rolling:
                if status == "HEALTHY":
                    status = "DELIVERY_MISMATCH"
                issues.append(f"Rolling release missing mandatory assets: {', '.join(missing_rolling)}")
            asset_times = [_parse_iso(rolling_assets[f].get("updatedAt") or rolling_assets[f].get("updated_at")) for f in CLIENT_FILES if f in rolling_assets]
            valid_times = [t for t in asset_times if t is not None]
            pub_at = min(valid_times) if len(valid_times) == len(CLIENT_FILES) else _parse_iso(rolling_release.get("published_at") or rolling_release.get("publishedAt") or rolling_release.get("created_at") or rolling_release.get("createdAt"))
        else:
            pub_at = _parse_iso(rolling_release.get("published_at") or rolling_release.get("publishedAt") or rolling_release.get("created_at") or rolling_release.get("createdAt"))

        if pub_at is None or (current - pub_at) > timedelta(hours=max_release_age_hours):
            if status == "HEALTHY":
                status = "RELEASE_STALE"
            issues.append(f"Rolling release age exceeds {max_release_age_hours}h (oldest_asset_or_pub={pub_at.isoformat() if pub_at else None})")
    elif status == "HEALTHY":
        status = "SOURCE_UNAVAILABLE"
        issues.append("Rolling release metadata unavailable")

    if not snapshot_tag:
        issues.append("No snapshot tag observed")
        if status == "HEALTHY":
            status = "PUBLISH_FAILED"

    if snapshot_release is not None:
        snap_assets = _extract_asset_map(snapshot_release)
        missing_snap = [fname for fname in CLIENT_FILES if fname not in snap_assets]
        if missing_snap:
            if status == "HEALTHY":
                status = "DELIVERY_MISMATCH"
            issues.append(f"Snapshot release {snapshot_tag} missing assets: {', '.join(missing_snap)}")
        if snapshot_release.get("isDraft") or snapshot_release.get("isPrerelease"):
            if status == "HEALTHY":
                status = "PUBLISH_FAILED"
            issues.append(f"Snapshot release {snapshot_tag} is draft or prerelease")

    # 3. Manifest integrity & identity checks (never fall back to mirrors if manifest is empty/missing)
    manifest = release_manifest if isinstance(release_manifest, dict) else {}
    manifest_assets = manifest.get("assets") or {}
    if not manifest_assets:
        if status == "HEALTHY":
            status = "SOURCE_UNAVAILABLE"
        issues.append("Release manifest missing or empty")
    elif require_manifest_identity or snapshot_release is not None or ("source_commit" in manifest and "workflow_run" in manifest):
        src_commit = str(manifest.get("source_commit") or "")
        wf_run = str(manifest.get("workflow_run") or "")
        run_attempt = manifest.get("run_attempt")
        m_run = _WORKFLOW_RUN_RE.search(wf_run)
        if not _SHA40_RE.fullmatch(src_commit) or not m_run or not isinstance(run_attempt, int) or run_attempt < 1:
            if status == "HEALTHY":
                status = "DELIVERY_MISMATCH"
            issues.append("Release manifest missing valid source_commit, workflow_run, or run_attempt")
        elif snapshot_tag:
            expected_tag = f"geoip-v41-snapshot-{m_run.group(1)}.{run_attempt}"
            manual_bound = bool(MANUAL_TAG.fullmatch(snapshot_tag) and generation and generation.tag == snapshot_tag)
            if snapshot_tag != expected_tag and not manual_bound:
                if status == "HEALTHY":
                    status = "DELIVERY_MISMATCH"
                issues.append(f"Snapshot tag {snapshot_tag} does not match manifest identity {expected_tag}")

    if generation_error:
        if status == "HEALTHY":
            status = "DELIVERY_MISMATCH"
        issues.append(f"Publication generation identity: {generation_error}")
        recovery_action = "NONE"

    expected_hashes: dict[str, str] = {}
    for fname in CLIENT_FILES:
        if isinstance(manifest_assets.get(fname), dict) and manifest_assets[fname].get("sha256"):
            expected_hashes[fname] = str(manifest_assets[fname]["sha256"]).lower()
        else:
            issues.append(f"{fname}:missing_manifest_sha256")

    rel_hashes = (branch_hashes or {}).get("release") or {}
    cdn_hashes = (branch_hashes or {}).get("cdn") or {}
    gh_hashes = github_release_hashes or {}
    jsd_hashes = jsdelivr_hashes or {}
    snap_hashes_map = snapshot_hashes or {}
    src_errs = source_errors or {}

    origin_mismatches: list[str] = []
    origin_unavailable: list[str] = []
    cdn_stale_files: list[str] = []
    cdn_unavailable: list[str] = []

    def _check_source(
        src_name: str,
        src_map: dict[str, str],
        *,
        is_cdn: bool,
        required: bool,
    ) -> None:
        if not required and not src_map and src_name not in src_errs:
            return
        if not src_map:
            err_detail = src_errs.get(src_name) or "source_unavailable"
            msg = f"{src_name}:{err_detail}"
            if is_cdn:
                cdn_unavailable.append(msg)
            else:
                origin_unavailable.append(msg)
            return

        for fname in CLIENT_FILES:
            exp = expected_hashes.get(fname)
            if not exp:
                continue
            got = src_map.get(fname)
            if not got:
                msg = f"{fname}:{src_name}_missing_asset"
                if is_cdn:
                    cdn_stale_files.append(msg)
                else:
                    origin_mismatches.append(msg)
            elif got != exp:
                msg = f"{fname}:{src_name}_hash_mismatch"
                if is_cdn:
                    cdn_stale_files.append(msg)
                else:
                    origin_mismatches.append(msg)

    if expected_hashes:
        _check_source("release_branch", rel_hashes, is_cdn=False, required=True)
        _check_source("github_release", gh_hashes, is_cdn=False, required=True)
        _check_source("snapshot_release", snap_hashes_map, is_cdn=False, required=(snapshot_hashes is not None or snapshot_release is not None))
        _check_source("cdn_branch", cdn_hashes, is_cdn=True, required=True)
        _check_source("jsdelivr", jsd_hashes, is_cdn=True, required=True)

    origin_healthy = bool(expected_hashes) and len(expected_hashes) == len(CLIENT_FILES) and not origin_mismatches and not origin_unavailable and not generation_error

    if not expected_hashes or len(expected_hashes) < len(CLIENT_FILES):
        if status == "HEALTHY":
            status = "DELIVERY_MISMATCH" if manifest_assets else "SOURCE_UNAVAILABLE"
    elif origin_mismatches:
        if status == "HEALTHY":
            status = "DELIVERY_MISMATCH"
        issues.extend(origin_mismatches)
    elif origin_unavailable:
        if status == "HEALTHY":
            status = "SOURCE_UNAVAILABLE"
        issues.extend(origin_unavailable)

    if cdn_stale_files:
        issues.extend(cdn_stale_files)
        if status == "HEALTHY" and origin_healthy:
            status = "CDN_STALE"
            if effective_cdn_retries < 1 and not active_run_in_progress:
                recovery_action = "REPAIR_CDN"
    elif cdn_unavailable:
        issues.extend(cdn_unavailable)
        if status == "HEALTHY":
            status = "SOURCE_UNAVAILABLE"

    if pending_sha:
        recovery_action = "NONE"
        issues.append(f"Publication generation pending: {pending_sha}")
        if not active_run_in_progress and status != "POLICY_VIOLATION":
            status = "PUBLISH_FAILED"
        elif status == "HEALTHY":
            status = "RUN_IN_PROGRESS"

    if status == "HEALTHY" and issues:
        status = "DELIVERY_MISMATCH"

    if ipv6_guard is not None and ipv6_guard.get("status") != "APPLIED":
        issues.append(f"IPv6 guard: {ipv6_guard.get('status')} ({ipv6_guard.get('reason_code')})")
        if status == "HEALTHY":
            status = "SOURCE_UNAVAILABLE"
            recovery_action = "NONE"

    notify_owner = status in {
        "BUILD_FAILED",
        "PUBLISH_FAILED",
        "RELEASE_STALE",
        "DELIVERY_MISMATCH",
        "POLICY_VIOLATION",
        "UNKNOWN_FAILURE",
        "SCHEDULE_MISSING",
        "AUTHORIZATION_ERROR",
        "SOURCE_UNAVAILABLE",
    } or (status == "CDN_STALE" and effective_cdn_retries >= 1) or (
        ipv6_guard is not None and ipv6_guard.get("status") != "APPLIED")

    failed_job = failure_info["failed_jobs"][0] if failure_info["failed_jobs"] else ""
    failed_step = failure_info["failed_steps"][0] if failure_info["failed_steps"] else ""
    fingerprint = ""
    if status not in {"HEALTHY", "RUN_IN_PROGRESS"}:
        fingerprint = compute_incident_fingerprint(
            status=status,
            failure_class=failure_info["failure_class"] or status,
            failed_job=failed_job,
            failed_step=failed_step,
            head_sha=failure_info["head_sha"],
            snapshot_tag=snapshot_tag or "",
        )

    state_hash = hashlib.sha256(
        json.dumps(
            {"status": status, "recovery_action": recovery_action, "issues": sorted(issues)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:12]

    return {
        "schema": "v42-production-health-v1",
        "checked_at": current.isoformat(),
        "repo": repo,
        "status": status,
        "recovery_action": recovery_action,
        "notify_owner": notify_owner,
        "active_run_in_progress": active_run_in_progress,
        "snapshot_tag": snapshot_tag or "",
        "failure_classification": failure_info,
        "incident_fingerprint": fingerprint,
        "state_hash": state_hash,
        "expected_hashes": expected_hashes,
        "generation": generation.token if generation and not generation_error and not pending_sha else "",
        "publication_generation": generation.token if generation else "",
        "pending_sha": pending_sha,
        "publication_state": ("IN_PROGRESS" if pending_sha and active_run_in_progress else
                              "DEGRADED" if pending_sha or origin_mismatches or cdn_stale_files else
                              "VERIFIED" if generation and origin_healthy and not cdn_unavailable else "FAILED"),
        "issues": issues,
        "ipv6_guard": ipv6_guard,
    }


def update_health_state(
    state: dict[str, Any],
    report: dict[str, Any],
    *,
    now: datetime | None = None,
    recovery_run_id: int | str | None = None,
) -> dict[str, Any]:
    """Update persistent health state with incident tracking and retry budgets."""
    current = (now or datetime.now(timezone.utc)).isoformat()
    status = str(report.get("status") or "")
    f_info = report.get("failure_classification") or {}
    fp = str(report.get("incident_fingerprint") or "")
    action = str(report.get("recovery_action") or "NONE")
    generation_token = report.get("generation") or ""
    if action == "REPAIR_CDN" and generation_token:
        if state.get("cdn_repair_generation") != generation_token:
            state["cdn_repair_generation_count"] = 0
        state["cdn_repair_generation"] = generation_token
        state["cdn_repair_generation_count"] = int(state.get("cdn_repair_generation_count") or 0) + 1
    if recovery_run_id is not None:
        state["last_cdn_repair_run_id"] = recovery_run_id

    if status == "HEALTHY":
        active = state.get("active_incident")
        if isinstance(active, dict):
            resolved = dict(active)
            resolved["final_state"] = "RESOLVED"
            resolved["resolved_at"] = current
            resolved["updated_at"] = current
            if recovery_run_id is not None:
                resolved["recovery_run_id"] = recovery_run_id
            state.setdefault("history", []).append(resolved)
            state["history"] = state["history"][-20:]
        state["active_incident"] = None
        state["last_healthy_release"] = {
            "snapshot_tag": report.get("snapshot_tag") or "",
            "generation": report.get("generation") or "",
            "verified_at": current,
            "expected_hashes": dict(report.get("expected_hashes") or {}),
        }
        state["updated_at"] = current
        return state

    if status == "RUN_IN_PROGRESS":
        state["updated_at"] = current
        return state

    active = state.get("active_incident")
    is_same_incident = False
    if isinstance(active, dict):
        if active.get("fingerprint") == fp:
            is_same_incident = True
        elif (
            active.get("status") in {"RETRY_PENDING", "BUILD_FAILED"}
            and status in {"RETRY_PENDING", "BUILD_FAILED"}
            and active.get("head_sha")
            and active.get("head_sha") == f_info.get("head_sha")
        ):
            is_same_incident = True

    if is_same_incident and isinstance(active, dict):
        inc = dict(active)
        inc["status"] = status
        inc["updated_at"] = current
        inc["latest_run_id"] = f_info.get("run_id")
        inc["last_state_hash"] = report.get("state_hash") or ""
        inc["generation"] = report.get("generation") or inc.get("generation") or ""
        if action == "RETRY_BUILD":
            inc["retry_count"] = int(inc.get("retry_count") or 0) + 1
            inc["last_recovery_action"] = "RETRY_BUILD"
        elif action == "REPAIR_CDN":
            inc["cdn_repair_count"] = int(inc.get("cdn_repair_count") or 0) + 1
            inc["last_recovery_action"] = "REPAIR_CDN"
        if recovery_run_id is not None:
            inc["recovery_run_id"] = recovery_run_id
        state["active_incident"] = inc
    else:
        state["active_incident"] = {
            "fingerprint": fp,
            "status": status,
            "failure_class": f_info.get("failure_class") or status,
            "initial_run_id": f_info.get("run_id"),
            "latest_run_id": f_info.get("run_id"),
            "head_sha": f_info.get("head_sha") or "",
            "failed_jobs": list(f_info.get("failed_jobs") or []),
            "failed_steps": list(f_info.get("failed_steps") or []),
            "retry_count": 1 if action == "RETRY_BUILD" else 0,
            "cdn_repair_count": 1 if action == "REPAIR_CDN" else 0,
            "generation": report.get("generation") or "",
            "last_recovery_action": action,
            "recovery_run_id": recovery_run_id,
            "last_state_hash": report.get("state_hash") or "",
            "opened_at": current,
            "updated_at": current,
        }

    state["updated_at"] = current
    return state


def plan_issue_action(
    report: dict[str, Any],
    open_issues: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Decide whether to CREATE, COMMENT, CLOSE, or NOOP on production-health alert issues."""
    issues_list = [i for i in (open_issues or []) if isinstance(i, dict)]
    status = str(report.get("status") or "")
    fp = str(report.get("incident_fingerprint") or "")
    st_hash = str(report.get("state_hash") or "")

    if status == "HEALTHY":
        if issues_list:
            return {
                "action": "CLOSE",
                "issue_number": int(issues_list[0]["number"]),
                "label": DEFAULT_ISSUE_LABEL,
                "reason": "confirmed_healthy_recovery",
            }
        return {"action": "NOOP", "issue_number": None, "label": DEFAULT_ISSUE_LABEL, "reason": "healthy_no_open_issues"}

    if not report.get("notify_owner"):
        return {"action": "NOOP", "issue_number": None, "label": DEFAULT_ISSUE_LABEL, "reason": "notify_owner_false"}

    fp_marker = f"<!-- v42-health-fingerprint:{fp} -->"
    hash_marker = f"<!-- v42-health-state-hash:{st_hash} -->"
    matching = [i for i in issues_list if fp and fp_marker in str(i.get("body") or "")]
    if matching:
        existing = matching[0]
        body = str(existing.get("body") or "")
        if hash_marker in body:
            return {
                "action": "NOOP",
                "issue_number": int(existing["number"]),
                "label": DEFAULT_ISSUE_LABEL,
                "reason": "duplicate_unchanged_incident",
            }
        return {
            "action": "COMMENT",
            "issue_number": int(existing["number"]),
            "label": DEFAULT_ISSUE_LABEL,
            "reason": "material_state_change",
        }

    return {
        "action": "CREATE",
        "issue_number": None,
        "label": DEFAULT_ISSUE_LABEL,
        "reason": "new_substantial_incident",
    }


def read_ipv6_guard(repo, release_sha, manifest, fetcher):
    """Read only policy data authenticated by the release manifest."""
    name = "geoip_RU_v41_manifest.json"
    unknown = {"status": "UNKNOWN", "reason_code": "POLICY_MANIFEST_UNVERIFIED"}
    try:
        spec = manifest["assets"][name]
        raw = fetcher(f"https://raw.githubusercontent.com/{repo}/{release_sha}/{name}", 15.0)
        if len(raw) != spec["bytes"] or sha256_hex(raw) != spec["sha256"]:
            return unknown
        policy = json.loads(raw)
        record = policy["unobserved_non_regional_ipv6_guard"]
        state = record["status"].upper()
        if state == "APPLIED" and record.get("reason") is None and record.get("reason_code") is None:
            reason = None
        elif state == "SKIPPED" and record.get("reason"):
            reason = record.get("reason_code") or "LEGACY_SKIPPED"
            if (record["removed_cidrs"] != 0 or int(record["removed_addresses"]) != 0
                    or record["before_ipv6_addresses"] != record["after_ipv6_addresses"]):
                return unknown
        else:
            return unknown
        if record.get("status_code", state) != state:
            return unknown
        return {"status": state, "reason_code": reason, "generated_at": policy.get("generated_at")}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return unknown


def collect_live_hashes(
    *,
    repo: str,
    release_sha: str,
    cdn_sha: str,
    rolling_tag: str = DEFAULT_ROLLING_TAG,
    snapshot_tag: str = "",
    fetcher: Callable[[str, float], bytes] = _default_fetch,
    api_fetcher: Callable[[str], dict] | None = None,
) -> dict[str, Any]:
    """Fetch manifest and compute SHA-256 across release, snapshot, GitHub Release, cdn, and jsDelivr @cdn."""
    source_errors: dict[str, Any] = {}
    manifest: dict[str, Any] = {}
    manifest_url = f"https://raw.githubusercontent.com/{repo}/{release_sha}/geoip_RU_v41_release_manifest.json"
    raw_manifest = b""
    try:
        raw_manifest = fetcher(manifest_url, 15.0)
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError) as exc:
        source_errors["manifest"] = str(exc)

    ipv6_guard = read_ipv6_guard(repo, release_sha, manifest, fetcher)
    generation = None
    generation_error = ""
    if api_fetcher is not None:
        try:
            generation = read_generation(
                repo, release_sha, snapshot_tag, raw_manifest,
                fetch=fetcher, api=api_fetcher,
            )
            rolling_manifest = fetcher(
                f"https://github.com/{repo}/releases/download/{rolling_tag}/{MANIFEST}", 15.0,
            )
            if rolling_manifest != raw_manifest:
                raise ValueError("rolling manifest differs from release manifest")
        except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
            generation_error = str(exc) or type(exc).__name__

    branch_hashes: dict[str, dict[str, str]] = {"release": {}, "cdn": {}}
    gh_hashes: dict[str, str] = {}
    jsd_hashes: dict[str, str] = {}
    snap_hashes: dict[str, str] = {}

    def _safe_fetch_hash(url: str, source_key: str, fname: str, target: dict[str, str]) -> None:
        try:
            target[fname] = sha256_hex(fetcher(url, 15.0))
        except (OSError, urllib.error.URLError) as exc:
            source_errors.setdefault(source_key, {})
            if isinstance(source_errors[source_key], dict):
                source_errors[source_key][fname] = str(exc)

    for fname in CLIENT_FILES:
        _safe_fetch_hash(f"https://raw.githubusercontent.com/{repo}/{release_sha}/{fname}", "release_branch", fname, branch_hashes["release"])
        _safe_fetch_hash(f"https://raw.githubusercontent.com/{repo}/{cdn_sha}/{fname}", "cdn_branch", fname, branch_hashes["cdn"])
        _safe_fetch_hash(f"https://github.com/{repo}/releases/download/{rolling_tag}/{fname}", "github_release", fname, gh_hashes)
        _safe_fetch_hash(f"https://cdn.jsdelivr.net/gh/{repo}@cdn/{fname}", "jsdelivr", fname, jsd_hashes)
        if snapshot_tag:
            _safe_fetch_hash(f"https://github.com/{repo}/releases/download/{snapshot_tag}/{fname}", "snapshot_release", fname, snap_hashes)

    return {
        "manifest": manifest,
        "ipv6_guard": ipv6_guard,
        "generation": generation,
        "generation_error": generation_error,
        "branch_hashes": branch_hashes,
        "github_release_hashes": gh_hashes,
        "jsdelivr_hashes": jsd_hashes,
        "snapshot_hashes": snap_hashes if snapshot_tag else None,
        "source_errors": source_errors,
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## GeoIP v42 Production Health (`{report['checked_at']}`)",
        "",
        f"- **Status**: `{report['status']}`",
        f"- **Recovery action**: `{report['recovery_action']}`",
        f"- **Notify owner**: `{report['notify_owner']}`",
        f"- **Snapshot tag**: `{report.get('snapshot_tag') or 'unknown'}`",
        f"- **Publication state**: `{report.get('publication_state') or 'unknown'}`",
        f"- **Pending generation SHA**: `{report.get('pending_sha') or 'none'}`",
    ]
    if guard := report.get("ipv6_guard"):
        lines.append(f"- **IPv6 guard**: `{guard['status']}` (`{guard.get('reason_code') or 'none'}`)")
    f_class = (report.get("failure_classification") or {}).get("failure_class")
    if f_class:
        lines.append(f"- **Failure class**: `{f_class}`")
    if report.get("incident_fingerprint"):
        lines.append(f"- **Incident fingerprint**: `{report['incident_fingerprint']}`")
    lines.append("")
    if report.get("issues"):
        lines.append("### Detected Issues")
        for issue in report["issues"]:
            lines.append(f"- {issue}")
        lines.append("")
    if report.get("expected_hashes"):
        lines.extend(["### Verified Client Assets", "", "| File | SHA-256 |", "| --- | --- |"])
        for fname, digest in report["expected_hashes"].items():
            lines.append(f"| `{fname}` | `{digest}` |")
        lines.append("")
    if report.get("incident_fingerprint"):
        lines.append(f"<!-- v42-health-fingerprint:{report['incident_fingerprint']} -->")
    if report.get("state_hash"):
        lines.append(f"<!-- v42-health-state-hash:{report['state_hash']} -->")
    return "\n".join(lines) + "\n"


def _load_json_arg(path: Path | None) -> Any:
    if path is None or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="SpeedeMiner/Geoip-ru-server")
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--cdn-sha", required=True)
    parser.add_argument("--rolling-tag", default=DEFAULT_ROLLING_TAG)
    parser.add_argument("--snapshot-tag", default="")
    parser.add_argument("--published-at", default="")
    parser.add_argument("--run-json", type=Path, default=None)
    parser.add_argument("--runs-json", type=Path, default=None)
    parser.add_argument("--jobs-json", type=Path, default=None)
    parser.add_argument("--failed-log", type=Path, default=None)
    parser.add_argument("--rolling-json", type=Path, default=None)
    parser.add_argument("--snapshot-json", type=Path, default=None)
    parser.add_argument("--state-file", type=Path, default=None)
    parser.add_argument("--open-issues-json", type=Path, default=None)
    parser.add_argument("--issue-plan-out", type=Path, default=None)
    parser.add_argument("--prior-retries", type=int, default=0)
    parser.add_argument("--readback", action="store_true", help="Verify parity readback after repair; fail non-zero if not HEALTHY")
    parser.add_argument("--expected-generation", default="")
    parser.add_argument("--pending-sha", default="")
    parser.add_argument("--recovery-run-id", type=int, default=None)
    parser.add_argument("--repair-failed", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    live = collect_live_hashes(
        repo=args.repo,
        release_sha=args.release_sha,
        cdn_sha=args.cdn_sha,
        rolling_tag=args.rolling_tag,
        snapshot_tag=args.snapshot_tag,
        api_fetcher=api_json,
    )
    if args.expected_generation:
        actual = live["generation"]
        if actual is None or actual.token != args.expected_generation:
            live["generation_error"] = "readback does not identify the requested repair generation"
    if args.repair_failed:
        live["generation_error"] = "correlated repair did not complete successfully"
    latest_run = _load_json_arg(args.run_json)
    recent_runs = _load_json_arg(args.runs_json)
    if latest_run is None and isinstance(recent_runs, list) and recent_runs:
        latest_run = recent_runs[0]
    jobs_payload = _load_json_arg(args.jobs_json)
    run_jobs = jobs_payload.get("jobs") if isinstance(jobs_payload, dict) else jobs_payload
    failed_log_excerpt = args.failed_log.read_text(encoding="utf-8", errors="replace") if (args.failed_log and args.failed_log.is_file()) else ""
    rolling_release = _load_json_arg(args.rolling_json)
    if rolling_release is None and args.published_at:
        rolling_release = {"published_at": args.published_at}
    snapshot_release = _load_json_arg(args.snapshot_json)
    health_state = load_health_state(args.state_file)
    open_issues = _load_json_arg(args.open_issues_json) or []

    report = evaluate_production_health(
        repo=args.repo,
        latest_run=latest_run,
        recent_runs=recent_runs if isinstance(recent_runs, list) else None,
        run_jobs=run_jobs if isinstance(run_jobs, list) else None,
        failed_log_excerpt=failed_log_excerpt,
        rolling_release=rolling_release,
        snapshot_release=snapshot_release,
        snapshot_tag=args.snapshot_tag,
        release_manifest=live["manifest"],
        ipv6_guard=live["ipv6_guard"],
        branch_hashes=live["branch_hashes"],
        jsdelivr_hashes=live["jsdelivr_hashes"],
        github_release_hashes=live["github_release_hashes"],
        snapshot_hashes=live["snapshot_hashes"],
        source_errors=live["source_errors"],
        health_state=health_state,
        prior_retries=args.prior_retries,
        require_manifest_identity=True,
        generation=live["generation"],
        generation_error=live["generation_error"],
        pending_sha=args.pending_sha,
    )

    if args.state_file is not None:
        update_health_state(health_state, report, recovery_run_id=args.recovery_run_id)
        save_health_state(args.state_file, health_state)

    issue_plan = plan_issue_action(report, open_issues if isinstance(open_issues, list) else [])
    if args.issue_plan_out:
        atomic_write(args.issue_plan_out, json.dumps(issue_plan, indent=2, ensure_ascii=False) + "\n")

    md = format_markdown(report)
    if args.json_out:
        atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_out:
        atomic_write(args.md_out, md)
    print(md)

    if args.readback and report["status"] != "HEALTHY":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
