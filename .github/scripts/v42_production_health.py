#!/usr/bin/env python3
"""Production Health Monitor for GeoIP v42 daily build, release, and CDN delivery."""
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from v42_asn_research import atomic_write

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
})

DEFAULT_MAX_RELEASE_AGE_HOURS = 30
DEFAULT_ROLLING_TAG = "latest-geoip-client-v41"


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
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


def evaluate_production_health(
    *,
    repo: str = "SpeedeMiner/Geoip-ru-server",
    latest_run: dict[str, Any] | None = None,
    run_jobs: list[dict[str, Any]] | None = None,
    rolling_release: dict[str, Any] | None = None,
    snapshot_tag: str | None = None,
    release_manifest: dict[str, Any] | None = None,
    branch_hashes: dict[str, dict[str, str]] | None = None,
    jsdelivr_hashes: dict[str, str] | None = None,
    github_release_hashes: dict[str, str] | None = None,
    max_release_age_hours: int = DEFAULT_MAX_RELEASE_AGE_HOURS,
    prior_retries: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate end-to-end production build, publication, and CDN delivery health."""
    current = now or datetime.now(timezone.utc)
    issues: list[str] = []
    recovery_action = "NONE"
    status = "HEALTHY"

    # 1. Check latest daily geoip-v41.yml run & jobs
    if latest_run is not None:
        run_status = str(latest_run.get("status") or "").lower()
        conclusion = str(latest_run.get("conclusion") or "").lower()
        if run_status == "completed" and conclusion != "success":
            failed_jobs = [str(j.get("name") or "") for j in (run_jobs or []) if str(j.get("conclusion") or "").lower() == "failure"]
            if "publish" in failed_jobs and "build" not in failed_jobs:
                status = "PUBLISH_FAILED"
                issues.append(f"Latest production run {latest_run.get('id')} failed in publish job")
            else:
                # Check if failure looks like a policy violation vs transient upstream failure
                failure_reason = str(latest_run.get("failure_reason") or "").lower()
                if any(tok in failure_reason for tok in ("policy", "gate", "guard", "parity", "bounds", "fixture")):
                    status = "POLICY_VIOLATION"
                    issues.append(f"Production gate/policy violation in run {latest_run.get('id')}: {failure_reason}")
                else:
                    status = "BUILD_FAILED" if prior_retries >= 1 else "RETRY_PENDING"
                    issues.append(f"Production build failed in run {latest_run.get('id')} (jobs={failed_jobs})")
                    if status == "RETRY_PENDING":
                        recovery_action = "RETRY_BUILD"

    # 2. Check rolling release & release age
    if rolling_release is not None:
        pub_at = _parse_iso(rolling_release.get("published_at") or rolling_release.get("created_at"))
        if pub_at is None or (current - pub_at) > timedelta(hours=max_release_age_hours):
            if status == "HEALTHY":
                status = "RELEASE_STALE"
            issues.append(f"Rolling release age exceeds {max_release_age_hours}h (published_at={rolling_release.get('published_at')})")
    elif status == "HEALTHY":
        status = "SOURCE_UNAVAILABLE"
        issues.append("Rolling release metadata unavailable")

    if not snapshot_tag:
        issues.append("No snapshot tag observed")
        if status == "HEALTHY":
            status = "PUBLISH_FAILED"

    # 3. Check 5 client files across manifest, release branch, github release, cdn branch, jsDelivr
    manifest_assets = (release_manifest or {}).get("assets") or {}
    expected_hashes: dict[str, str] = {}
    for fname in CLIENT_FILES:
        if fname in manifest_assets and manifest_assets[fname].get("sha256"):
            expected_hashes[fname] = str(manifest_assets[fname]["sha256"]).lower()

    rel_hashes = (branch_hashes or {}).get("release") or {}
    cdn_hashes = (branch_hashes or {}).get("cdn") or {}
    gh_hashes = github_release_hashes or {}
    jsd_hashes = jsdelivr_hashes or {}

    mismatches: list[str] = []
    cdn_stale_files: list[str] = []

    for fname in CLIENT_FILES:
        exp = expected_hashes.get(fname) or rel_hashes.get(fname) or gh_hashes.get(fname)
        if not exp:
            mismatches.append(f"{fname}:missing_expected_hash")
            continue
        if rel_hashes and rel_hashes.get(fname) != exp:
            mismatches.append(f"{fname}:release_branch_mismatch")
        if gh_hashes and gh_hashes.get(fname) != exp:
            mismatches.append(f"{fname}:github_release_mismatch")
        if cdn_hashes and cdn_hashes.get(fname) != exp:
            cdn_stale_files.append(f"{fname}:cdn_branch_mismatch")
        if jsd_hashes and jsd_hashes.get(fname) != exp:
            cdn_stale_files.append(f"{fname}:jsdelivr_mismatch")

    if mismatches:
        if status == "HEALTHY":
            status = "DELIVERY_MISMATCH"
        issues.extend(mismatches)
    elif cdn_stale_files:
        if status == "HEALTHY":
            status = "CDN_STALE"
            if prior_retries < 1:
                recovery_action = "REPAIR_CDN"
        issues.extend(cdn_stale_files)

    notify_owner = status in {"BUILD_FAILED", "PUBLISH_FAILED", "RELEASE_STALE", "DELIVERY_MISMATCH", "POLICY_VIOLATION"} or (
        status == "CDN_STALE" and prior_retries >= 1
    )

    return {
        "schema": "v42-production-health-v1",
        "checked_at": current.isoformat(),
        "repo": repo,
        "status": status,
        "recovery_action": recovery_action,
        "notify_owner": notify_owner,
        "snapshot_tag": snapshot_tag or "",
        "expected_hashes": expected_hashes,
        "issues": issues,
    }


def collect_live_hashes(
    *,
    repo: str,
    release_sha: str,
    cdn_sha: str,
    rolling_tag: str = DEFAULT_ROLLING_TAG,
    fetcher: Callable[[str, float], bytes] = _default_fetch,
) -> dict[str, Any]:
    """Fetch manifest and compute SHA-256 for all 5 client files across release, cdn, GitHub Release, and jsDelivr."""
    manifest_url = f"https://raw.githubusercontent.com/{repo}/{release_sha}/geoip_RU_v41_release_manifest.json"
    manifest = json.loads(fetcher(manifest_url, 15.0).decode("utf-8"))

    branch_hashes: dict[str, dict[str, str]] = {"release": {}, "cdn": {}}
    gh_hashes: dict[str, str] = {}
    jsd_hashes: dict[str, str] = {}

    for fname in CLIENT_FILES:
        branch_hashes["release"][fname] = sha256_hex(
            fetcher(f"https://raw.githubusercontent.com/{repo}/{release_sha}/{fname}", 15.0)
        )
        branch_hashes["cdn"][fname] = sha256_hex(
            fetcher(f"https://raw.githubusercontent.com/{repo}/{cdn_sha}/{fname}", 15.0)
        )
        gh_hashes[fname] = sha256_hex(
            fetcher(f"https://github.com/{repo}/releases/download/{rolling_tag}/{fname}", 15.0)
        )
        jsd_hashes[fname] = sha256_hex(
            fetcher(f"https://cdn.jsdelivr.net/gh/{repo}@{cdn_sha}/{fname}", 15.0)
        )

    return {
        "manifest": manifest,
        "branch_hashes": branch_hashes,
        "github_release_hashes": gh_hashes,
        "jsdelivr_hashes": jsd_hashes,
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## GeoIP v42 Production Health (`{report['checked_at']}`)",
        "",
        f"- **Status**: `{report['status']}`",
        f"- **Recovery action**: `{report['recovery_action']}`",
        f"- **Notify owner**: `{report['notify_owner']}`",
        f"- **Snapshot tag**: `{report.get('snapshot_tag') or 'unknown'}`",
        "",
    ]
    if report.get("issues"):
        lines.append("### Detected Issues")
        for issue in report["issues"]:
            lines.append(f"- {issue}")
        lines.append("")
    if report.get("expected_hashes"):
        lines.extend(["### Verified Client Assets", "", "| File | SHA-256 |", "| --- | --- |"])
        for fname, digest in report["expected_hashes"].items():
            lines.append(f"| `{fname}` | `{digest}` |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="SpeedeMiner/Geoip-ru-server")
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--cdn-sha", required=True)
    parser.add_argument("--rolling-tag", default=DEFAULT_ROLLING_TAG)
    parser.add_argument("--snapshot-tag", default="")
    parser.add_argument("--published-at", default="")
    parser.add_argument("--run-json", type=Path, default=None)
    parser.add_argument("--prior-retries", type=int, default=0)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    live = collect_live_hashes(
        repo=args.repo,
        release_sha=args.release_sha,
        cdn_sha=args.cdn_sha,
        rolling_tag=args.rolling_tag,
    )
    latest_run = json.loads(args.run_json.read_text(encoding="utf-8")) if (args.run_json and args.run_json.is_file()) else None
    rolling_release = {"published_at": args.published_at} if args.published_at else None

    report = evaluate_production_health(
        repo=args.repo,
        latest_run=latest_run,
        rolling_release=rolling_release,
        snapshot_tag=args.snapshot_tag,
        release_manifest=live["manifest"],
        branch_hashes=live["branch_hashes"],
        jsdelivr_hashes=live["jsdelivr_hashes"],
        github_release_hashes=live["github_release_hashes"],
        prior_retries=args.prior_retries,
    )
    md = format_markdown(report)
    if args.json_out:
        atomic_write(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.md_out:
        atomic_write(args.md_out, md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
