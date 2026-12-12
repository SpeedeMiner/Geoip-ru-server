#!/usr/bin/env python3
"""Read-only F-044 audit of normalized Actions evidence; no source or release writes."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BUILD = "geoip-v41.yml"
HEALTH = "v42-production-health.yml"
EVENTS = {"schedule", "push", "workflow_dispatch"}
MANDATORY = frozenset({
    "hydra-geoip.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
    "loyalsoldier-private.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
    "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt",
    "delegated-afrinic-latest", "delegated-apnic-latest",
    "delegated-arin-extended-latest", "delegated-lacnic-latest",
    "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
    "iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz",
    "antifilter-ip.lst", "antifilter-subnet.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt",
    "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "geoip_RU_v38_pinned_antifilter-subnet.lst",
})
GUARD = frozenset({"RIS"})
ADVISORY = frozenset({
    "antifilter-ipresolve.lst", "antifilter-ipsum.lst", "antifilter-community.lst",
    "refilter-ipsum.lst", "digne-geoip.dat", "golukon-geoip.dat",
    "kirill-geoip.dat", "hxehex-cidrwhitelist.txt", "hxehex-ipwhitelist.txt",
})
TRANSIENT = "MANDATORY_SOURCE_TRANSIENT_FETCH"
SEMANTIC = "MANDATORY_SOURCE_SEMANTIC_FAIL"
PROLONGED = "MANDATORY_SOURCE_PROLONGED_OUTAGE"
NONBLOCKING = "ADVISORY_SOURCE_OR_NON_BLOCKING"
INFRA = "INFRA_CI_OR_RUNNER_FAILURE"
UNKNOWN = "UNCLASSIFIED_OR_LOG_EXPIRED"
CATEGORIES = (TRANSIENT, SEMANTIC, PROLONGED, NONBLOCKING, INFRA, UNKNOWN)
KINDS = {"fetch_failed", "semantic_failed", "recovered_fetch", "recovered_semantic",
         "recovered_untyped", "advisory_failed", "unknown"}
RECOVERED = {"recovered_fetch", "recovered_semantic", "recovered_untyped"}
MIN_DAYS = 14
MIN_SCHEDULED = 10
MAX_GAP_SECONDS = 48 * 3600


def utc(value):
    if not isinstance(value, str):
        raise ValueError("expected ISO-8601 UTC timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() != timedelta(0):
        raise ValueError("timestamp must explicitly use UTC")
    return result


def stamp(value):
    return value.isoformat().replace("+00:00", "Z")


def role(source):
    if source in MANDATORY:
        return "mandatory"
    if source in GUARD:
        return "guard"
    if source in ADVISORY:
        return "advisory"
    raise ValueError("unknown source identity")


def classify(source, kind):
    """Return one category and blocking flag; recovered mirrors never count as outages."""
    source_role = role(source)
    if kind not in KINDS:
        raise ValueError("unknown evidence kind")
    if kind == "unknown":
        return UNKNOWN, False
    if kind == "advisory_failed" and source_role == "mandatory":
        raise ValueError("mandatory input cannot be downgraded to advisory")
    if kind in {"semantic_failed", "recovered_semantic"} and source_role != "advisory":
        return SEMANTIC, kind == "semantic_failed"
    if kind in {"fetch_failed", "recovered_fetch"} and source_role == "mandatory":
        return TRANSIENT, kind == "fetch_failed"
    return NONBLOCKING, False


def longest(flags):
    best = current = 0
    for flag in flags:
        current = current + 1 if flag else 0
        best = max(best, current)
    return best


def validate_runs(export, as_of):
    if type(export.get("history_complete")) is not bool:
        raise ValueError("history_complete must be explicit boolean")
    runs = []
    seen = set()
    for raw in export["runs"]:
        run = dict(raw)
        rid = run["id"]
        if type(rid) is not int or rid <= 0 or rid in seen:
            raise ValueError("invalid or duplicate run id")
        seen.add(rid)
        if run["workflow"] not in {BUILD, HEALTH} or run["event"] not in EVENTS:
            raise ValueError("unexpected workflow or event")
        run["created"] = utc(run["created_at"])
        if run["created"] > as_of:
            raise ValueError("run is after as-of")
        if type(run["logs_available"]) is not bool:
            raise ValueError("logs_available must be boolean")
        if run["download_result"] not in {"success", "failure", "skipped", "unknown", "not_applicable"}:
            raise ValueError("invalid download result")
        if run["workflow"] == HEALTH and run["download_result"] != "not_applicable":
            raise ValueError("health monitor is not a source download")
        if run["workflow"] == BUILD and run["download_result"] == "not_applicable":
            raise ValueError("builder must record download state")
        if run["conclusion"] == "success" and run["download_result"] == "failure":
            raise ValueError("successful run cannot have a terminal download failure")
        if run["workflow"] == HEALTH and run.get("observations"):
            raise ValueError("source incidents belong to the original build, not the monitor")
        if run.get("other_failure") not in {None, "infra", "unknown"}:
            raise ValueError("invalid non-source failure evidence")
        if run.get("health_status") not in {None, "HEALTHY", "RELEASE_STALE"}:
            raise ValueError("unknown health status; normalize as unknown failure")
        run["published"] = None
        if run.get("publication_completed_at"):
            published = utc(run["publication_completed_at"])
            if not (run["workflow"] == BUILD and run["conclusion"] == "success"
                    and run["created"] <= published <= as_of):
                raise ValueError("publication must be a verified successful publish job")
            run["published"] = published
        sources = set()
        for item in run.get("observations", []):
            source = item["source"]
            if source in sources:
                raise ValueError("duplicate source observation in run")
            sources.add(source)
            _, blocking = classify(source, item["kind"])
            if blocking and run["conclusion"] == "success":
                raise ValueError("blocking source failure cannot be a successful run")
            if (source in MANDATORY and item["kind"] == "fetch_failed"
                    and run["download_result"] != "failure"):
                raise ValueError("terminal fetch requires failed download step")
        runs.append(run)
    return sorted(runs, key=lambda row: (row["created"], row["id"]))


def analyze(export, as_of):
    """Analyze normalized evidence, not speculative attribution from run conclusions."""
    as_of = utc(as_of) if isinstance(as_of, str) else as_of
    runs = validate_runs(export, as_of)
    incidents = []
    for run in runs:
        def record(category, source=None, blocking=False, recovered=False, run_id=run["id"]):
            incidents.append({"run_id": run_id, "source": source, "category": category,
                              "blocking": blocking, "recovered": recovered})

        if not run["logs_available"]:
            record(UNKNOWN)
            continue
        for item in sorted(run.get("observations", []), key=lambda row: row["source"]):
            category, blocking = classify(item["source"], item["kind"])
            record(category, item["source"], blocking, item["kind"] in RECOVERED)
        if run.get("other_failure") == "infra":
            record(INFRA, blocking=run["conclusion"] != "success")
        elif run.get("other_failure") == "unknown":
            record(UNKNOWN)
        if run.get("health_status") == "RELEASE_STALE":
            record(NONBLOCKING)
        if run["conclusion"] != "success" and not any(
            row["run_id"] == run["id"] and row["blocking"] for row in incidents
        ) and not any(row["run_id"] == run["id"] and row["category"] == UNKNOWN for row in incidents):
            record(UNKNOWN)

    builds = [run for run in runs if run["workflow"] == BUILD]
    scheduled = [run for run in builds if run["event"] == "schedule"]
    publications = sorted((run["published"], run["id"]) for run in builds if run["published"] is not None)
    gaps = [(int((right[0] - left[0]).total_seconds()), left, right)
            for left, right in zip(publications, publications[1:])]
    max_gap = max(gaps, default=None)
    episodes = []
    # A prolonged outage requires a measured >48h publication gap, at least two
    # consecutive scheduled failures of the same source, and no competing cause.
    # Semantic drift, recovered mirrors, unknown evidence and unrelated failures
    # can never create cache-eligible episodes.
    for seconds, left, right in gaps:
        if seconds <= MAX_GAP_SECONDS:
            continue
        between = [run for run in builds if left[0] < run["created"] < right[0]
                   and run["id"] != right[1]]
        scheduled_between = [run for run in between if run["event"] == "schedule"]
        failures = {run["id"] for run in between if run["conclusion"] != "success"}
        if len(scheduled_between) < 2 or not failures:
            continue
        for source in sorted(MANDATORY):
            source_failures = {row["run_id"] for row in incidents if row["source"] == source
                               and row["category"] == TRANSIENT and row["blocking"]}
            if not all(run["id"] in source_failures for run in scheduled_between):
                continue
            if not failures <= source_failures:
                continue
            if any(row["run_id"] in failures and (row["category"] == UNKNOWN or
                   (row["blocking"] and row["source"] != source)) for row in incidents):
                continue
            episodes.append({"source": source, "gap_seconds": seconds,
                             "before_run_id": left[1], "after_run_id": right[1],
                             "scheduled_run_ids": [run["id"] for run in scheduled_between]})
            for row in incidents:
                if row["source"] == source and row["run_id"] in failures and row["blocking"]:
                    row["category"] = PROLONGED

    category_counts = {category: 0 for category in CATEGORIES}
    category_counts.update(Counter(row["category"] for row in incidents))
    live = [run for run in builds if run["logs_available"] and run["download_result"] in {"success", "failure"}]
    known_builds = [run for run in builds if run["logs_available"]]
    statistics = {}
    for source in sorted(MANDATORY | GUARD | ADVISORY):
        source_role = role(source)
        rows = [row for row in incidents if row["source"] == source]
        blocking = {row["run_id"] for row in rows if row["blocking"]}
        recovered = {row["run_id"] for row in rows if row["recovered"]}
        # A semantic gate can reject a pending generation without a new download.
        # Include explicitly observed source incidents in the mandatory denominator.
        denominator = (len({run["id"] for run in live} | {row["run_id"] for row in rows})
                       if source_role == "mandatory" else len(known_builds))
        source_counts = {category: 0 for category in CATEGORIES}
        source_counts.update(Counter(row["category"] for row in rows))
        statistics[source] = {
            "role": source_role, "analyzed_runs": denominator,
            "blocking_failures": len(blocking), "recovered_runs": len(recovered),
            "failure_rate": len(blocking) / denominator if denominator else None,
            "retry_recovery_rate": len(recovered) / denominator if denominator else None,
            "max_consecutive_failed_scheduled_runs": longest(run["id"] in blocking for run in scheduled),
            "max_attributed_publication_gap_seconds": max(
                (row["gap_seconds"] for row in episodes if row["source"] == source), default=0),
            "categories": source_counts,
        }

    duration = (runs[-1]["created"] - runs[0]["created"]).total_seconds() if runs else 0
    leading = int((publications[0][0] - runs[0]["created"]).total_seconds()) if publications else None
    trailing = int((as_of - publications[-1][0]).total_seconds()) if publications else None
    adequate = (export["history_complete"] and duration >= MIN_DAYS * 86400
                and len(scheduled) >= MIN_SCHEDULED and len(publications) >= 2
                and not category_counts[UNKNOWN]
                and all(run["download_result"] != "unknown" for run in builds))
    repeated = Counter(row["source"] for row in episodes)
    if adequate and any(count >= 2 for count in repeated.values()):
        verdict = "RECOMMEND_BOUNDED_CACHE"
    elif (adequate and max_gap[0] <= MAX_GAP_SECONDS and trailing <= MAX_GAP_SECONDS
          and leading <= MAX_GAP_SECONDS):
        verdict = "CLOSE_AS_ACCEPTED_RISK"
    else:
        verdict = "INSUFFICIENT_OBSERVATION_WINDOW"
    return {
        "as_of": stamp(as_of), "window_start_utc": stamp(runs[0]["created"]) if runs else None,
        "window_end_utc": stamp(runs[-1]["created"]) if runs else None,
        "history_complete": export["history_complete"], "analyzed_runs": len(runs),
        "build_runs": len(builds), "live_download_runs": len(live),
        "scheduled_runs": len(scheduled), "logs_unavailable_runs": sum(not run["logs_available"] for run in runs),
        "failed_runs": sum(run["conclusion"] != "success" for run in runs),
        "verified_publications": len(publications), "category_counts": category_counts,
        "max_consecutive_failed_scheduled_runs": longest(run["conclusion"] != "success" for run in scheduled),
        "max_publication_gap_seconds": max_gap[0] if max_gap else None,
        "max_publication_gap_hours": max_gap[0] / 3600 if max_gap else None,
        "max_gap_run_ids": [max_gap[1][1], max_gap[2][1]] if max_gap else [],
        "leading_observation_gap_seconds": leading,
        "trailing_publication_age_seconds": trailing, "prolonged_episodes": episodes,
        "sources": statistics, "incidents": incidents, "recommendation": verdict,
    }


def render_json(report):
    return json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def render_markdown(report):
    lines = ["# Wave 10B source failure audit", "", f"As of: {report['as_of']}",
             f"Window: {report['window_start_utc']} — {report['window_end_utc']}",
             f"Runs: {report['analyzed_runs']}; unavailable logs: {report['logs_unavailable_runs']}",
             f"Verified publications: {report['verified_publications']}; maximum gap (seconds): "
             f"{report['max_publication_gap_seconds']}",
             f"Recommendation: **{report['recommendation']}**", "", "| Category | Incidents |", "|---|---:|"]
    lines.extend(f"| {name} | {report['category_counts'][name]} |" for name in CATEGORIES)
    lines.extend(["", "Rates use live download runs plus explicit source incidents for mandatory inputs,",
                  "and logged build runs for other roles; not individual HTTP attempts.", "",
                  "| Source | Role | Runs | Blocking rate | Recovered rate | Max streak |",
                  "|---|---|---:|---:|---:|---:|"])
    for source, stats in sorted(report["sources"].items()):
        failure_rate = "N/A" if stats["failure_rate"] is None else f"{stats['failure_rate']:.2%}"
        retry_rate = "N/A" if stats["retry_recovery_rate"] is None else f"{stats['retry_recovery_rate']:.2%}"
        lines.append(f"| {source} | {stats['role']} | {stats['analyzed_runs']} | "
                     f"{stats['blocking_failures']} ({failure_rate}) | {stats['recovered_runs']} ({retry_rate}) | "
                     f"{stats['max_consecutive_failed_scheduled_runs']} |")
    return "\n".join(lines) + "\n"


def api_get(repo, path, params=None):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("expected owner/repository")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/repos/{repo}/{path}"
    if params:
        url += "?" + urlencode(params)
    with urlopen(Request(url, headers=headers, method="GET"), timeout=30) as response:
        return json.load(response)


def collect_metadata(repo, start, as_of, get=api_get):
    """GET-only metadata export; no logs/jobs inspected, hence no source attribution."""
    start, as_of = utc(start), utc(as_of)
    if start > as_of:
        raise ValueError("window start is after as-of")
    workflows = {get(repo, f"actions/workflows/{name}")["id"]: name for name in (BUILD, HEALTH)}
    rows = {}
    complete = True
    for event in sorted(EVENTS):
        page = 1
        retrieved = 0
        total = None
        while True:
            result = get(repo, "actions/runs", {"event": event, "branch": "main", "per_page": 100,
                                                "page": page, "created": f"{stamp(start)}..{stamp(as_of)}"})
            if total is None:
                total = result["total_count"]
            if result["total_count"] != total:
                complete = False
            batch = result["workflow_runs"]
            retrieved += len(batch)
            for run in batch:
                if run["workflow_id"] not in workflows or not start <= utc(run["created_at"]) <= as_of:
                    continue
                if run["id"] in rows:
                    complete = False
                rows[run["id"]] = {"id": run["id"], "workflow": workflows[run["workflow_id"]],
                                   "event": event, "created_at": run["created_at"],
                                   "conclusion": run.get("conclusion") or "unknown",
                                   "logs_available": False, "download_result": "unknown" if
                                   workflows[run["workflow_id"]] == BUILD else "not_applicable"}
            if retrieved >= total or not batch or page >= 10:
                complete = complete and retrieved == total
                break
            page += 1
    return {"history_complete": complete, "runs": sorted(rows.values(), key=lambda row: row["id"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--input", type=Path, help="normalized JSON evidence export")
    mode.add_argument("--collect-metadata", action="store_true", help="GET-only, no log attribution")
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--window-start")
    parser.add_argument("--repo", default="SpeedeMiner/Geoip-ru-server")
    parser.add_argument("--export-out", type=Path)
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--md-out", type=Path, required=True)
    args = parser.parse_args()
    as_of = utc(args.as_of)
    if args.collect_metadata:
        start = args.window_start or stamp(as_of - timedelta(days=90))
        export = collect_metadata(args.repo, start, args.as_of)
    else:
        export = json.loads(args.input.read_text(encoding="utf-8"))
    report = analyze(export, as_of)
    if args.export_out:
        args.export_out.write_text(render_json(export), encoding="utf-8")
    args.json_out.write_text(render_json(report), encoding="utf-8")
    args.md_out.write_text(render_markdown(report), encoding="utf-8")


if __name__ == "__main__":
    main()
