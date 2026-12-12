#!/usr/bin/env python3
"""Authoritative persistent state synchronization on a dedicated service branch.

Stores v42 research, findings, review, production health, and audit baseline state
on an isolated service branch (default: ``v42-maintenance-state``) with optimistic
concurrency (fetch + deterministic semantic merge + non-force push with bounded
retry + remote SHA verification + corruption diagnostics/recovery).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from v42_asn_research import atomic_write
from v42_hold import recovery_watermark, utc

DEFAULT_STATE_BRANCH = "v42-maintenance-state"
STATE_FILES = (
    "v42-asn-research-state.json",
    "v42-findings-state.json",
    "v42-review-state.json",
    "v42-maintenance-actions-state.json",
    "v42-production-health-state.json",
    "asn_audit_prev.json",
    "dns_bgp_audit_prev.json",
)

CONFIRMED_INCLUSION_STATUSES = frozenset({"PUBLISHED", "PUBLICATION_PENDING", "ADMITTED"})


class StateCorruptionError(RuntimeError):
    """Raised when persistent state JSON is corrupted and cannot be safely recovered."""


def _run_git(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=merged_env,
        text=True,
        capture_output=True,
        check=check,
    )


def _remote_branch_sha(repo_dir: Path, remote: str, branch: str, env: dict[str, str] | None = None) -> str:
    proc = _run_git(["ls-remote", "--heads", remote, branch], cwd=repo_dir, env=env, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    return proc.stdout.strip().splitlines()[0].split()[0].strip()


def _remote_branch_exists(repo_dir: Path, remote: str, branch: str, env: dict[str, str] | None = None) -> bool:
    return bool(_remote_branch_sha(repo_dir, remote, branch, env=env))


def _load_json_strict(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Parse JSON strictly; returns (data, None) on valid dict, (None, None) if missing, (None, err) on corruption."""
    if not path.is_file():
        return None, None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"read_error:{exc}"
    if not raw.strip():
        return None, "empty_file"
    try:
        data = json.loads(raw)
    except ValueError as exc:
        return None, f"json_decode_error:{exc}"
    if not isinstance(data, dict):
        return None, f"non_object_json:{type(data).__name__}"
    return data, None


def _recover_file_from_git_history(
    repo_dir: Path,
    ref: str,
    rel_path: str,
    *,
    max_depth: int = 10,
    git_env: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Walk recent commits on ``ref`` to recover the latest valid JSON for ``rel_path``."""
    log_proc = _run_git(
        ["log", f"-n{max_depth}", "--format=%H", ref, "--", rel_path],
        cwd=repo_dir,
        env=git_env,
        check=False,
    )
    if log_proc.returncode != 0:
        return None
    for sha in log_proc.stdout.splitlines():
        sha = sha.strip()
        if not sha:
            continue
        show_proc = _run_git(["show", f"{sha}:{rel_path}"], cwd=repo_dir, env=git_env, check=False)
        if show_proc.returncode != 0 or not show_proc.stdout.strip():
            continue
        try:
            data = json.loads(show_proc.stdout)
            if isinstance(data, dict):
                return data
        except ValueError:
            continue
    return None


def _merge_handle_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Reconcile versioned handle_states with tombstones so completed handles are never resurrected."""
    def extract(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        raw_hs = state.get("handle_states")
        if isinstance(raw_hs, dict):
            for h_key, val in raw_hs.items():
                if isinstance(val, dict):
                    entry = dict(val)
                    entry.setdefault("handle", h_key)
                    entry.setdefault("version", 0)
                    entry.setdefault("status", "pending")
                    out[str(h_key)] = entry
        for item in (state.get("retry_handles") or []):
            if isinstance(item, dict) and item.get("handle"):
                h_key = str(item["handle"])
                if h_key not in out:
                    out[h_key] = {
                        **item,
                        "status": item.get("status") or "retry",
                        "version": int(item.get("version") or 0),
                        "updated_at": str(item.get("updated_at") or item.get("failed_at") or ""),
                    }
        for item in (state.get("skipped_handles") or []):
            if isinstance(item, dict) and item.get("handle"):
                h_key = str(item["handle"])
                if h_key not in out:
                    out[h_key] = {
                        **item,
                        "status": "permanently_skipped",
                        "version": int(item.get("version") or 0),
                        "updated_at": str(item.get("updated_at") or item.get("skipped_at") or ""),
                    }
        return out

    r_map = extract(remote_state)
    l_map = extract(local_state)
    status_rank = {
        "permanently_skipped": 4,
        "completed": 3,
        "deferred": 2,
        "retry": 1,
        "pending": 0,
    }
    merged_hs: dict[str, dict[str, Any]] = {}
    for h_key in sorted(set(r_map) | set(l_map)):
        r_e = r_map.get(h_key)
        l_e = l_map.get(h_key)
        if r_e is None and l_e is not None:
            merged_hs[h_key] = dict(l_e)
        elif l_e is None and r_e is not None:
            merged_hs[h_key] = dict(r_e)
        elif r_e is not None and l_e is not None:
            r_key = (int(r_e.get("version") or 0), str(r_e.get("updated_at") or ""), status_rank.get(str(r_e.get("status") or ""), 0))
            l_key = (int(l_e.get("version") or 0), str(l_e.get("updated_at") or ""), status_rank.get(str(l_e.get("status") or ""), 0))
            merged_hs[h_key] = dict(l_e if l_key >= r_key else r_e)

    retry_handles = [
        merged_hs[k]
        for k in sorted(merged_hs)
        if merged_hs[k].get("status") in {"retry", "deferred"}
    ]
    skipped_handles = [
        merged_hs[k]
        for k in sorted(merged_hs)
        if merged_hs[k].get("status") == "permanently_skipped"
    ]
    return merged_hs, retry_handles, skipped_handles


def _merge_cursor(
    r_val: Any,
    r_meta: Any,
    l_val: Any,
    l_meta: Any,
    r_state_ver: int,
    l_state_ver: int,
    r_upd: str,
    l_upd: str,
) -> tuple[int, dict[str, Any]]:
    """Merge cyclic cursor using cycle_generation, processed_count, state_version, and updated_at."""
    rm = dict(r_meta) if isinstance(r_meta, dict) else {}
    lm = dict(l_meta) if isinstance(l_meta, dict) else {}
    if rm or lm:
        r_key = (
            int(rm.get("cycle_generation") or 0),
            int(rm.get("processed_count") or 0),
            int(rm.get("state_version") or r_state_ver),
            str(rm.get("updated_at") or r_upd),
        )
        l_key = (
            int(lm.get("cycle_generation") or 0),
            int(lm.get("processed_count") or 0),
            int(lm.get("state_version") or l_state_ver),
            str(lm.get("updated_at") or l_upd),
        )
        if l_key >= r_key:
            idx = int(lm["index"]) if "index" in lm else int(l_val or 0)
            return idx, lm
        idx = int(rm["index"]) if "index" in rm else int(r_val or 0)
        return idx, rm

    # Fallback when no structured metadata exists: prefer newer state_version / updated_at, never numeric max(cursor)
    if (l_state_ver, l_upd) >= (r_state_ver, r_upd):
        return int(l_val or 0), {}
    return int(r_val or 0), {}


def merge_research_states(
    remote_state: dict[str, Any],
    local_state: dict[str, Any],
    *,
    admitted_registry_asns: set[int] | None = None,
) -> dict[str, Any]:
    """Deterministically reconcile two research state dicts without losing progress or resurrecting handles."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)

    r_ver = int(remote_state.get("state_version") or 0)
    l_ver = int(local_state.get("state_version") or 0)
    r_upd = str(remote_state.get("updated_at") or "")
    l_upd = str(local_state.get("updated_at") or "")

    merged = dict(local_state if (l_ver, l_upd) >= (r_ver, r_upd) else remote_state)
    merged["schema"] = local_state.get("schema") or remote_state.get("schema") or "v42-asn-research-state-v1"
    merged["rules_version"] = local_state.get("rules_version") or remote_state.get("rules_version")
    merged["state_version"] = max(r_ver, l_ver) + 1
    merged["updated_at"] = max(r_upd, l_upd)

    # Cyclic cursors (never compare raw cursor integers)
    disc_idx, disc_meta = _merge_cursor(
        remote_state.get("discovery_cursor"),
        remote_state.get("discovery_cursor_meta"),
        local_state.get("discovery_cursor"),
        local_state.get("discovery_cursor_meta"),
        r_ver,
        l_ver,
        r_upd,
        l_upd,
    )
    merged["discovery_cursor"] = disc_idx
    if disc_meta:
        merged["discovery_cursor_meta"] = disc_meta

    res_idx, res_meta = _merge_cursor(
        remote_state.get("research_cursor"),
        remote_state.get("research_cursor_meta"),
        local_state.get("research_cursor"),
        local_state.get("research_cursor_meta"),
        r_ver,
        l_ver,
        r_upd,
        l_upd,
    )
    merged["research_cursor"] = res_idx
    if res_meta:
        merged["research_cursor_meta"] = res_meta

    merged["known_discovery_units"] = sorted(
        set(str(u) for u in (remote_state.get("known_discovery_units") or []))
        | set(str(u) for u in (local_state.get("known_discovery_units") or []))
    )

    # Versioned handle_states with tombstones
    handle_states, retry_handles, skipped_handles = _merge_handle_states(remote_state, local_state)
    merged["handle_states"] = handle_states
    merged["retry_handles"] = retry_handles
    merged["skipped_handles"] = skipped_handles

    # Merge candidates by recency + version, allowing legitimate transitions while protecting confirmed inclusions
    r_cands = remote_state.get("candidates") or {}
    l_cands = local_state.get("candidates") or {}
    all_keys = sorted(set(r_cands) | set(l_cands), key=lambda k: (0, int(k)) if k.isdigit() else (1, k))
    out_cands: dict[str, Any] = {}
    tiebreak_rank = {
        "PUBLISHED": 6,
        "PUBLICATION_PENDING": 5,
        "ADMITTED": 4,
        "PR_CREATED": 3,
        "AUTO_APPROVED": 2,
        "CI_FAILED": 2,
        "RECHECK_PENDING": 2,
        "CORRECTIVE_RESEARCH": 2,
        "RESEARCH_PENDING": 1,
        "NEW": 0,
    }
    for key in all_keys:
        r_e = r_cands.get(key)
        l_e = l_cands.get(key)
        if r_e is None:
            winner = dict(l_e)
        elif l_e is None:
            winner = dict(r_e)
        else:
            r_ts = max(
                str(r_e.get("state_changed_at") or ""),
                str(r_e.get("last_researched_at") or ""),
                str(r_e.get("first_seen_at") or ""),
            )
            l_ts = max(
                str(l_e.get("state_changed_at") or ""),
                str(l_e.get("last_researched_at") or ""),
                str(l_e.get("first_seen_at") or ""),
            )
            r_cver = int(r_e.get("state_version") or 0)
            l_cver = int(l_e.get("state_version") or 0)
            if (l_cver, l_ts) > (r_cver, r_ts):
                newer, older = l_e, r_e
            elif (r_cver, r_ts) > (l_cver, l_ts):
                newer, older = r_e, l_e
            else:
                r_rank = tiebreak_rank.get(str(r_e.get("lifecycle_status") or ""), 0)
                l_rank = tiebreak_rank.get(str(l_e.get("lifecycle_status") or ""), 0)
                newer, older = (l_e, r_e) if l_rank >= r_rank else (r_e, l_e)

            newer_st = str(newer.get("lifecycle_status") or "")
            older_st = str(older.get("lifecycle_status") or "")
            allow_regression = bool(
                newer.get("corrective_reason")
                or newer.get("infrastructure_changed")
                or newer.get("registry_verified")
                or newer_st in CONFIRMED_INCLUSION_STATUSES
                or newer_st == "CORRECTIVE_RESEARCH"
            )
            if older_st in CONFIRMED_INCLUSION_STATUSES and not allow_regression:
                winner = dict(older)
            else:
                winner = dict(newer)

            winner["evidence_sources"] = sorted(
                set(r_e.get("evidence_sources") or []) | set(l_e.get("evidence_sources") or [])
            )
            winner["discovery_reasons"] = sorted(
                set(r_e.get("discovery_reasons") or []) | set(l_e.get("discovery_reasons") or [])
            )

        if admitted_registry_asns and key.isdigit() and int(key) in admitted_registry_asns:
            if winner.get("lifecycle_status") not in (CONFIRMED_INCLUSION_STATUSES | {"CORRECTIVE_RESEARCH"}):
                winner["lifecycle_status"] = "ADMITTED"
        out_cands[key] = winner
    merged["candidates"] = out_cands

    # Merge admission_batches by recency (without stale status overriding newer CI_FAILED/RECHECK_PENDING)
    r_batches = remote_state.get("admission_batches") or {}
    l_batches = local_state.get("admission_batches") or {}
    out_batches: dict[str, Any] = {}
    for bid in sorted(set(r_batches) | set(l_batches)):
        r_b = r_batches.get(bid)
        l_b = l_batches.get(bid)
        if r_b is None:
            out_batches[bid] = l_b
        elif l_b is None:
            out_batches[bid] = r_b
        else:
            r_bt = str(r_b.get("updated_at") or r_b.get("created_at") or "")
            l_bt = str(l_b.get("updated_at") or l_b.get("created_at") or "")
            if str(r_b.get("status") or "") == "PUBLISHED" and str(l_b.get("status") or "") != "PUBLISHED" and r_bt >= l_bt:
                out_batches[bid] = dict(r_b)
            elif str(l_b.get("status") or "") == "PUBLISHED" and str(r_b.get("status") or "") != "PUBLISHED" and l_bt >= r_bt:
                out_batches[bid] = dict(l_b)
            else:
                out_batches[bid] = dict(l_b if l_bt >= r_bt else r_b)
    merged["admission_batches"] = out_batches
    return merged


def merge_production_health_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge persistent production health state without resetting retry budgets."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    r_upd = str(remote_state.get("updated_at") or "")
    l_upd = str(local_state.get("updated_at") or "")
    merged = dict(local_state if l_upd >= r_upd else remote_state)
    merged["state_version"] = max(int(remote_state.get("state_version") or 0), int(local_state.get("state_version") or 0)) + 1

    r_rel = remote_state.get("last_healthy_release") or {}
    l_rel = local_state.get("last_healthy_release") or {}
    if r_rel or l_rel:
        merged["last_healthy_release"] = (
            l_rel if str(l_rel.get("verified_at") or "") >= str(r_rel.get("verified_at") or "") else r_rel
        )

    r_inc = remote_state.get("active_incident")
    l_inc = local_state.get("active_incident")
    if isinstance(r_inc, dict) and isinstance(l_inc, dict) and r_inc.get("fingerprint") == l_inc.get("fingerprint"):
        inc = dict(l_inc if l_upd >= r_upd else r_inc)
        inc["retry_count"] = max(int(r_inc.get("retry_count") or 0), int(l_inc.get("retry_count") or 0))
        inc["cdn_repair_count"] = max(int(r_inc.get("cdn_repair_count") or 0), int(l_inc.get("cdn_repair_count") or 0))
        merged["active_incident"] = inc

    hist_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for item in [*(remote_state.get("history") or []), *(local_state.get("history") or [])]:
        if isinstance(item, dict):
            key = (str(item.get("fingerprint") or ""), str(item.get("resolved_at") or item.get("updated_at") or ""))
            hist_by_key[key] = item
    merged["history"] = sorted(
        hist_by_key.values(),
        key=lambda x: str(x.get("resolved_at") or x.get("updated_at") or ""),
    )[-20:]
    return merged


def merge_findings_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge findings lifecycle state, corrective actions, and incidents."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    merged = dict(remote_state)
    merged["schema"] = local_state.get("schema") or remote_state.get("schema") or "v42-findings-state-v1"
    merged["rules_version"] = local_state.get("rules_version") or remote_state.get("rules_version")
    merged["state_version"] = max(int(remote_state.get("state_version") or 0), int(local_state.get("state_version") or 0)) + 1
    merged["updated_at"] = max(str(remote_state.get("updated_at") or ""), str(local_state.get("updated_at") or ""))

    r_items = remote_state.get("findings") or {}
    l_items = local_state.get("findings") or {}
    out: dict[str, Any] = {}
    for fid in sorted(set(r_items) | set(l_items)):
        r_f = r_items.get(fid)
        l_f = l_items.get(fid)
        if r_f is None:
            out[fid] = dict(l_f)
        elif l_f is None:
            out[fid] = dict(r_f)
        else:
            r_key = (str(r_f.get("last_researched") or r_f.get("last_seen") or ""), int(r_f.get("attempts") or 0), 0 if r_f.get("status") == "INVESTIGATING" else 1)
            l_key = (str(l_f.get("last_researched") or l_f.get("last_seen") or ""), int(l_f.get("attempts") or 0), 0 if l_f.get("status") == "INVESTIGATING" else 1)
            chosen = dict(l_f if l_key >= r_key else r_f)
            first_seen = min(
                [s for s in (r_f.get("first_seen"), l_f.get("first_seen")) if s],
                default="",
            )
            if first_seen:
                chosen["first_seen"] = first_seen
            if not chosen.get("pr_number"):
                chosen["pr_number"] = l_f.get("pr_number") or r_f.get("pr_number")
            out[fid] = chosen
    merged["findings"] = out

    # Merge corrective_actions
    r_acts = remote_state.get("corrective_actions") or {}
    l_acts = local_state.get("corrective_actions") or {}
    out_acts: dict[str, Any] = {}
    for aid in sorted(set(r_acts) | set(l_acts)):
        r_a = r_acts.get(aid)
        l_a = l_acts.get(aid)
        if r_a is None:
            out_acts[aid] = dict(l_a)
        elif l_a is None:
            out_acts[aid] = dict(r_a)
        else:
            out_acts[aid] = dict(l_a if str(l_a.get("updated_at") or "") >= str(r_a.get("updated_at") or "") else r_a)
    merged["corrective_actions"] = out_acts

    # Deduplicate incidents
    inc_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for inc in [*(remote_state.get("incidents") or []), *(local_state.get("incidents") or [])]:
        if isinstance(inc, dict):
            key = (f"{inc.get('subject')}:{inc.get('type')}", str(inc.get("detected_at") or ""))
            inc_by_key[key] = inc
    merged["incidents"] = sorted(inc_by_key.values(), key=lambda x: str(x.get("detected_at") or ""))[-100:]
    return merged


# A missing/invalid anchor on an already failed legacy entry is sticky unknown.
# It must never be converted into a new 48-hour routing authorization.
_RETENTION_RETRYABLE = frozenset({"EVIDENCE_INSUFFICIENT", "SOURCE_UNAVAILABLE"})


def retention_failure_anchor(entry: dict[str, Any]) -> tuple[bool, str | None]:
    """Return (failure observed, canonical UTC anchor or unknown)."""
    recovered = None
    if "hold_recovery" in entry:
        try:
            recovered = recovery_watermark(entry)
        except (ValueError, TypeError, AttributeError):
            return True, None
    if "first_failed_at" in entry:
        try:
            parsed = utc(entry["first_failed_at"])
            checked = utc(entry.get("checked_at"))
        except (ValueError, TypeError, AttributeError):
            return True, None
        if parsed > checked:
            return True, None
        if recovered is not None and parsed <= recovered:
            # A known old epoch cannot be reopened by a stale writer.
            return False, None
        return True, parsed.isoformat()
    if entry.get("hold_failure_state") == "NO_FAILURE":
        if recovered is not None:
            return False, None
        # Explicit neutral observations before any known failure are not
        # legacy missing-anchor failures. Only the scheduler's bound clock
        # and neutral status can distinguish them from untyped old rows.
        if entry.get("status") in {"UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE"}:
            try:
                if utc(entry.get("effective_as_of")) == utc(entry.get("checked_at")):
                    return False, None
            except (ValueError, TypeError, AttributeError):
                return True, None
    if entry.get("decision") in _RETENTION_RETRYABLE or entry.get("status") == "SOURCE_UNAVAILABLE" or any(
        isinstance(item, dict) and (
            item.get("decision") in _RETENTION_RETRYABLE or item.get("status") == "SOURCE_UNAVAILABLE"
        )
        for item in (entry.get("history") or [])
    ):
        return True, None
    if entry.get("retention_state") == "HOLD" or entry.get("hold_failure_state") not in (None, "NO_FAILURE"):
        return True, None
    return False, None


def merge_retention_failure_anchor(remote: dict[str, Any], local: dict[str, Any]) -> dict[str, Any]:
    """Merge exact-scope failure epochs and durable recovery watermarks.

    A valid recovery eclipses only failures at or before its evidence instant.
    Unknown/malformed failures newer than that evidence remain fail closed.
    """
    entries = (remote, local)
    markers = []
    for entry in entries:
        if "hold_recovery" in entry:
            try:
                markers.append((recovery_watermark(entry), entry["hold_recovery"]))
            except (ValueError, TypeError, AttributeError):
                return {"first_failed_at": None}
    if markers:
        recovered, marker = max(markers, key=lambda item: (
            item[0], utc(item[1]["confirmed_at"]), json.dumps(item[1], sort_keys=True),
        ))
        result = {"hold_recovery": marker}
    else:
        recovered, result = None, {}
    anchors = []
    for entry in entries:
        observed, anchor = retention_failure_anchor(entry)
        if not observed:
            continue
        if anchor is None:
            try:
                if recovered is not None and utc(entry.get("checked_at")) <= recovered:
                    continue
            except (ValueError, TypeError, AttributeError):
                pass
            return {**result, "first_failed_at": None}
        if recovered is None or utc(anchor) > recovered:
            anchors.append(anchor)
    if anchors:
        result["first_failed_at"] = min(anchors, key=utc)
    return result


def merge_review_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge v42-review-state.json entries by checked_at, preserving sticky legacy completion."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    merged = dict(remote_state)
    merged["schema"] = local_state.get("schema") or remote_state.get("schema") or "v42-review-state-v1"
    merged["state_version"] = max(int(remote_state.get("state_version") or 0), int(local_state.get("state_version") or 0)) + 1
    merged["updated_at"] = max(str(remote_state.get("updated_at") or ""), str(local_state.get("updated_at") or ""))

    r_ent = remote_state.get("entries") or {}
    l_ent = local_state.get("entries") or {}
    out: dict[str, Any] = {}
    for key in sorted(set(r_ent) | set(l_ent)):
        r_v = r_ent.get(key)
        l_v = l_ent.get(key)
        if r_v is None:
            out[key] = dict(l_v)
            continue
        if l_v is None:
            out[key] = dict(r_v)
            continue

        r_hist_done = key.startswith("v41-legacy-retention.tsv:") and r_v.get("status") == "HISTORICAL_REVIEW_COMPLETED"
        l_hist_done = key.startswith("v41-legacy-retention.tsv:") and l_v.get("status") == "HISTORICAL_REVIEW_COMPLETED"
        if r_hist_done and not l_hist_done:
            chosen = dict(r_v)
        elif l_hist_done and not r_hist_done:
            chosen = dict(l_v)
        else:
            r_ts = str(r_v.get("checked_at") or "")
            l_ts = str(l_v.get("checked_at") or "")
            if key.startswith("v41-temporary-release-retention.tsv:"):
                try:
                    chosen = dict(l_v if utc(l_ts) >= utc(r_ts) else r_v)
                except (ValueError, TypeError, AttributeError):
                    # A corrupt clock is not an opportunity to renew HOLD.
                    chosen = dict(l_v if l_ts >= r_ts else r_v)
            else:
                chosen = dict(l_v if l_ts >= r_ts else r_v)

        if key.startswith("v41-temporary-release-retention.tsv:"):
            scope = key.split(":", 1)[1]
            # New recovery markers are exact-scope; never import a HOST or
            # another PREFIX's proof into this key.
            invalid_scope = any(
                ("prefix" in entry or "hold_recovery" in entry) and entry.get("prefix") != scope
                for entry in (r_v, l_v)
            )
            epoch = ({"first_failed_at": None} if invalid_scope else
                     merge_retention_failure_anchor(r_v, l_v))
            chosen.pop("first_failed_at", None)
            chosen.pop("hold_recovery", None)
            chosen.update(epoch)
            if "hold_recovery" in epoch and "first_failed_at" not in epoch:
                chosen.update(hold_failure_state="NO_FAILURE", hold_age_hours=None,
                              hold_remaining_hours=None, hold_window_open=False,
                              hold_authorized=False)
                if chosen.get("status") == "GLOBAL_GUARD_CONFLICT":
                    chosen["retention_state"] = "REVOKED"
                elif chosen.get("decision") != "REMOVE_STALE":
                    chosen["retention_state"] = "INDEPENDENT_DIRECT"
            elif "first_failed_at" in epoch:
                # Recompute derived clock fields from the selected checked_at,
                # not wall time or another worker's later anchor.
                try:
                    age = utc(chosen.get("checked_at")) - utc(epoch["first_failed_at"])
                    if age < timedelta(0):
                        raise ValueError("future failure anchor")
                    chosen.update(
                        hold_failure_state="FAILURE_WINDOW_OPEN" if age <= timedelta(hours=48)
                        else "FAILURE_WINDOW_EXPIRED",
                        hold_age_hours=age.total_seconds() / 3600,
                        hold_remaining_hours=max(0.0, (timedelta(hours=48) - age).total_seconds() / 3600),
                    )
                except (ValueError, TypeError, AttributeError):
                    chosen.update(hold_failure_state="INVALID_HOLD_STATE", hold_age_hours=None,
                                  hold_remaining_hours=None, hold_authorized=False, hold_window_open=False)

        hist_map: dict[tuple[str, str], dict[str, Any]] = {}
        for item in (r_v.get("history") or []) + (l_v.get("history") or []):
            if isinstance(item, dict):
                hk = (str(item.get("checked_at") or ""), str(item.get("decision") or ""))
                hist_map[hk] = item
        if hist_map:
            chosen["history"] = [hist_map[k] for k in sorted(hist_map)][:][-20:]
        out[key] = chosen
    merged["entries"] = out
    return merged


def merge_maintenance_actions_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge v42-maintenance-actions-state.json batches and actions."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    merged = dict(remote_state)
    merged["schema"] = local_state.get("schema") or remote_state.get("schema") or "v42-maintenance-actions-v1"
    merged["state_version"] = max(int(remote_state.get("state_version") or 0), int(local_state.get("state_version") or 0)) + 1
    merged["updated_at"] = max(str(remote_state.get("updated_at") or ""), str(local_state.get("updated_at") or ""))

    for section in ("batches", "actions"):
        r_sec = remote_state.get(section) or {}
        l_sec = local_state.get(section) or {}
        out_sec: dict[str, Any] = {}
        for key in sorted(set(r_sec) | set(l_sec)):
            rv = r_sec.get(key)
            lv = l_sec.get(key)
            if rv is None:
                out_sec[key] = dict(lv)
            elif lv is None:
                out_sec[key] = dict(rv)
            else:
                r_ts = str(rv.get("updated_at") or "")
                l_ts = str(lv.get("updated_at") or "")
                out_sec[key] = dict(lv if l_ts >= r_ts else rv)
        merged[section] = out_sec
    return merged


def merge_asn_audit_prev(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge asn_audit_prev.json without letting older runs clobber newer snapshots."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)

    r_ts = str(remote_state.get("generated_at") or "")
    l_ts = str(local_state.get("generated_at") or "")
    newer, older = (local_state, remote_state) if l_ts >= r_ts else (remote_state, local_state)
    merged = dict(newer)

    # Merge monitoring.monitored_asns preserving valid snapshots from older if newer lacks one
    older_snaps: dict[tuple[Any, Any], dict[str, Any]] = {}
    for item in ((older.get("monitoring") or {}).get("monitored_asns") or []):
        if isinstance(item, dict) and item.get("snapshot"):
            older_snaps[(item.get("asn"), item.get("layer"))] = item

    newer_rows = (newer.get("monitoring") or {}).get("monitored_asns") or []
    if newer_rows:
        reconciled_rows: list[dict[str, Any]] = []
        seen_keys: set[tuple[Any, Any]] = set()
        for item in newer_rows:
            if not isinstance(item, dict):
                continue
            k = (item.get("asn"), item.get("layer"))
            seen_keys.add(k)
            if item.get("snapshot"):
                reconciled_rows.append(item)
            elif k in older_snaps:
                reconciled_rows.append(older_snaps[k])
            else:
                reconciled_rows.append(item)
        for k, item in older_snaps.items():
            if k not in seen_keys:
                reconciled_rows.append(item)
        merged["monitoring"] = {**(newer.get("monitoring") or {}), "monitored_asns": reconciled_rows}

    # Merge discovery candidates
    r_disc = remote_state.get("discovery") or {}
    l_disc = local_state.get("discovery") or {}
    if r_disc or l_disc:
        n_disc = dict(newer.get("discovery") or {})
        cand_map: dict[Any, dict[str, Any]] = {}
        for item in (older.get("discovery") or {}).get("candidates") or []:
            if isinstance(item, dict) and "asn" in item:
                cand_map[item["asn"]] = item
        for item in n_disc.get("candidates") or []:
            if isinstance(item, dict) and "asn" in item:
                cand_map[item["asn"]] = item
        if cand_map:
            n_disc["candidates"] = list(cand_map.values())
        merged["discovery"] = n_disc

    return merged


def merge_dns_bgp_audit_prev(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Keep strictly newer dns_bgp_audit_prev.json report."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    r_ts = str(remote_state.get("generated_at") or "")
    l_ts = str(local_state.get("generated_at") or "")
    return dict(local_state if l_ts >= r_ts else remote_state)


def _merge_state_file(name: str, remote_data: dict[str, Any], local_data: dict[str, Any]) -> dict[str, Any]:
    if name == "v42-asn-research-state.json":
        return merge_research_states(remote_data, local_data)
    if name == "v42-findings-state.json":
        return merge_findings_states(remote_data, local_data)
    if name == "v42-review-state.json":
        return merge_review_states(remote_data, local_data)
    if name == "v42-maintenance-actions-state.json":
        return merge_maintenance_actions_states(remote_data, local_data)
    if name == "v42-production-health-state.json":
        return merge_production_health_states(remote_data, local_data)
    if name == "asn_audit_prev.json":
        return merge_asn_audit_prev(remote_data, local_data)
    if name == "dns_bgp_audit_prev.json":
        return merge_dns_bgp_audit_prev(remote_data, local_data)
    return dict(local_data)


def pull_state(
    repo_dir: Path,
    state_dir: Path,
    *,
    branch: str = DEFAULT_STATE_BRANCH,
    remote: str = "origin",
    seed_research_path: Path | None = None,
    allow_corrupted_recovery: bool = False,
    git_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Pull authoritative state files from the service branch into ``state_dir``."""
    state_dir.mkdir(parents=True, exist_ok=True)
    pulled_files: list[str] = []
    corrupted_files: list[str] = []
    recovered_files: list[str] = []
    source = "empty"
    remote_sha = _remote_branch_sha(repo_dir, remote, branch, env=git_env)

    if remote_sha:
        _run_git(["fetch", remote, branch], cwd=repo_dir, env=git_env, check=True)
        source = f"{remote}/{branch}"
        for rel in STATE_FILES:
            proc = _run_git(["show", f"FETCH_HEAD:{rel}"], cwd=repo_dir, env=git_env, check=False)
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            try:
                parsed = json.loads(proc.stdout)
                if not isinstance(parsed, dict):
                    raise ValueError(f"Expected JSON object, got {type(parsed).__name__}")
                atomic_write(state_dir / rel, proc.stdout)
                pulled_files.append(rel)
            except ValueError as exc:
                corrupted_files.append(rel)
                atomic_write(state_dir / f"{rel}.corrupted.bak", proc.stdout)
                if allow_corrupted_recovery:
                    recovered = _recover_file_from_git_history(
                        repo_dir, "FETCH_HEAD", rel, git_env=git_env
                    )
                    if recovered is not None:
                        atomic_write(
                            state_dir / rel,
                            json.dumps(recovered, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                        )
                        recovered_files.append(rel)
                        pulled_files.append(rel)
                        continue
                raise StateCorruptionError(
                    f"Corrupted authoritative state file {rel} on {remote}/{branch} ({exc}); "
                    f"backup saved to {state_dir / (rel + '.corrupted.bak')}"
                ) from exc

    research_dest = state_dir / "v42-asn-research-state.json"
    if not research_dest.is_file() and seed_research_path is not None and seed_research_path.is_file():
        seed_data, seed_err = _load_json_strict(seed_research_path)
        if seed_err is not None or seed_data is None:
            raise StateCorruptionError(f"Corrupted seed research state {seed_research_path}: {seed_err}")
        atomic_write(research_dest, seed_research_path.read_text(encoding="utf-8"))
        pulled_files.append("v42-asn-research-state.json")
        if source == "empty":
            source = f"seed:{seed_research_path.name}"

    return {
        "source": source,
        "remote_sha": remote_sha,
        "files": pulled_files,
        "corrupted_files": corrupted_files,
        "recovered_files": recovered_files,
    }


def push_state(
    repo_dir: Path,
    state_dir: Path,
    *,
    branch: str = DEFAULT_STATE_BRANCH,
    remote: str = "origin",
    message: str = "chore(v42): update persistent maintenance state [skip ci]",
    max_retries: int = 5,
    retry_delay: float = 0.2,
    allow_corrupted_recovery: bool = False,
    git_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Commit and push state files to ``branch`` using optimistic concurrency and remote SHA verification."""
    local_candidates = [name for name in STATE_FILES if (state_dir / name).is_file()]
    if not local_candidates:
        return {"pushed": False, "reason": "no_state_files", "attempts": 0, "persisted_to_remote": False}

    # Strictly validate local JSON files before mutating anything
    valid_local: dict[str, dict[str, Any]] = {}
    corrupted_local: dict[str, str] = {}
    for name in local_candidates:
        data, err = _load_json_strict(state_dir / name)
        if err is not None or data is None:
            corrupted_local[name] = err or "invalid_json"
        else:
            valid_local[name] = data

    remote_exists_initial = _remote_branch_exists(repo_dir, remote, branch, env=git_env)
    if corrupted_local and not remote_exists_initial:
        raise StateCorruptionError(f"Corrupted local state file(s) with no remote fallback: {corrupted_local}")
    if corrupted_local and not valid_local:
        raise StateCorruptionError(f"All local state files are corrupted: {corrupted_local}")

    last_err = ""
    for attempt in range(1, max_retries + 1):
        with tempfile.TemporaryDirectory(prefix="v42-state-wt-") as tmp_wt:
            wt_dir = Path(tmp_wt)
            remote_sha = _remote_branch_sha(repo_dir, remote, branch, env=git_env)
            remote_exists = bool(remote_sha)
            if remote_exists:
                _run_git(["fetch", remote, branch], cwd=repo_dir, env=git_env, check=True)
                _run_git(["worktree", "add", "--detach", str(wt_dir), "FETCH_HEAD"], cwd=repo_dir, env=git_env, check=True)
            else:
                _run_git(["worktree", "add", "--orphan", "-b", branch, str(wt_dir)], cwd=repo_dir, env=git_env, check=True)

            try:
                _run_git(["config", "user.name", "github-actions[bot]"], cwd=wt_dir, env=git_env, check=True)
                _run_git(
                    ["config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"],
                    cwd=wt_dir,
                    env=git_env,
                    check=True,
                )

                # If local file was corrupted but remote has a valid copy, skip corrupted local file to preserve remote
                for c_name, c_err in corrupted_local.items():
                    r_check, r_err = _load_json_strict(wt_dir / c_name)
                    if r_check is None or r_err is not None:
                        raise StateCorruptionError(
                            f"Both local ({c_err}) and remote ({r_err or 'missing'}) are invalid for {c_name}"
                        )

                written_files: list[str] = []
                for name, local_data in valid_local.items():
                    dest = wt_dir / name
                    if dest.is_file():
                        remote_data, r_err = _load_json_strict(dest)
                        if r_err is not None or remote_data is None:
                            if allow_corrupted_recovery:
                                remote_data = _recover_file_from_git_history(
                                    repo_dir, "FETCH_HEAD", name, git_env=git_env
                                )
                            if remote_data is None:
                                raise StateCorruptionError(
                                    f"Corrupted remote state file {name} on {remote}/{branch}: {r_err}"
                                )
                        merged = _merge_state_file(name, remote_data, local_data)
                    else:
                        merged = dict(local_data)
                    serialized = json.dumps(merged, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
                    atomic_write(dest, serialized)
                    written_files.append(name)

                if not written_files:
                    return {
                        "pushed": False,
                        "reason": "no_valid_state_files",
                        "attempts": attempt,
                        "persisted_to_remote": False,
                        "skipped_corrupted_local": sorted(corrupted_local),
                    }

                _run_git(["add", *written_files], cwd=wt_dir, env=git_env, check=True)
                diff_proc = _run_git(["diff", "--cached", "--quiet"], cwd=wt_dir, env=git_env, check=False)
                if diff_proc.returncode == 0:
                    return {
                        "pushed": False,
                        "reason": "no_changes",
                        "attempts": attempt,
                        "persisted_to_remote": True,
                        "confirmed_remote_sha": remote_sha,
                        "skipped_corrupted_local": sorted(corrupted_local),
                    }

                _run_git(["commit", "-m", message], cwd=wt_dir, env=git_env, check=True)
                sha = _run_git(["rev-parse", "HEAD"], cwd=wt_dir, env=git_env, check=True).stdout.strip()
                push_proc = _run_git(
                    ["push", remote, f"HEAD:refs/heads/{branch}"],
                    cwd=wt_dir,
                    env=git_env,
                    check=False,
                )
                if push_proc.returncode == 0:
                    confirmed_sha = _remote_branch_sha(repo_dir, remote, branch, env=git_env)
                    if confirmed_sha != sha:
                        # Verify our commit is at least an ancestor if a concurrent push landed milliseconds later
                        anc = _run_git(["merge-base", "--is-ancestor", sha, confirmed_sha], cwd=repo_dir, env=git_env, check=False)
                        if anc.returncode != 0:
                            last_err = f"Remote SHA mismatch after push: expected {sha}, got {confirmed_sha}"
                            continue
                    # Sync merged files back into local state_dir so local checkpoint matches authoritative remote
                    for name in written_files:
                        shutil.copy2(wt_dir / name, state_dir / name)
                    return {
                        "pushed": True,
                        "commit": sha,
                        "confirmed_remote_sha": confirmed_sha,
                        "persisted_to_remote": True,
                        "attempts": attempt,
                        "skipped_corrupted_local": sorted(corrupted_local),
                    }
                last_err = push_proc.stderr.strip() or push_proc.stdout.strip()
            finally:
                _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_dir, env=git_env, check=False)
                _run_git(["worktree", "prune"], cwd=repo_dir, env=git_env, check=False)
                if not remote_exists:
                    _run_git(["branch", "-D", branch], cwd=repo_dir, env=git_env, check=False)

        if retry_delay > 0 and attempt < max_retries:
            time.sleep(min(retry_delay * attempt, 2.0))

    raise RuntimeError(f"Failed to push persistent state to {remote}/{branch} after {max_retries} attempts: {last_err}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("pull", "push"):
        p = sub.add_parser(name)
        p.add_argument("--repo-dir", type=Path, default=Path("."))
        p.add_argument("--state-dir", type=Path, required=True)
        p.add_argument("--branch", default=DEFAULT_STATE_BRANCH)
        p.add_argument("--remote", default="origin")
        p.add_argument("--allow-corrupted-recovery", action="store_true")
        if name == "pull":
            p.add_argument("--seed-research", type=Path, default=Path(".github/data/v42-asn-research-state.json"))
        else:
            p.add_argument("--message", default="chore(v42): update persistent maintenance state [skip ci]")
            p.add_argument("--max-retries", type=int, default=5)

    args = parser.parse_args(argv)
    if args.cmd == "pull":
        res = pull_state(
            args.repo_dir,
            args.state_dir,
            branch=args.branch,
            remote=args.remote,
            seed_research_path=args.seed_research,
            allow_corrupted_recovery=args.allow_corrupted_recovery,
        )
    else:
        res = push_state(
            args.repo_dir,
            args.state_dir,
            branch=args.branch,
            remote=args.remote,
            message=args.message,
            max_retries=args.max_retries,
            allow_corrupted_recovery=args.allow_corrupted_recovery,
        )
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
