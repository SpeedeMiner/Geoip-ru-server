#!/usr/bin/env python3
"""Authoritative persistent state synchronization on a dedicated service branch.

Stores v42 research, findings, review, and audit baseline state on an isolated
service branch (default: ``v42-maintenance-state``) with optimistic concurrency
(fetch + deterministic merge + non-force push with retry) so state updates never
trigger production GeoIP builds on ``main`` and survive cache loss, timeouts,
and ``has_changes=false`` runs.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from v42_asn_research import atomic_write

DEFAULT_STATE_BRANCH = "v42-maintenance-state"
STATE_FILES = (
    "v42-asn-research-state.json",
    "v42-findings-state.json",
    "v42-review-state.json",
    "v42-production-health-state.json",
    "asn_audit_prev.json",
    "dns_bgp_audit_prev.json",
)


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


def _remote_branch_exists(repo_dir: Path, remote: str, branch: str, env: dict[str, str] | None = None) -> bool:
    proc = _run_git(["ls-remote", "--heads", remote, branch], cwd=repo_dir, env=env, check=False)
    return proc.returncode == 0 and bool(proc.stdout.strip())


def merge_research_states(remote_state: dict[str, Any], local_state: dict[str, Any]) -> dict[str, Any]:
    """Deterministically reconcile two research state dicts without losing progress."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)

    merged = dict(remote_state)
    for field in ("schema", "rules_version", "discovery_cursor", "research_cursor", "updated_at"):
        if local_state.get(field) is not None:
            merged[field] = local_state[field]

    # If remote updated_at is strictly newer than local's base, keep max cursors safely
    r_upd = str(remote_state.get("updated_at") or "")
    l_upd = str(local_state.get("updated_at") or "")
    if r_upd > l_upd and int(remote_state.get("discovery_cursor") or 0) > int(local_state.get("discovery_cursor") or 0):
        merged["discovery_cursor"] = remote_state["discovery_cursor"]

    # Merge retry_handles union by handle key
    retry_map: dict[str, dict[str, Any]] = {}
    for src in (remote_state.get("retry_handles") or [], local_state.get("retry_handles") or []):
        if isinstance(src, dict) and src.get("handle"):
            retry_map[str(src["handle"])] = src
    merged["retry_handles"] = [retry_map[k] for k in sorted(retry_map)]

    # Merge skipped_handles by handle key
    skip_map: dict[str, dict[str, Any]] = {}
    for src in (remote_state.get("skipped_handles") or [], local_state.get("skipped_handles") or []):
        if isinstance(src, dict) and src.get("handle"):
            skip_map[str(src["handle"])] = src
    merged["skipped_handles"] = [skip_map[k] for k in sorted(skip_map)]

    # Merge candidates by ASN, preferring terminal statuses or newer state_changed_at/last_researched_at
    r_cands = remote_state.get("candidates") or {}
    l_cands = local_state.get("candidates") or {}
    all_keys = sorted(set(r_cands) | set(l_cands), key=lambda k: (0, int(k)) if k.isdigit() else (1, k))
    out_cands: dict[str, Any] = {}
    priority_statuses = {
        "PUBLISHED": 5,
        "PUBLICATION_PENDING": 4,
        "ADMITTED": 3,
        "REJECTED_POLICY": 3,
    }
    for key in all_keys:
        r_e = r_cands.get(key)
        l_e = l_cands.get(key)
        if r_e is None:
            out_cands[key] = l_e
        elif l_e is None:
            out_cands[key] = r_e
        else:
            r_prio = priority_statuses.get(str(r_e.get("lifecycle_status") or ""), 0)
            l_prio = priority_statuses.get(str(l_e.get("lifecycle_status") or ""), 0)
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
            winner = dict(l_e if (l_prio, l_ts) >= (r_prio, r_ts) else r_e)
            winner["evidence_sources"] = sorted(
                set(r_e.get("evidence_sources") or []) | set(l_e.get("evidence_sources") or [])
            )
            winner["discovery_reasons"] = sorted(
                set(r_e.get("discovery_reasons") or []) | set(l_e.get("discovery_reasons") or [])
            )
            out_cands[key] = winner
    merged["candidates"] = out_cands

    # Merge admission_batches deterministically
    r_batches = remote_state.get("admission_batches") or {}
    l_batches = local_state.get("admission_batches") or {}
    batch_prio = {"PUBLISHED": 5, "PUBLICATION_PENDING": 4, "ADMITTED": 3}
    out_batches: dict[str, Any] = {}
    for bid in sorted(set(r_batches) | set(l_batches)):
        r_b = r_batches.get(bid)
        l_b = l_batches.get(bid)
        if r_b is None:
            out_batches[bid] = l_b
        elif l_b is None:
            out_batches[bid] = r_b
        else:
            r_bp = batch_prio.get(str(r_b.get("status") or ""), 0)
            l_bp = batch_prio.get(str(l_b.get("status") or ""), 0)
            r_bt = str(r_b.get("updated_at") or r_b.get("created_at") or "")
            l_bt = str(l_b.get("updated_at") or l_b.get("created_at") or "")
            out_batches[bid] = dict(l_b if (l_bp, l_bt) >= (r_bp, r_bt) else r_b)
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

    # Preserve latest verified healthy release
    r_rel = remote_state.get("last_healthy_release") or {}
    l_rel = local_state.get("last_healthy_release") or {}
    if r_rel or l_rel:
        merged["last_healthy_release"] = (
            l_rel if str(l_rel.get("verified_at") or "") >= str(r_rel.get("verified_at") or "") else r_rel
        )

    # Preserve max retry_count / cdn_repair_count for the same active incident fingerprint
    r_inc = remote_state.get("active_incident")
    l_inc = local_state.get("active_incident")
    if isinstance(r_inc, dict) and isinstance(l_inc, dict) and r_inc.get("fingerprint") == l_inc.get("fingerprint"):
        inc = dict(l_inc if l_upd >= r_upd else r_inc)
        inc["retry_count"] = max(int(r_inc.get("retry_count") or 0), int(l_inc.get("retry_count") or 0))
        inc["cdn_repair_count"] = max(int(r_inc.get("cdn_repair_count") or 0), int(l_inc.get("cdn_repair_count") or 0))
        merged["active_incident"] = inc

    # Merge incident history deduplicated, capped at 20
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
    """Deterministically merge findings lifecycle state."""
    if not remote_state:
        return dict(local_state)
    if not local_state:
        return dict(remote_state)
    merged = dict(remote_state)
    merged["updated_at"] = max(str(remote_state.get("updated_at") or ""), str(local_state.get("updated_at") or ""))
    r_items = remote_state.get("findings") or {}
    l_items = local_state.get("findings") or {}
    out: dict[str, Any] = {}
    for fid in sorted(set(r_items) | set(l_items)):
        r_f = r_items.get(fid)
        l_f = l_items.get(fid)
        if r_f is None:
            out[fid] = l_f
        elif l_f is None:
            out[fid] = r_f
        else:
            r_ts = str(r_f.get("last_researched") or r_f.get("last_seen") or "")
            l_ts = str(l_f.get("last_researched") or l_f.get("last_seen") or "")
            chosen = dict(l_f if l_ts >= r_ts else r_f)
            first_seen = min(
                [s for s in (r_f.get("first_seen"), l_f.get("first_seen")) if s],
                default="",
            )
            if first_seen:
                chosen["first_seen"] = first_seen
            out[fid] = chosen
    merged["findings"] = out
    return merged


def pull_state(
    repo_dir: Path,
    state_dir: Path,
    *,
    branch: str = DEFAULT_STATE_BRANCH,
    remote: str = "origin",
    seed_research_path: Path | None = None,
    git_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Pull authoritative state files from the service branch into ``state_dir``."""
    state_dir.mkdir(parents=True, exist_ok=True)
    pulled_files: list[str] = []
    source = "empty"

    if _remote_branch_exists(repo_dir, remote, branch, env=git_env):
        _run_git(["fetch", remote, branch], cwd=repo_dir, env=git_env, check=True)
        source = f"{remote}/{branch}"
        for rel in STATE_FILES:
            proc = _run_git(["show", f"FETCH_HEAD:{rel}"], cwd=repo_dir, env=git_env, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                atomic_write(state_dir / rel, proc.stdout)
                pulled_files.append(rel)

    research_dest = state_dir / "v42-asn-research-state.json"
    if not research_dest.is_file() and seed_research_path is not None and seed_research_path.is_file():
        atomic_write(research_dest, seed_research_path.read_text(encoding="utf-8"))
        pulled_files.append("v42-asn-research-state.json")
        if source == "empty":
            source = f"seed:{seed_research_path.name}"

    return {"source": source, "files": pulled_files}


def _load_json_if_valid(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def push_state(
    repo_dir: Path,
    state_dir: Path,
    *,
    branch: str = DEFAULT_STATE_BRANCH,
    remote: str = "origin",
    message: str = "chore(v42): update persistent maintenance state [skip ci]",
    max_retries: int = 3,
    git_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Commit and push state files to ``branch`` using optimistic concurrency (no force push)."""
    local_files = [name for name in STATE_FILES if (state_dir / name).is_file()]
    if not local_files:
        return {"pushed": False, "reason": "no_state_files", "attempts": 0}

    for attempt in range(1, max_retries + 1):
        with tempfile.TemporaryDirectory(prefix="v42-state-wt-") as tmp_wt:
            wt_dir = Path(tmp_wt)
            remote_exists = _remote_branch_exists(repo_dir, remote, branch, env=git_env)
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

                for name in local_files:
                    src = state_dir / name
                    dest = wt_dir / name
                    if name == "v42-asn-research-state.json" and dest.is_file():
                        merged = merge_research_states(_load_json_if_valid(dest), _load_json_if_valid(src))
                        atomic_write(dest, json.dumps(merged, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                    elif name == "v42-findings-state.json" and dest.is_file():
                        merged = merge_findings_states(_load_json_if_valid(dest), _load_json_if_valid(src))
                        atomic_write(dest, json.dumps(merged, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                    elif name == "v42-production-health-state.json" and dest.is_file():
                        merged = merge_production_health_states(_load_json_if_valid(dest), _load_json_if_valid(src))
                        atomic_write(dest, json.dumps(merged, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                    else:
                        shutil.copy2(src, dest)

                _run_git(["add", *local_files], cwd=wt_dir, env=git_env, check=True)
                diff_proc = _run_git(["diff", "--cached", "--quiet"], cwd=wt_dir, env=git_env, check=False)
                if diff_proc.returncode == 0:
                    return {"pushed": False, "reason": "no_changes", "attempts": attempt}

                _run_git(["commit", "-m", message], cwd=wt_dir, env=git_env, check=True)
                push_proc = _run_git(
                    ["push", remote, f"HEAD:refs/heads/{branch}"],
                    cwd=wt_dir,
                    env=git_env,
                    check=False,
                )
                if push_proc.returncode == 0:
                    sha = _run_git(["rev-parse", "HEAD"], cwd=wt_dir, env=git_env, check=True).stdout.strip()
                    return {"pushed": True, "commit": sha, "attempts": attempt}
                last_err = push_proc.stderr.strip() or push_proc.stdout.strip()
            finally:
                _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_dir, env=git_env, check=False)
                _run_git(["worktree", "prune"], cwd=repo_dir, env=git_env, check=False)
                if not remote_exists:
                    _run_git(["branch", "-D", branch], cwd=repo_dir, env=git_env, check=False)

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
        if name == "pull":
            p.add_argument("--seed-research", type=Path, default=Path(".github/data/v42-asn-research-state.json"))
        else:
            p.add_argument("--message", default="chore(v42): update persistent maintenance state [skip ci]")
            p.add_argument("--max-retries", type=int, default=3)

    args = parser.parse_args(argv)
    if args.cmd == "pull":
        res = pull_state(
            args.repo_dir,
            args.state_dir,
            branch=args.branch,
            remote=args.remote,
            seed_research_path=args.seed_research,
        )
    else:
        res = push_state(
            args.repo_dir,
            args.state_dir,
            branch=args.branch,
            remote=args.remote,
            message=args.message,
            max_retries=args.max_retries,
        )
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
