#!/usr/bin/env python3
"""Safe GitHub authorization preflight, PR orchestration, and reconciliation for v42 ASN admission."""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from v42_asn_admission import (
    DATA_DIR,
    DEFAULT_COMPANY_TXT_PATH,
    DEFAULT_MAX_BATCH_ASNS,
    MANAGED_ADMISSION_BRANCH,
    apply_admission_plan,
    plan_admission_batch,
    reconcile_admission_state,
    record_authorization_blocked,
    record_pr_created,
    record_validation_outcome,
    rollback_uncreated_pr,
)
from v42_asn_research import atomic_write, load_research_state, save_research_state
from v42_maintenance_actions import (
    MANAGED_MAINTENANCE_BRANCH,
    apply_maintenance_plan,
    load_maintenance_state,
    reconcile_maintenance_state,
    record_maintenance_auth_blocked,
    record_maintenance_pr_created,
    record_maintenance_validation_outcome,
    rollback_uncreated_maintenance_pr,
)

ALLOWED_MANAGED_PR_AUTHORS = frozenset({
    "github-actions[bot]",
    "app/github-actions",
    "SpeedeMiner",
})

RunnerFn = Callable[[list[str], Path, dict[str, str] | None], subprocess.CompletedProcess[str]]


def _default_runner(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        text=True,
        capture_output=True,
        check=False,
    )


def _git_auth_env(token: str) -> dict[str, str]:
    if not token:
        return {"GIT_TERMINAL_PROMPT": "0"}
    b64 = base64.b64encode(f"x-access-token:{token}".encode("ascii")).decode("ascii")
    return {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_PARAMETERS": f"'http.https://github.com/.extraheader=AUTHORIZATION: basic {b64}'",
    }


def classify_github_auth_error(stderr: str, returncode: int = 1) -> tuple[bool, str]:
    """Classify HTTP 401/403 or token permission failures without leaking credentials."""
    if returncode == 0:
        return False, ""
    low = (stderr or "").lower()
    if (
        "401" in low
        or "bad credentials" in low
        or "token expired" in low
        or "expired" in low
        or "revoked" in low
        or "requires authentication" in low
    ):
        return True, "token_expired_or_revoked_401"
    if (
        "403" in low
        or "resource not accessible" in low
        or "insufficient" in low
        or "permission" in low
        or "not permitted" in low
        or "forbidden" in low
    ):
        return True, "token_insufficient_permissions_403"
    return False, ""


def preflight_admission_token(
    repo: str,
    token: str,
    *,
    repo_dir: Path = Path("."),
    runner: RunnerFn = _default_runner,
) -> tuple[bool, str]:
    """Verify AUTO_ADMISSION_TOKEN is present, valid, and has push permission."""
    if not token or not token.strip():
        return False, "missing_auto_admission_token"

    proc = runner(
        ["gh", "api", f"repos/{repo}"],
        repo_dir,
        {"GH_TOKEN": token},
    )
    if proc.returncode != 0:
        is_auth, reason = classify_github_auth_error(proc.stderr or proc.stdout, proc.returncode)
        return False, reason if is_auth else "token_preflight_api_error"

    try:
        meta = json.loads(proc.stdout or "{}")
    except ValueError:
        return False, "token_preflight_invalid_response"

    perms = meta.get("permissions")
    if isinstance(perms, dict) and perms.get("push") is False:
        return False, "token_insufficient_permissions_403"

    return True, "ok"


def check_managed_branch_safety(
    open_prs: list[dict[str, Any]],
    *,
    managed_branch: str = MANAGED_ADMISSION_BRANCH,
    expected_head_sha: str = "",
    allowed_authors: frozenset[str] = ALLOWED_MANAGED_PR_AUTHORS,
) -> tuple[bool, str]:
    """Ensure managed admission branch has no duplicate, foreign, manual, or mid-CI PRs."""
    matching = [
        pr
        for pr in open_prs
        if str(pr.get("state") or "").upper() == "OPEN"
        and (pr.get("headRefName") or managed_branch) == managed_branch
    ]
    if len(matching) > 1:
        return False, "duplicate_pr_detected"
    if not matching:
        return True, "ok"

    pr = matching[0]
    author = ((pr.get("author") or {}).get("login")) or ""
    if author and author not in allowed_authors:
        return False, f"foreign_pr_detected:{author}"

    pr_head = str(pr.get("headRefOid") or "")
    if expected_head_sha and pr_head and pr_head != expected_head_sha:
        return False, "manual_commits_on_managed_branch"

    if pr.get("autoMergeRequest"):
        return False, "ci_or_automerge_in_progress"

    for item in pr.get("statusCheckRollup") or []:
        if not isinstance(item, dict):
            continue
        st = str(item.get("status") or "").upper()
        if st in {"QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"}:
            return False, "ci_or_automerge_in_progress"

    return True, "ok"


def _build_pr_body(plan: dict[str, Any], batch_id: str) -> str:
    payload = {
        "batch_id": batch_id,
        "evidence_fingerprint": plan.get("evidence_fingerprint", ""),
        "base_sha": plan.get("base_sha", ""),
        "selected_asns": plan.get("selected_asns", []),
        "admission_classes": plan.get("admission_classes", {}),
        "batch_uncovered_v4_ips": plan.get("batch_uncovered_v4_ips", 0),
        "batch_v6_prefixes": plan.get("batch_v6_prefixes", 0),
    }
    lines = [
        "Automated GeoIP v42 ASN admission batch.",
        "",
        f"- **Batch ID**: `{batch_id}`",
        f"- **Base SHA**: `{plan.get('base_sha', '')}`",
        f"- **Evidence Fingerprint**: `{plan.get('evidence_fingerprint', '')}`",
        f"- **Selected ASNs**: {', '.join(f'AS{a}' for a in (plan.get('selected_asns') or []))}",
        "",
        "```json",
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False),
        "```",
    ]
    return "\n".join(lines) + "\n"


def publish_admission_pr(
    state: dict[str, Any],
    plan: dict[str, Any],
    *,
    repo: str,
    token: str,
    repo_dir: Path,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    state_path: Path | None = None,
    branch: str = MANAGED_ADMISSION_BRANCH,
    max_batch_asns: int = DEFAULT_MAX_BATCH_ASNS,
    runner: RunnerFn = _default_runner,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Execute preflight, base-SHA verification, safe push, PR creation, and auto-merge."""
    current = now or datetime.now(timezone.utc)
    batch_id = str(plan.get("batch_id") or "")

    token_ok, token_reason = preflight_admission_token(repo, token, repo_dir=repo_dir, runner=runner)
    if not token_ok:
        bid = record_authorization_blocked(
            state,
            batch_id=batch_id or None,
            plan=plan,
            reason=token_reason,
            state_path=state_path,
            now=current,
        )
        return {"status": "BLOCKED_AUTHORIZATION", "reason": token_reason, "batch_id": bid}

    gh_env = {"GH_TOKEN": token}
    git_env = _git_auth_env(token)

    fetch_proc = runner(["git", "fetch", "origin", "main"], repo_dir, git_env)
    if fetch_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(fetch_proc.stderr or fetch_proc.stdout, fetch_proc.returncode)
        if batch_id:
            rollback_uncreated_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "git_fetch_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "FETCH_FAILED",
            "reason": auth_reason if is_auth else "git_fetch_failed",
        }

    rev_proc = runner(["git", "rev-parse", "origin/main"], repo_dir, git_env)
    fresh_base_sha = rev_proc.stdout.strip()

    # Check open PRs on managed branch before mutating anything
    list_proc = runner(
        [
            "gh",
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "open",
            "--json",
            "number,url,state,headRefName,headRefOid,baseRefOid,autoMergeRequest,statusCheckRollup,author",
        ],
        repo_dir,
        gh_env,
    )
    if list_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(list_proc.stderr or list_proc.stdout, list_proc.returncode)
        if batch_id:
            rollback_uncreated_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "gh_pr_list_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "PR_LIST_FAILED",
            "reason": auth_reason if is_auth else "gh_pr_list_failed",
        }

    open_prs = json.loads(list_proc.stdout or "[]")
    prev_head_sha = ""
    for b in (state.get("admission_batches") or {}).values():
        if isinstance(b, dict) and b.get("branch") == branch and b.get("head_sha"):
            prev_head_sha = str(b["head_sha"])

    safe_ok, safe_reason = check_managed_branch_safety(
        open_prs,
        managed_branch=branch,
        expected_head_sha=prev_head_sha,
    )
    if not safe_ok:
        return {"status": "LOCKED", "reason": safe_reason, "batch_id": batch_id}

    # Checkout fresh base SHA and replan if origin/main moved since initial plan
    co_proc = runner(["git", "checkout", "-B", branch, fresh_base_sha], repo_dir, git_env)
    if co_proc.returncode != 0:
        if batch_id:
            rollback_uncreated_pr(state, batch_id, reason="git_checkout_failed", state_path=state_path, now=current)
        return {"status": "CHECKOUT_FAILED", "reason": "git_checkout_failed"}

    active_plan = plan
    if plan.get("base_sha") and fresh_base_sha and plan["base_sha"] != fresh_base_sha:
        runner(
            ["git", "checkout", fresh_base_sha, "--", ".github/data/geoip_RU_company_asns.tsv", ".github/data/geoip_RU_company_asn_policy.tsv", "geoip_RU_company_asns.txt"],
            repo_dir,
            git_env,
        )
        for asn in plan.get("selected_asns") or []:
            cand = (state.get("candidates") or {}).get(str(asn))
            if isinstance(cand, dict) and cand.get("lifecycle_status") in {"VALIDATION_PENDING", "ADMISSION_PLANNED"}:
                cand["lifecycle_status"] = "AUTO_APPROVED"
        active_plan = plan_admission_batch(
            state,
            data_dir=data_dir,
            company_txt_path=company_txt_path,
            max_batch_asns=max_batch_asns,
            base_sha=fresh_base_sha,
            branch=branch,
            now=current,
        )
        if not active_plan["has_changes"]:
            save_research_state(state_path, state)
            return {"status": "NO_CHANGES_AFTER_REPLAN", "reason": "base_sha_changed_no_changes"}
        batch_id = apply_admission_plan(
            active_plan,
            state,
            data_dir=data_dir,
            company_txt_path=company_txt_path,
            state_path=state_path,
            now=current,
        )

    record_validation_outcome(state, batch_id, passed=True, state_path=state_path, now=current)

    runner(
        ["git", "config", "user.name", "github-actions[bot]"],
        repo_dir,
        git_env,
    )
    runner(
        ["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"],
        repo_dir,
        git_env,
    )
    runner(
        ["git", "add", ".github/data/geoip_RU_company_asns.tsv", ".github/data/geoip_RU_company_asn_policy.tsv", "geoip_RU_company_asns.txt"],
        repo_dir,
        git_env,
    )
    diff_proc = runner(["git", "diff", "--cached", "--quiet"], repo_dir, git_env)
    if diff_proc.returncode == 0:
        rollback_uncreated_pr(state, batch_id, reason="no_staged_registry_changes", state_path=state_path, now=current)
        return {"status": "NO_CHANGES", "reason": "no_staged_registry_changes", "batch_id": batch_id}

    commit_proc = runner(["git", "commit", "-m", "feat(v42): automated corporate ASN admission"], repo_dir, git_env)
    if commit_proc.returncode != 0:
        rollback_uncreated_pr(state, batch_id, reason="git_commit_failed", state_path=state_path, now=current)
        return {"status": "COMMIT_FAILED", "reason": "git_commit_failed", "batch_id": batch_id}

    head_sha = runner(["git", "rev-parse", "HEAD"], repo_dir, git_env).stdout.strip()

    ls_proc = runner(["git", "ls-remote", "--heads", "origin", branch], repo_dir, git_env)
    remote_sha = ls_proc.stdout.strip().split()[0] if ls_proc.stdout.strip() else ""
    if remote_sha:
        push_cmd = ["git", "push", f"--force-with-lease=refs/heads/{branch}:{remote_sha}", "origin", branch]
    else:
        push_cmd = ["git", "push", "origin", branch]

    push_proc = runner(push_cmd, repo_dir, git_env)
    if push_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(push_proc.stderr or push_proc.stdout, push_proc.returncode)
        rollback_uncreated_pr(
            state,
            batch_id,
            reason=auth_reason if is_auth else "git_push_failed",
            is_auth_error=is_auth,
            state_path=state_path,
            now=current,
        )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "PUSH_FAILED",
            "reason": auth_reason if is_auth else "git_push_failed",
            "batch_id": batch_id,
        }

    body_text = _build_pr_body(active_plan, batch_id)
    body_file = repo_dir / ".git" / "v42_pr_body.md"
    if not body_file.parent.is_dir():
        body_file = Path(os.environ.get("RUNNER_TEMP") or repo_dir) / "v42_pr_body.md"
    atomic_write(body_file, body_text)

    existing_pr = open_prs[0]["number"] if open_prs else None
    if existing_pr is None:
        create_proc = runner(
            [
                "gh",
                "pr",
                "create",
                "--base",
                "main",
                "--head",
                branch,
                "--title",
                "feat(v42): automated ASN admission",
                "--body-file",
                str(body_file),
            ],
            repo_dir,
            gh_env,
        )
        if create_proc.returncode != 0:
            is_auth, auth_reason = classify_github_auth_error(create_proc.stderr or create_proc.stdout, create_proc.returncode)
            rollback_uncreated_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "gh_pr_create_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
            return {
                "status": "BLOCKED_AUTHORIZATION" if is_auth else "PR_CREATE_FAILED",
                "reason": auth_reason if is_auth else "gh_pr_create_failed",
                "batch_id": batch_id,
            }
        pr_url = create_proc.stdout.strip().splitlines()[-1]
        pr_number = int(pr_url.rstrip("/").split("/")[-1])
    else:
        pr_number = int(existing_pr)
        pr_url = str(open_prs[0].get("url") or f"https://github.com/{repo}/pull/{pr_number}")
        edit_proc = runner(
            ["gh", "pr", "edit", str(pr_number), "--body-file", str(body_file)],
            repo_dir,
            gh_env,
        )
        if edit_proc.returncode != 0:
            is_auth, auth_reason = classify_github_auth_error(edit_proc.stderr or edit_proc.stdout, edit_proc.returncode)
            if is_auth:
                record_authorization_blocked(state, batch_id=batch_id, reason=auth_reason, state_path=state_path, now=current)
                return {"status": "BLOCKED_AUTHORIZATION", "reason": auth_reason, "batch_id": batch_id}

    view_proc = runner(
        ["gh", "pr", "view", str(pr_number), "--json", "number,url,baseRefOid,headRefOid,state"],
        repo_dir,
        gh_env,
    )
    if view_proc.returncode != 0:
        record_pr_created(
            state,
            batch_id,
            pr_number=pr_number,
            pr_url=pr_url,
            head_sha=head_sha,
            base_sha=fresh_base_sha,
            auto_merge_enabled=False,
            state_path=state_path,
            now=current,
        )
        return {"status": "PR_CREATED", "pr_number": pr_number, "auto_merge_enabled": False, "reason": "pr_view_failed"}

    pr_info = json.loads(view_proc.stdout or "{}")
    pr_base_sha = str(pr_info.get("baseRefOid") or "")
    pr_head_sha = str(pr_info.get("headRefOid") or "")

    auto_merge_enabled = False
    merge_note = "ok"
    if pr_head_sha != head_sha:
        merge_note = "head_sha_mismatch"
    elif pr_base_sha != fresh_base_sha:
        merge_note = "base_sha_mismatch"
    else:
        merge_proc = runner(
            ["gh", "pr", "merge", str(pr_number), "--auto", "--squash", "--match-head-commit", head_sha],
            repo_dir,
            gh_env,
        )
        if merge_proc.returncode == 0:
            auto_merge_enabled = True
        else:
            is_auth, auth_reason = classify_github_auth_error(merge_proc.stderr or merge_proc.stdout, merge_proc.returncode)
            merge_note = auth_reason if is_auth else "auto_merge_not_enabled"

    record_pr_created(
        state,
        batch_id,
        pr_number=pr_number,
        pr_url=str(pr_info.get("url") or pr_url),
        head_sha=head_sha,
        base_sha=fresh_base_sha,
        auto_merge_enabled=auto_merge_enabled,
        state_path=state_path,
        now=current,
    )
    return {
        "status": "PR_CREATED",
        "batch_id": batch_id,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "base_sha": fresh_base_sha,
        "auto_merge_enabled": auto_merge_enabled,
        "reason": merge_note,
    }


def _build_maintenance_pr_body(plan: dict[str, Any], batch_id: str) -> str:
    actions = plan.get("selected_actions") or []
    payload = {
        "batch_id": batch_id,
        "evidence_fingerprint": plan.get("evidence_fingerprint", ""),
        "rules_version": plan.get("rules_version", ""),
        "base_sha": plan.get("base_sha", ""),
        "touched_files": plan.get("touched_files", []),
        "action_ids": [a.get("action_id") for a in actions],
        "action_types": [a.get("action_type") for a in actions],
    }
    lines = [
        "Automated GeoIP v42 maintenance & review-schedule corrective action batch.",
        "",
        f"- **Batch ID**: `{batch_id}`",
        f"- **Base SHA**: `{plan.get('base_sha', '')}`",
        f"- **Evidence Fingerprint**: `{plan.get('evidence_fingerprint', '')}`",
        f"- **Touched Files**: {', '.join(f'`{f}`' for f in (plan.get('touched_files') or []))}",
        "",
        "```json",
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False),
        "```",
    ]
    return "\n".join(lines) + "\n"


def publish_maintenance_pr(
    state: dict[str, Any],
    plan: dict[str, Any],
    *,
    repo: str,
    token: str,
    repo_dir: Path,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    state_path: Path | None = None,
    branch: str = MANAGED_MAINTENANCE_BRANCH,
    runner: RunnerFn = _default_runner,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Publish a corrective maintenance PR using the shared PR/auth/auto-merge safety pipeline."""
    current = now or datetime.now(timezone.utc)
    batch_id = str(plan.get("batch_id") or "")
    touched_files = list(plan.get("touched_files") or [])
    if not plan.get("has_changes") or not touched_files:
        return {"status": "NO_CHANGES", "reason": "empty_maintenance_plan", "batch_id": batch_id}

    token_ok, token_reason = preflight_admission_token(repo, token, repo_dir=repo_dir, runner=runner)
    if not token_ok:
        bid = record_maintenance_auth_blocked(
            state,
            batch_id=batch_id or None,
            plan=plan,
            reason=token_reason,
            state_path=state_path,
            now=current,
        )
        return {"status": "BLOCKED_AUTHORIZATION", "reason": token_reason, "batch_id": bid}

    gh_env = {"GH_TOKEN": token}
    git_env = _git_auth_env(token)

    fetch_proc = runner(["git", "fetch", "origin", "main"], repo_dir, git_env)
    if fetch_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(fetch_proc.stderr or fetch_proc.stdout, fetch_proc.returncode)
        if batch_id:
            rollback_uncreated_maintenance_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "git_fetch_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "FETCH_FAILED",
            "reason": auth_reason if is_auth else "git_fetch_failed",
        }

    fresh_base_sha = runner(["git", "rev-parse", "origin/main"], repo_dir, git_env).stdout.strip()
    list_proc = runner(
        [
            "gh",
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "open",
            "--json",
            "number,url,state,headRefName,headRefOid,baseRefOid,autoMergeRequest,statusCheckRollup,author",
        ],
        repo_dir,
        gh_env,
    )
    if list_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(list_proc.stderr or list_proc.stdout, list_proc.returncode)
        if batch_id:
            rollback_uncreated_maintenance_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "gh_pr_list_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "PR_LIST_FAILED",
            "reason": auth_reason if is_auth else "gh_pr_list_failed",
        }

    open_prs = json.loads(list_proc.stdout or "[]")
    prev_head_sha = ""
    for b in (state.get("batches") or {}).values():
        if isinstance(b, dict) and b.get("branch") == branch and b.get("head_sha"):
            prev_head_sha = str(b["head_sha"])

    safe_ok, safe_reason = check_managed_branch_safety(
        open_prs,
        managed_branch=branch,
        expected_head_sha=prev_head_sha,
    )
    if not safe_ok:
        return {"status": "LOCKED", "reason": safe_reason, "batch_id": batch_id}

    co_proc = runner(["git", "checkout", "-B", branch, fresh_base_sha], repo_dir, git_env)
    if co_proc.returncode != 0:
        if batch_id:
            rollback_uncreated_maintenance_pr(state, batch_id, reason="git_checkout_failed", state_path=state_path, now=current)
        return {"status": "CHECKOUT_FAILED", "reason": "git_checkout_failed"}

    # Apply planned files onto clean branch tip and record batch
    batch_id = apply_maintenance_plan(
        plan,
        state,
        data_dir=data_dir,
        company_txt_path=company_txt_path,
        state_path=state_path,
        now=current,
    )
    record_maintenance_validation_outcome(state, batch_id, passed=True, state_path=state_path, now=current)

    runner(["git", "config", "user.name", "github-actions[bot]"], repo_dir, git_env)
    runner(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], repo_dir, git_env)
    runner(["git", "add", *touched_files], repo_dir, git_env)

    diff_proc = runner(["git", "diff", "--cached", "--quiet"], repo_dir, git_env)
    if diff_proc.returncode == 0:
        rollback_uncreated_maintenance_pr(state, batch_id, reason="no_staged_maintenance_changes", state_path=state_path, now=current)
        return {"status": "NO_CHANGES", "reason": "no_staged_maintenance_changes", "batch_id": batch_id}

    commit_proc = runner(["git", "commit", "-m", "chore(v42): automated maintenance and review action"], repo_dir, git_env)
    if commit_proc.returncode != 0:
        rollback_uncreated_maintenance_pr(state, batch_id, reason="git_commit_failed", state_path=state_path, now=current)
        return {"status": "COMMIT_FAILED", "reason": "git_commit_failed", "batch_id": batch_id}

    head_sha = runner(["git", "rev-parse", "HEAD"], repo_dir, git_env).stdout.strip()
    ls_proc = runner(["git", "ls-remote", "--heads", "origin", branch], repo_dir, git_env)
    remote_sha = ls_proc.stdout.strip().split()[0] if ls_proc.stdout.strip() else ""
    push_cmd = (
        ["git", "push", f"--force-with-lease=refs/heads/{branch}:{remote_sha}", "origin", branch]
        if remote_sha
        else ["git", "push", "origin", branch]
    )
    push_proc = runner(push_cmd, repo_dir, git_env)
    if push_proc.returncode != 0:
        is_auth, auth_reason = classify_github_auth_error(push_proc.stderr or push_proc.stdout, push_proc.returncode)
        rollback_uncreated_maintenance_pr(
            state,
            batch_id,
            reason=auth_reason if is_auth else "git_push_failed",
            is_auth_error=is_auth,
            state_path=state_path,
            now=current,
        )
        return {
            "status": "BLOCKED_AUTHORIZATION" if is_auth else "PUSH_FAILED",
            "reason": auth_reason if is_auth else "git_push_failed",
            "batch_id": batch_id,
        }

    body_text = _build_maintenance_pr_body(plan, batch_id)
    body_file = repo_dir / ".git" / "v42_maintenance_pr_body.md"
    if not body_file.parent.is_dir():
        body_file = Path(os.environ.get("RUNNER_TEMP") or repo_dir) / "v42_maintenance_pr_body.md"
    atomic_write(body_file, body_text)

    existing_pr = open_prs[0]["number"] if open_prs else None
    if existing_pr is None:
        create_proc = runner(
            [
                "gh",
                "pr",
                "create",
                "--base",
                "main",
                "--head",
                branch,
                "--title",
                "chore(v42): automated maintenance & review schedule update",
                "--body-file",
                str(body_file),
            ],
            repo_dir,
            gh_env,
        )
        if create_proc.returncode != 0:
            is_auth, auth_reason = classify_github_auth_error(create_proc.stderr or create_proc.stdout, create_proc.returncode)
            rollback_uncreated_maintenance_pr(
                state,
                batch_id,
                reason=auth_reason if is_auth else "gh_pr_create_failed",
                is_auth_error=is_auth,
                state_path=state_path,
                now=current,
            )
            return {
                "status": "BLOCKED_AUTHORIZATION" if is_auth else "PR_CREATE_FAILED",
                "reason": auth_reason if is_auth else "gh_pr_create_failed",
                "batch_id": batch_id,
            }
        pr_url = create_proc.stdout.strip().splitlines()[-1]
        pr_number = int(pr_url.rstrip("/").split("/")[-1])
    else:
        pr_number = int(existing_pr)
        pr_url = str(open_prs[0].get("url") or f"https://github.com/{repo}/pull/{pr_number}")
        edit_proc = runner(["gh", "pr", "edit", str(pr_number), "--body-file", str(body_file)], repo_dir, gh_env)
        if edit_proc.returncode != 0:
            is_auth, auth_reason = classify_github_auth_error(edit_proc.stderr or edit_proc.stdout, edit_proc.returncode)
            if is_auth:
                record_maintenance_auth_blocked(state, batch_id=batch_id, reason=auth_reason, state_path=state_path, now=current)
                return {"status": "BLOCKED_AUTHORIZATION", "reason": auth_reason, "batch_id": batch_id}

    view_proc = runner(
        ["gh", "pr", "view", str(pr_number), "--json", "number,url,baseRefOid,headRefOid,state"],
        repo_dir,
        gh_env,
    )
    if view_proc.returncode != 0:
        record_maintenance_pr_created(
            state,
            batch_id,
            pr_number=pr_number,
            pr_url=pr_url,
            head_sha=head_sha,
            base_sha=fresh_base_sha,
            auto_merge_enabled=False,
            state_path=state_path,
            now=current,
        )
        return {"status": "PR_CREATED", "pr_number": pr_number, "auto_merge_enabled": False, "reason": "pr_view_failed"}

    pr_info = json.loads(view_proc.stdout or "{}")
    pr_base_sha = str(pr_info.get("baseRefOid") or "")
    pr_head_sha = str(pr_info.get("headRefOid") or "")

    auto_merge_enabled = False
    merge_note = "ok"
    if pr_head_sha != head_sha:
        merge_note = "head_sha_mismatch"
    elif pr_base_sha != fresh_base_sha:
        merge_note = "base_sha_mismatch"
    else:
        merge_proc = runner(
            ["gh", "pr", "merge", str(pr_number), "--auto", "--squash", "--match-head-commit", head_sha],
            repo_dir,
            gh_env,
        )
        if merge_proc.returncode == 0:
            auto_merge_enabled = True
        else:
            is_auth, auth_reason = classify_github_auth_error(merge_proc.stderr or merge_proc.stdout, merge_proc.returncode)
            merge_note = auth_reason if is_auth else "auto_merge_not_enabled"

    record_maintenance_pr_created(
        state,
        batch_id,
        pr_number=pr_number,
        pr_url=str(pr_info.get("url") or pr_url),
        head_sha=head_sha,
        base_sha=fresh_base_sha,
        auto_merge_enabled=auto_merge_enabled,
        state_path=state_path,
        now=current,
    )
    return {
        "status": "PR_CREATED",
        "batch_id": batch_id,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "base_sha": fresh_base_sha,
        "auto_merge_enabled": auto_merge_enabled,
        "reason": merge_note,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight")
    p_pre.add_argument("--repo", required=True)
    p_pre.add_argument("--state", type=Path, default=None)

    p_rec = sub.add_parser("reconcile")
    p_rec.add_argument("--state", type=Path, required=True)
    p_rec.add_argument("--prs-json", type=Path, required=True)
    p_rec.add_argument("--main-sha", required=True)
    p_rec.add_argument("--data-dir", type=Path, default=DATA_DIR)
    p_rec.add_argument("--manifest-json", type=Path, default=None)
    p_rec.add_argument("--release-confirmed", action="store_true")
    p_rec.add_argument("--snapshot-tag", default="")
    p_rec.add_argument("--has-valid-token", action="store_true")
    p_rec.add_argument("--token-error", default="")
    p_rec.add_argument("--out", type=Path, default=None)

    p_pub = sub.add_parser("publish-pr")
    p_pub.add_argument("--repo", required=True)
    p_pub.add_argument("--repo-dir", type=Path, default=Path("."))
    p_pub.add_argument("--data-dir", type=Path, default=DATA_DIR)
    p_pub.add_argument("--company-txt", type=Path, default=DEFAULT_COMPANY_TXT_PATH)
    p_pub.add_argument("--state", type=Path, required=True)
    p_pub.add_argument("--plan-json", type=Path, required=True)
    p_pub.add_argument("--branch", default=MANAGED_ADMISSION_BRANCH)
    p_pub.add_argument("--max-batch-asns", type=int, default=DEFAULT_MAX_BATCH_ASNS)
    p_pub.add_argument("--force-with-lease", action="store_true")
    p_pub.add_argument("--match-head-commit", action="store_true")

    p_mrec = sub.add_parser("reconcile-maintenance")
    p_mrec.add_argument("--state", type=Path, required=True)
    p_mrec.add_argument("--prs-json", type=Path, required=True)
    p_mrec.add_argument("--main-sha", required=True)
    p_mrec.add_argument("--manifest-json", type=Path, default=None)
    p_mrec.add_argument("--release-confirmed", action="store_true")
    p_mrec.add_argument("--has-valid-token", action="store_true")
    p_mrec.add_argument("--token-error", default="")
    p_mrec.add_argument("--out", type=Path, default=None)

    p_mpub = sub.add_parser("publish-maintenance-pr")
    p_mpub.add_argument("--repo", required=True)
    p_mpub.add_argument("--repo-dir", type=Path, default=Path("."))
    p_mpub.add_argument("--data-dir", type=Path, default=DATA_DIR)
    p_mpub.add_argument("--company-txt", type=Path, default=DEFAULT_COMPANY_TXT_PATH)
    p_mpub.add_argument("--state", type=Path, required=True)
    p_mpub.add_argument("--plan-json", type=Path, required=True)
    p_mpub.add_argument("--branch", default=MANAGED_MAINTENANCE_BRANCH)
    p_mpub.add_argument("--force-with-lease", action="store_true")
    p_mpub.add_argument("--match-head-commit", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "preflight":
        token = os.environ.get("AUTO_ADMISSION_TOKEN", "")
        ok, reason = preflight_admission_token(args.repo, token)
        res = {"token_ok": ok, "reason": reason}
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if args.cmd == "reconcile-maintenance":
        m_state = load_maintenance_state(args.state)
        prs = json.loads(args.prs_json.read_text(encoding="utf-8")) if args.prs_json.is_file() else []
        manifest = json.loads(args.manifest_json.read_text(encoding="utf-8")) if (args.manifest_json and args.manifest_json.is_file()) else None

        def _is_anc_m(a: str, b: str) -> bool:
            proc = _default_runner(["git", "merge-base", "--is-ancestor", a, b], Path("."))
            return proc.returncode == 0

        res = reconcile_maintenance_state(
            m_state,
            github_prs=prs,
            current_main_sha=args.main_sha,
            published_manifest=manifest,
            published_release_confirmed=args.release_confirmed,
            is_ancestor_fn=_is_anc_m,
            has_valid_token=args.has_valid_token,
            token_error=args.token_error,
            state_path=args.state,
        )
        if args.out:
            atomic_write(args.out, json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if args.cmd == "publish-maintenance-pr":
        m_state = load_maintenance_state(args.state)
        plan = json.loads(args.plan_json.read_text(encoding="utf-8"))
        token = os.environ.get("AUTO_ADMISSION_TOKEN", "")
        res = publish_maintenance_pr(
            m_state,
            plan,
            repo=args.repo,
            token=token,
            repo_dir=args.repo_dir,
            data_dir=args.data_dir,
            company_txt_path=args.company_txt,
            state_path=args.state,
            branch=args.branch,
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("status") in {"PR_CREATED", "BLOCKED_AUTHORIZATION", "LOCKED", "NO_CHANGES"} else 1

    if args.cmd == "reconcile":
        state = load_research_state(args.state)
        prs = json.loads(args.prs_json.read_text(encoding="utf-8")) if args.prs_json.is_file() else []
        manifest = json.loads(args.manifest_json.read_text(encoding="utf-8")) if (args.manifest_json and args.manifest_json.is_file()) else None

        def _is_anc(a: str, b: str) -> bool:
            proc = _default_runner(["git", "merge-base", "--is-ancestor", a, b], Path("."))
            return proc.returncode == 0

        res = reconcile_admission_state(
            state,
            github_prs=prs,
            current_main_sha=args.main_sha,
            data_dir=args.data_dir,
            published_manifest=manifest,
            published_release_confirmed=args.release_confirmed,
            published_snapshot_tag=args.snapshot_tag,
            is_ancestor_fn=_is_anc,
            has_valid_token=args.has_valid_token,
            token_error=args.token_error,
            state_path=args.state,
        )
        if args.out:
            atomic_write(args.out, json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if args.cmd == "reconcile-maintenance":
        m_state = load_maintenance_state(args.state)
        prs = json.loads(args.prs_json.read_text(encoding="utf-8")) if args.prs_json.is_file() else []
        manifest = json.loads(args.manifest_json.read_text(encoding="utf-8")) if (args.manifest_json and args.manifest_json.is_file()) else None

        def _is_anc_m(a: str, b: str) -> bool:
            proc = _default_runner(["git", "merge-base", "--is-ancestor", a, b], Path("."))
            return proc.returncode == 0

        res = reconcile_maintenance_state(
            m_state,
            github_prs=prs,
            current_main_sha=args.main_sha,
            published_manifest=manifest,
            published_release_confirmed=args.release_confirmed,
            is_ancestor_fn=_is_anc_m,
            has_valid_token=args.has_valid_token,
            token_error=args.token_error,
            state_path=args.state,
        )
        if args.out:
            atomic_write(args.out, json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if args.cmd == "publish-maintenance-pr":
        m_state = load_maintenance_state(args.state)
        plan = json.loads(args.plan_json.read_text(encoding="utf-8"))
        token = os.environ.get("AUTO_ADMISSION_TOKEN", "")
        res = publish_maintenance_pr(
            m_state,
            plan,
            repo=args.repo,
            token=token,
            repo_dir=args.repo_dir,
            data_dir=args.data_dir,
            company_txt_path=args.company_txt,
            state_path=args.state,
            branch=args.branch,
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("status") in {"PR_CREATED", "BLOCKED_AUTHORIZATION", "LOCKED", "NO_CHANGES"} else 1

    state = load_research_state(args.state)
    plan = json.loads(args.plan_json.read_text(encoding="utf-8"))
    token = os.environ.get("AUTO_ADMISSION_TOKEN", "")
    res = publish_admission_pr(
        state,
        plan,
        repo=args.repo,
        token=token,
        repo_dir=args.repo_dir,
        data_dir=args.data_dir,
        company_txt_path=args.company_txt,
        state_path=args.state,
        branch=args.branch,
        max_batch_asns=args.max_batch_asns,
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("status") in {"PR_CREATED", "BLOCKED_AUTHORIZATION", "LOCKED", "NO_CHANGES", "NO_CHANGES_AFTER_REPLAN"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
