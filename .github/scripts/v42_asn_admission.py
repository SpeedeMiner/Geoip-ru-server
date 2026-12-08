#!/usr/bin/env python3
"""Deterministic GeoIP v42 ASN admission generator and safety gate validator."""
from __future__ import annotations

import argparse
import difflib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns, validate_not_global_guard_asn
from v42_asn_research import RULES_VERSION, atomic_write, load_research_state, save_research_state
from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_STATE_PATH = DATA_DIR / "v42-asn-research-state.json"
DEFAULT_COMPANY_TXT_PATH = REPO_ROOT / "geoip_RU_company_asns.txt"

ALLOWED_ADMISSION_CLASSES = frozenset({"CORE_CORPORATE", "SHARED_INFRA", "LOCAL_CLOUD"})
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})

DEFAULT_MAX_BATCH_ASNS = 25
DEFAULT_MAX_ASN_IPV4_IPS = 1_000_000
DEFAULT_MAX_BATCH_IPV4_IPS = 2_000_000
DEFAULT_MAX_BATCH_IPV6_PREFIXES = 100
DEFAULT_MAX_EVIDENCE_AGE_DAYS = 14


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _sanitize_tsv_field(val: str) -> str:
    return " ".join(val.replace("\t", " ").replace("\r", " ").replace("\n", " ").split())


def _canonical_evidence_url(asn: int, entry: dict[str, Any]) -> str:
    sources = ((entry.get("decision_record") or {}).get("sources")) or []
    if "rdap:ripe-autnum" in sources:
        return f"https://rdap.db.ripe.net/autnum/{asn}"
    return f"https://stat.ripe.net/AS{asn}"


def _policy_note_for_class(rec_class: str) -> str:
    if rec_class == "CORE_CORPORATE":
        return "Dedicated corporate/first-party origin"
    if rec_class == "LOCAL_CLOUD":
        return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks; LOCAL_CLOUD"
    return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks"


def _policy_class_for_tsv(rec_class: str) -> str:
    if rec_class == "CORE_CORPORATE":
        return "CORE_CORPORATE"
    return "SHARED_INFRA"


def validate_candidate_for_admission(
    entry: dict[str, Any],
    *,
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    now: datetime,
    max_asn_ipv4_ips: int = DEFAULT_MAX_ASN_IPV4_IPS,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> tuple[bool, str]:
    """Check whether a candidate satisfies all deterministic v42 admission gates."""
    asn = int(entry.get("asn") or 0)
    if asn <= 0 or asn > 4294967295:
        return False, "invalid_asn"
    if asn in company_registry or asn in overlay_registry:
        return False, "already_in_registry"
    try:
        validate_not_global_guard_asn(asn, context="auto-admission", guard_asns=global_guard_asns)
    except ValueError:
        return False, "global_guard_forbidden"

    if entry.get("lifecycle_status") != "AUTO_APPROVED":
        return False, f"lifecycle_{entry.get('lifecycle_status')}"

    rec_class = entry.get("recommended_class")
    if rec_class not in ALLOWED_ADMISSION_CLASSES:
        return False, f"unsupported_class_{rec_class}"

    if entry.get("evidence_status") != "SUFFICIENT":
        return False, f"evidence_{entry.get('evidence_status')}"
    if entry.get("ownership_confidence") != "HIGH":
        return False, f"ownership_conf_{entry.get('ownership_confidence')}"
    if entry.get("regional_confidence") != "HIGH":
        return False, f"regional_conf_{entry.get('regional_confidence')}"
    if entry.get("regional_affiliation") not in REGIONAL_COUNTRIES:
        return False, f"regional_aff_{entry.get('regional_affiliation')}"
    if entry.get("announcement_status") != "ACTIVE":
        return False, f"announcement_{entry.get('announcement_status')}"
    if rec_class in {"CORE_CORPORATE", "LOCAL_CLOUD"} and entry.get("false_direct_risk") != "LOW":
        return False, f"false_risk_{entry.get('false_direct_risk')}"

    decision = entry.get("decision_record") or {}
    if decision.get("rules_version") != RULES_VERSION:
        return False, f"rules_version_mismatch_{decision.get('rules_version')}"
    if decision.get("conflicts"):
        return False, "unresolved_conflicts"
    if len(decision.get("independent_families") or []) < 2:
        return False, "insufficient_independent_families"

    fetched_at = _parse_iso_dt(decision.get("fetched_at") or entry.get("last_researched_at"))
    if fetched_at is None or (now - fetched_at) > timedelta(days=max_evidence_age_days):
        return False, "stale_or_missing_evidence_timestamp"

    cov = entry.get("coverage") or {}
    uncov_v4 = int(cov.get("uncovered_v4_ips") or 0)
    if uncov_v4 > max_asn_ipv4_ips:
        return False, f"exceeds_single_asn_ipv4_budget_{uncov_v4}"

    return True, "ok"


def plan_admission_batch(
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    max_batch_asns: int = DEFAULT_MAX_BATCH_ASNS,
    max_asn_ipv4_ips: int = DEFAULT_MAX_ASN_IPV4_IPS,
    max_batch_ipv4_ips: int = DEFAULT_MAX_BATCH_IPV4_IPS,
    max_batch_ipv6_prefixes: int = DEFAULT_MAX_BATCH_IPV6_PREFIXES,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Select a bounded, deterministic batch of validated ASNs and compute registry diffs."""
    current = now or datetime.now(timezone.utc)
    tsv_path = data_dir / "geoip_RU_company_asns.tsv"
    policy_path = data_dir / "geoip_RU_company_asn_policy.tsv"
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH

    company_registry = read_company_registry(tsv_path, global_guard_path=guard_path)
    read_policy(policy_path, company_registry, global_guard_path=guard_path)
    overlay_registry = read_overlay_registry(OVERLAY_DEFAULT_PATH, global_guard_path=guard_path)
    global_guard_asns = load_global_guard_asns(guard_path)

    if max_batch_asns > DEFAULT_MAX_BATCH_ASNS:
        raise ValueError(f"max_batch_asns ({max_batch_asns}) exceeds hard limit {DEFAULT_MAX_BATCH_ASNS}")
    selected: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    batch_v4_ips = 0
    batch_v6_prefixes = 0

    for key in sorted((state.get("candidates") or {}).keys(), key=lambda x: int(x) if x.isdigit() else 0):
        entry = state["candidates"][key]
        if entry.get("lifecycle_status") != "AUTO_APPROVED":
            continue
        asn = int(entry["asn"])
        ok, reason = validate_candidate_for_admission(
            entry,
            company_registry=company_registry,
            overlay_registry=overlay_registry,
            global_guard_asns=global_guard_asns,
            now=current,
            max_asn_ipv4_ips=max_asn_ipv4_ips,
            max_evidence_age_days=max_evidence_age_days,
        )
        if not ok:
            deferred.append({"asn": asn, "reason": reason})
            continue

        cov = entry.get("coverage") or {}
        uncov_v4 = int(cov.get("uncovered_v4_ips") or 0)
        v6_count = len(entry.get("active_ipv6_prefixes") or [])

        if len(selected) >= max_batch_asns:
            deferred.append({"asn": asn, "reason": "batch_asn_cap_reached"})
            continue
        if batch_v4_ips + uncov_v4 > max_batch_ipv4_ips:
            deferred.append({"asn": asn, "reason": "batch_ipv4_cap_reached"})
            continue
        if batch_v6_prefixes + v6_count > max_batch_ipv6_prefixes:
            deferred.append({"asn": asn, "reason": "batch_ipv6_cap_reached"})
            continue

        batch_v4_ips += uncov_v4
        batch_v6_prefixes += v6_count
        selected.append(entry)

    orig_tsv = tsv_path.read_text(encoding="utf-8")
    orig_txt = company_txt_path.read_text(encoding="utf-8")
    orig_pol = policy_path.read_text(encoding="utf-8")

    new_tsv_lines: list[str] = []
    new_pol_lines: list[str] = []
    for entry in selected:
        asn = int(entry["asn"])
        group = _sanitize_tsv_field(entry.get("proposed_group") or f"AS{asn}")
        entity = _sanitize_tsv_field(entry.get("organization") or f"AS{asn}")
        evidence_url = _canonical_evidence_url(asn, entry)
        rec_class = entry["recommended_class"]
        pol_class = _policy_class_for_tsv(rec_class)
        pol_note = _policy_note_for_class(rec_class)

        new_tsv_lines.append(f"AS{asn}\t{group}\t{entity}\t{evidence_url}")
        new_pol_lines.append(f"AS{asn}\t{pol_class}\t{group}\t{pol_note}")

    def _append_lines(original: str, additions: list[str]) -> str:
        if not additions:
            return original
        base = original.rstrip("\r\n") + "\n"
        return base + "\n".join(additions) + "\n"

    updated_tsv = _append_lines(orig_tsv, new_tsv_lines)
    updated_txt = _append_lines(orig_txt, new_tsv_lines)
    updated_pol = _append_lines(orig_pol, new_pol_lines)

    diffs = {}
    for label, before, after in [
        ("geoip_RU_company_asns.tsv", orig_tsv, updated_tsv),
        ("geoip_RU_company_asns.txt", orig_txt, updated_txt),
        ("geoip_RU_company_asn_policy.tsv", orig_pol, updated_pol),
    ]:
        if before != after:
            diffs[label] = "".join(
                difflib.unified_diff(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    fromfile=f"a/{label}",
                    tofile=f"b/{label}",
                )
            )

    return {
        "has_changes": bool(selected),
        "selected_asns": [int(e["asn"]) for e in selected],
        "selected_entries": selected,
        "deferred": deferred,
        "batch_uncovered_v4_ips": batch_v4_ips,
        "batch_v6_prefixes": batch_v6_prefixes,
        "updated_files": {
            "tsv": updated_tsv,
            "txt": updated_txt,
            "policy": updated_pol,
        },
        "diffs": diffs,
    }


def apply_admission_plan(
    plan: dict[str, Any],
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    state_path: Path | None = None,
) -> None:
    """Atomically write validated registry changes and transition state to PR_PENDING."""
    if not plan["has_changes"]:
        return

    tsv_path = data_dir / "geoip_RU_company_asns.tsv"
    policy_path = data_dir / "geoip_RU_company_asn_policy.tsv"
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH

    atomic_write(tsv_path, plan["updated_files"]["tsv"])
    atomic_write(company_txt_path, plan["updated_files"]["txt"])
    atomic_write(policy_path, plan["updated_files"]["policy"])

    # Verify post-write registry and policy invariants immediately
    reg = read_company_registry(tsv_path, global_guard_path=guard_path)
    read_policy(policy_path, reg, global_guard_path=guard_path)
    txt_reg = read_company_registry(company_txt_path, global_guard_path=guard_path)
    if reg != txt_reg:
        raise ValueError("Synchronization mismatch between geoip_RU_company_asns.tsv and geoip_RU_company_asns.txt")

    for asn in plan["selected_asns"]:
        key = str(asn)
        if key in (state.get("candidates") or {}):
            state["candidates"][key]["lifecycle_status"] = "PR_PENDING"

    for item in plan["deferred"]:
        if item["reason"].startswith("exceeds_single_asn_ipv4_budget"):
            key = str(item["asn"])
            if key in (state.get("candidates") or {}):
                state["candidates"][key]["lifecycle_status"] = "VALIDATION_FAILED"
                state["candidates"][key]["deferred_reason"] = item["reason"]

    save_research_state(state_path, state)


def mark_admitted_from_registries(
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> list[int]:
    """Transition candidates already present in production registries to ADMITTED."""
    current = (now or datetime.now(timezone.utc)).isoformat()
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH
    reg = read_company_registry(data_dir / "geoip_RU_company_asns.tsv", global_guard_path=guard_path)
    overlay = read_overlay_registry(OVERLAY_DEFAULT_PATH, global_guard_path=guard_path)
    known = set(reg) | set(overlay)
    marked: list[int] = []
    for key, entry in (state.get("candidates") or {}).items():
        try:
            asn = int(key)
        except ValueError:
            continue
        if asn in known and entry.get("lifecycle_status") != "ADMITTED":
            entry["lifecycle_status"] = "ADMITTED"
            entry["admitted_at"] = current
            marked.append(asn)
    if marked and state_path is not None:
        save_research_state(state_path, state)
    return sorted(marked)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--company-txt", type=Path, default=DEFAULT_COMPANY_TXT_PATH)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE_PATH)
    parser.add_argument("--max-batch-asns", type=int, default=DEFAULT_MAX_BATCH_ASNS)
    parser.add_argument("--max-asn-ipv4-ips", type=int, default=DEFAULT_MAX_ASN_IPV4_IPS)
    parser.add_argument("--max-batch-ipv4-ips", type=int, default=DEFAULT_MAX_BATCH_IPV4_IPS)
    parser.add_argument("--max-batch-ipv6-prefixes", type=int, default=DEFAULT_MAX_BATCH_IPV6_PREFIXES)
    parser.add_argument("--max-evidence-age-days", type=int, default=DEFAULT_MAX_EVIDENCE_AGE_DAYS)
    parser.add_argument("--apply", action="store_true", help="Write registry changes and update research state")
    parser.add_argument("--dry-run", action="store_true", help="Compute plan and diff without mutating files")
    parser.add_argument("--mark-admitted", action="store_true", help="Sync ADMITTED status from current registries")
    parser.add_argument("--allow-extended-batch", action="store_true", help="Allow manual override above DEFAULT_MAX_BATCH_ASNS=25")
    parser.add_argument("--plan-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.max_batch_asns <= 0:
        raise SystemExit("--max-batch-asns must be positive")
    if args.max_batch_asns > DEFAULT_MAX_BATCH_ASNS and not args.allow_extended_batch:
        raise SystemExit(
            f"--max-batch-asns={args.max_batch_asns} exceeds DEFAULT_MAX_BATCH_ASNS={DEFAULT_MAX_BATCH_ASNS}; "
            "pass --allow-extended-batch only for explicit manual overrides"
        )

    state = load_research_state(args.state)
    if args.mark_admitted:
        marked = mark_admitted_from_registries(state, data_dir=args.data_dir, state_path=args.state if args.apply else None)
        print(f"Synced ADMITTED status for {len(marked)} ASN(s)")

    plan = plan_admission_batch(
        state,
        data_dir=args.data_dir,
        company_txt_path=args.company_txt,
        max_batch_asns=args.max_batch_asns,
        max_asn_ipv4_ips=args.max_asn_ipv4_ips,
        max_batch_ipv4_ips=args.max_batch_ipv4_ips,
        max_batch_ipv6_prefixes=args.max_batch_ipv6_prefixes,
        max_evidence_age_days=args.max_evidence_age_days,
    )

    if args.apply and not args.dry_run:
        apply_admission_plan(
            plan,
            state,
            data_dir=args.data_dir,
            company_txt_path=args.company_txt,
            state_path=args.state,
        )

    summary = {
        "mode": "dry-run" if (args.dry_run or not args.apply) else "apply",
        "has_changes": plan["has_changes"],
        "selected_asns": plan["selected_asns"],
        "deferred": plan["deferred"],
        "batch_uncovered_v4_ips": plan["batch_uncovered_v4_ips"],
        "batch_v6_prefixes": plan["batch_v6_prefixes"],
    }
    if args.plan_out:
        atomic_write(args.plan_out, json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    for name, diff_text in plan["diffs"].items():
        print(f"--- DIFF: {name} ---")
        print(diff_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
