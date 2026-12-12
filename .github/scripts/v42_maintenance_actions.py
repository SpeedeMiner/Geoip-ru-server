#!/usr/bin/env python3
"""Unified, safety-gated maintenance actions for GeoIP v42 registries and policy files."""
from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
from v41_static_overrides import parse_overrides, read_overrides
from v42_asn_admission import (
    DEFAULT_MAX_BATCH_ASNS,
    DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    MAX_FUTURE_CLOCK_SKEW_SECONDS,
    REQUIRED_PR_CHECKS,
    _evaluate_pr_checks,
    _is_merge_published,
    _parse_iso_dt,
    _sanitize_tsv_field,
)
from v42_asn_research import RULES_VERSION, atomic_write
from v42_service_overlay import read_overlay_registry

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_COMPANY_TXT_PATH = REPO_ROOT / "geoip_RU_company_asns.txt"
DEFAULT_MAINTENANCE_STATE_PATH = DATA_DIR / "v42-maintenance-actions-state.json"

MAINTENANCE_RULES_VERSION = RULES_VERSION
MANAGED_MAINTENANCE_BRANCH = "auto/v42-maintenance-actions"
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

MAINTENANCE_ACTION_TYPES = frozenset({
    "ADD_ASN",
    "UPDATE_CORPORATE_GROUP",
    "RECLASSIFY_POLICY_CLASS",
    "ADD_LOCAL_CLOUD",
    "REMOVE_LOCAL_CLOUD",
    "UPDATE_OVERLAY_EXCLUSIONS",
    "RENEW_REVIEW_DATE",
    "ADJUST_STATIC_OVERRIDE",
    "UPDATE_VERIFIED_PREFIXES",
    "REMOVE_STALE_RULE",
})

PROTECTED_IMMUTABLE_FILES = frozenset({
    "v41-global-infrastructure-asns.tsv",
    "v41-reviewed-rkn-ip-records.tsv",
    "v41-legacy-retention.tsv",
})

RENEWABLE_REGISTRIES = frozenset({
    "v41-temporary-release-retention.tsv",
    "v41-static-overrides.tsv",
    "v41-reviewed-corporate-byoip.tsv",
    "v41-reviewed-reachable-cdn.tsv",
    "v41-reviewed-unreachable.tsv",
    "v41-routing-fixtures.tsv",
    "v41-regional-admission-exclusions.tsv",
    "v41-reviewed-ipv6-admission-exclusions.tsv",
    "v42-verified-service-overlay.tsv",
})

PREFIX_UPDATE_REGISTRIES = frozenset({
    "v41-temporary-release-retention.tsv",
    "v41-reviewed-corporate-byoip.tsv",
    "v41-reviewed-reachable-cdn.tsv",
    "v41-reviewed-unreachable.tsv",
    "v41-routing-fixtures.tsv",
    "v41-regional-admission-exclusions.tsv",
    "v41-reviewed-ipv6-admission-exclusions.tsv",
})

REMOVABLE_REGISTRIES = frozenset({
    "geoip_RU_company_asns.tsv",
    "geoip_RU_company_asn_policy.tsv",
    "v42-verified-service-overlay.tsv",
    "v41-static-overrides.tsv",
    "v41-temporary-release-retention.tsv",
    "v41-reviewed-corporate-byoip.tsv",
    "v41-reviewed-reachable-cdn.tsv",
    "v41-reviewed-unreachable.tsv",
    "v41-routing-fixtures.tsv",
    "v41-regional-admission-exclusions.tsv",
    "v41-reviewed-ipv6-admission-exclusions.tsv",
})

ALLOWED_TARGETS_BY_ACTION: dict[str, frozenset[str]] = {
    "ADD_ASN": frozenset({"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv", "v42-verified-service-overlay.tsv"}),
    "UPDATE_CORPORATE_GROUP": frozenset({"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv"}),
    "RECLASSIFY_POLICY_CLASS": frozenset({"geoip_RU_company_asn_policy.tsv"}),
    "ADD_LOCAL_CLOUD": frozenset({"geoip_RU_company_asn_policy.tsv"}),
    "REMOVE_LOCAL_CLOUD": frozenset({"geoip_RU_company_asn_policy.tsv"}),
    "UPDATE_OVERLAY_EXCLUSIONS": frozenset({"v42-verified-service-overlay.tsv"}),
    "RENEW_REVIEW_DATE": RENEWABLE_REGISTRIES,
    "ADJUST_STATIC_OVERRIDE": frozenset({"v41-static-overrides.tsv"}),
    "UPDATE_VERIFIED_PREFIXES": PREFIX_UPDATE_REGISTRIES,
    "REMOVE_STALE_RULE": REMOVABLE_REGISTRIES,
}

ROW_KEY_COLS_BY_FILE: dict[str, tuple[str, ...]] = {
    "geoip_RU_company_asns.tsv": ("asn",),
    "geoip_RU_company_asn_policy.tsv": ("asn",),
    "v41-temporary-release-retention.tsv": ("prefix",),
    "v41-static-overrides.tsv": ("cidr", "asn"),
    "v41-reviewed-corporate-byoip.tsv": ("prefix", "company"),
    "v41-reviewed-reachable-cdn.tsv": ("address", "provider"),
    "v41-reviewed-unreachable.tsv": ("cidr", "kind"),
    "v41-routing-fixtures.tsv": ("service", "address"),
    "v41-regional-admission-exclusions.tsv": ("prefix", "origin_asn"),
    "v41-reviewed-ipv6-admission-exclusions.tsv": ("prefix", "origin_asn"),
    "v42-verified-service-overlay.tsv": ("asn",),
}

FORBIDDEN_PROTECTION_KEYWORDS = (
    "weaken_global_guard",
    "disable_global_guard",
    "allow_as714",
    "remove_as714",
    "weaken_telegram",
    "weaken_private",
    "disable_hard_policy_gate",
    "disable_unobserved_ipv6_guard",
)

ACTIVE_MAINTENANCE_PR_STATUSES = frozenset({
    "VALIDATION_PENDING",
    "PLANNED",
    "PR_CREATED",
    "CI_PENDING",
    "MERGE_PENDING",
})


def load_maintenance_state(path: Path | None) -> dict[str, Any]:
    default = {
        "schema": "v42-maintenance-actions-v1",
        "rules_version": MAINTENANCE_RULES_VERSION,
        "state_version": 0,
        "batches": {},
        "actions": {},
    }
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default
        data.setdefault("schema", "v42-maintenance-actions-v1")
        data.setdefault("rules_version", MAINTENANCE_RULES_VERSION)
        data.setdefault("state_version", 0)
        if not isinstance(data.get("batches"), dict):
            data["batches"] = {}
        if not isinstance(data.get("actions"), dict):
            data["actions"] = {}
        return data
    except (OSError, ValueError):
        return default


def save_maintenance_state(path: Path | None, state: dict[str, Any]) -> None:
    if path is None:
        return
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def compute_action_fingerprint(action_payload: dict[str, Any]) -> str:
    clean = {
        "action_type": action_payload.get("action_type", ""),
        "target_file": action_payload.get("target_file", ""),
        "subject_asn": action_payload.get("subject_asn"),
        "original_record": action_payload.get("original_record") or {},
        "proposed_record": action_payload.get("proposed_record") or {},
        "reason": action_payload.get("reason", ""),
        "rules_version": action_payload.get("rules_version", ""),
    }
    encoded = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_maintenance_action(
    *,
    action_type: str,
    target_file: str,
    original_record: dict[str, Any],
    proposed_record: dict[str, Any],
    evidence_fingerprint: str = "",
    rules_version: str = MAINTENANCE_RULES_VERSION,
    base_sha: str = "",
    reason: str,
    constraints: list[str] | None = None,
    requires_fixed_input_comparison: bool = False,
    mandatory_checks: list[str] | None = None,
    mandatory_check_results: dict[str, str] | None = None,
    execution_status: str = "PENDING",
    source: str = "manual",
    source_key: str = "",
    subject_asn: int | None = None,
    evidence_fetched_at: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a canonical maintenance action record with full audit metadata."""
    current = (now or datetime.now(timezone.utc)).isoformat()
    action: dict[str, Any] = {
        "action_type": action_type,
        "source": source,
        "source_key": source_key,
        "subject_asn": int(subject_asn) if subject_asn is not None else None,
        "target_file": target_file,
        "original_record": dict(original_record or {}),
        "proposed_record": dict(proposed_record or {}),
        "evidence_fingerprint": evidence_fingerprint,
        "rules_version": rules_version,
        "base_sha": base_sha,
        "reason": reason,
        "constraints": list(constraints or []),
        "requires_fixed_input_comparison": bool(requires_fixed_input_comparison),
        "mandatory_checks": list(mandatory_checks or ["build", "publish-preflight"]),
        "mandatory_check_results": dict(mandatory_check_results or {}),
        "execution_status": execution_status,
        "evidence_fetched_at": evidence_fetched_at or current,
        "created_at": current,
        "updated_at": current,
        "pr_number": None,
        "pr_url": "",
        "head_sha": "",
        "merge_sha": "",
    }
    if not action["evidence_fingerprint"]:
        action["evidence_fingerprint"] = compute_action_fingerprint(action)
    action_hash = hashlib.sha256(
        json.dumps(
            {
                "action_type": action_type,
                "target_file": target_file,
                "source_key": source_key,
                "subject_asn": action["subject_asn"],
                "evidence_fingerprint": action["evidence_fingerprint"],
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:12]
    action["action_id"] = f"act-{action_hash}"
    return action


def _normalize_asn_str(val: Any) -> str:
    if val is None:
        return ""
    s = str(val).strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    return f"AS{int(s)}" if s.isdigit() else ""


def validate_maintenance_action(
    action: dict[str, Any],
    *,
    data_dir: Path,
    global_guard_asns: frozenset[int],
    now: datetime,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> tuple[bool, str]:
    """Validate action semantics, safety gates, immutability, and evidence freshness."""
    atype = str(action.get("action_type") or "")
    if atype not in MAINTENANCE_ACTION_TYPES:
        return False, f"unsupported_action_type:{atype}"

    target = str(action.get("target_file") or "")
    if target in PROTECTED_IMMUTABLE_FILES:
        return False, f"protected_immutable_file:{target}"
    allowed_targets = ALLOWED_TARGETS_BY_ACTION.get(atype, frozenset())
    if target not in allowed_targets:
        return False, f"disallowed_target_for_{atype}:{target}"

    reason_low = str(action.get("reason") or "").lower()
    if any(kw in reason_low for kw in FORBIDDEN_PROTECTION_KEYWORDS):
        return False, "forbidden_protection_weakening"

    if action.get("rules_version") != MAINTENANCE_RULES_VERSION:
        return False, f"rules_version_mismatch:{action.get('rules_version')}"
    if not str(action.get("evidence_fingerprint") or "").strip():
        return False, "missing_evidence_fingerprint"

    fetched_at = _parse_iso_dt(action.get("evidence_fetched_at"))
    if fetched_at is None:
        return False, "missing_evidence_timestamp"
    if fetched_at > now + timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        return False, "future_evidence_timestamp"
    if (now - fetched_at) > timedelta(days=max_evidence_age_days):
        return False, "stale_evidence_timestamp"

    asn = action.get("subject_asn")
    if asn is not None:
        try:
            asn_int = int(asn)
        except (TypeError, ValueError):
            return False, "invalid_subject_asn"
        if asn_int in global_guard_asns and atype != "REMOVE_STALE_RULE":
            return False, f"global_guard_forbidden:AS{asn_int}"

    target_path = data_dir / target
    if not target_path.is_file():
        return False, f"missing_target_file:{target}"

    prop = action.get("proposed_record") or {}
    orig = action.get("original_record") or {}

    if atype in {"RECLASSIFY_POLICY_CLASS", "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD"}:
        cls_val = str(prop.get("policy_class") or "")
        if cls_val not in {"CORE_CORPORATE", "SHARED_INFRA"}:
            return False, f"invalid_policy_class:{cls_val}"
        if atype == "ADD_LOCAL_CLOUD" and "LOCAL_CLOUD" not in str(prop.get("note") or ""):
            return False, "missing_local_cloud_marker"
        if atype == "REMOVE_LOCAL_CLOUD" and "LOCAL_CLOUD" in str(prop.get("note") or ""):
            return False, "local_cloud_marker_still_present"

    if atype == "REMOVE_STALE_RULE":
        if not orig:
            return False, "missing_original_record_for_removal"
        if target in {"v41-static-overrides.tsv", "v41-temporary-release-retention.tsv"}:
            if not action.get("requires_fixed_input_comparison"):
                return False, "missing_fixed_input_comparison_flag"
            res_map = action.get("mandatory_check_results") or {}
            if res_map.get("fixed_input_comparison") != "PASS":
                return False, "fixed_input_comparison_not_passed"
            if target == "v41-static-overrides.tsv" and res_map.get("bgp_loss_resilient") != "PASS":
                return False, "bgp_loss_resilience_not_confirmed"

    if atype == "RENEW_REVIEW_DATE" and not prop:
        return False, "missing_proposed_record_for_renewal"

    return True, "ok"


def _row_identity(target_file: str, record: dict[str, Any]) -> str:
    cols = ROW_KEY_COLS_BY_FILE.get(target_file, ())
    lower_map = {str(k).lower(): v for k, v in record.items()}
    parts = []
    for col in cols:
        val = str(record.get(col) if col in record else lower_map.get(col.lower(), "") or "").strip()
        if col.lower() == "asn":
            val = _normalize_asn_str(val) or val
        parts.append(val)
    return "|".join(parts)


def resolve_asn_action_conflicts(actions: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect and block conflicting actions on the same ASN; merge only compatible ones."""
    by_asn: dict[int, list[dict[str, Any]]] = {}
    no_asn: list[dict[str, Any]] = []
    for act in actions:
        if act.get("subject_asn") is not None:
            by_asn.setdefault(int(act["subject_asn"]), []).append(act)
        else:
            no_asn.append(act)

    accepted: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []

    for asn in sorted(by_asn):
        group = by_asn[asn]
        if len(group) == 1:
            accepted.append(group[0])
            continue

        conflict_reasons: list[str] = []
        types = {a["action_type"] for a in group}
        if "ADD_LOCAL_CLOUD" in types and "REMOVE_LOCAL_CLOUD" in types:
            conflict_reasons.append("contradictory_local_cloud_add_and_remove")
        if "ADD_LOCAL_CLOUD" in types and any(
            a["action_type"] == "RECLASSIFY_POLICY_CLASS"
            and (a.get("proposed_record") or {}).get("policy_class") == "CORE_CORPORATE"
            for a in group
        ):
            conflict_reasons.append("local_cloud_conflicts_with_core_corporate")

        reclasses = {
            (a.get("proposed_record") or {}).get("policy_class", "")
            for a in group
            if a["action_type"] == "RECLASSIFY_POLICY_CLASS"
        }
        if len(reclasses) > 1:
            conflict_reasons.append(f"conflicting_reclassifications:{sorted(reclasses)}")

        corp_groups = {
            (a.get("proposed_record") or {}).get("group", "")
            for a in group
            if a["action_type"] == "UPDATE_CORPORATE_GROUP"
        }
        if len(corp_groups) > 1:
            conflict_reasons.append(f"conflicting_corporate_groups:{sorted(corp_groups)}")

        # Removing and modifying/renewing the same target row conflicts
        by_target: dict[str, list[dict[str, Any]]] = {}
        for a in group:
            by_target.setdefault(a["target_file"], []).append(a)
        for tgt, t_acts in by_target.items():
            t_types = {x["action_type"] for x in t_acts}
            if "REMOVE_STALE_RULE" in t_types and len(t_acts) > 1:
                conflict_reasons.append(f"remove_conflicts_with_other_edits_on_{tgt}")

        if conflict_reasons:
            reason = "; ".join(conflict_reasons)
            conflicts.append({"subject_asn": asn, "reason": reason, "action_ids": [a["action_id"] for a in group]})
            for a in group:
                blocked_copy = dict(a)
                blocked_copy["execution_status"] = "CONFLICT_BLOCKED"
                blocked_copy["constraints"] = list(blocked_copy.get("constraints") or []) + [f"conflict:{reason}"]
                blocked.append(blocked_copy)
        else:
            # Compatible actions on same ASN with verified evidence are ordered deterministically
            ordered = sorted(group, key=lambda a: (a["target_file"], a["action_type"], a["action_id"]))
            accepted.extend(ordered)

    # Non-ASN actions: check duplicate edits on the same (target_file, row_identity)
    by_row: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for act in no_asn:
        rk = _row_identity(act["target_file"], act.get("original_record") or act.get("proposed_record") or {})
        by_row.setdefault((act["target_file"], rk), []).append(act)

    for (tgt, rk), r_acts in sorted(by_row.items()):
        if len(r_acts) == 1:
            accepted.append(r_acts[0])
            continue
        r_types = {x["action_type"] for x in r_acts}
        if "REMOVE_STALE_RULE" in r_types or len(r_acts) > 1:
            reason = f"conflicting_non_asn_actions_on_{tgt}:{rk}"
            conflicts.append({"subject_asn": None, "target": tgt, "row": rk, "reason": reason, "action_ids": [a["action_id"] for a in r_acts]})
            for a in r_acts:
                blocked_copy = dict(a)
                blocked_copy["execution_status"] = "CONFLICT_BLOCKED"
                blocked.append(blocked_copy)

    return {"accepted": accepted, "blocked": blocked, "conflicts": conflicts}


def actions_from_findings_state(
    findings_state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    base_sha: str = "",
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Convert actionable CONFIRMED/POLICY_VIOLATION findings into structured maintenance actions."""
    current = now or datetime.now(timezone.utc)
    company_reg = read_company_registry(data_dir / "geoip_RU_company_asns.tsv")
    policy_reg = read_policy(data_dir / "geoip_RU_company_asn_policy.tsv", company_reg)
    overlay_reg = read_overlay_registry(data_dir / "v42-verified-service-overlay.tsv") if (data_dir / "v42-verified-service-overlay.tsv").is_file() else {}

    out: list[dict[str, Any]] = []
    findings = findings_state.get("findings") or {}
    for fkey in sorted(findings):
        f = findings[fkey]
        if not isinstance(f, dict):
            continue
        status = str(f.get("status") or "")
        rec_action = str(f.get("recommended_action") or "")
        if status not in {"CONFIRMED", "POLICY_VIOLATION"}:
            continue
        if rec_action in {"", "NONE", "PERIODIC_RECHECK", "RETRY_WHEN_SOURCE_AVAILABLE", "COLLECT_MULTI_SOURCE_INFRA_EVIDENCE"}:
            continue

        asn = int(f.get("asn") or 0)
        if asn <= 0:
            continue
        ev_ts = str(f.get("last_researched") or current.isoformat())
        fp = str(f.get("evidence_fingerprint") or "")

        if rec_action == "RECLASSIFY_SHARED_INFRA" and asn in policy_reg:
            cur_pol = policy_reg[asn]
            cur_cls = cur_pol.get("class") or cur_pol.get("policy_class") or ""
            if cur_cls == "SHARED_INFRA":
                continue
            orig = {
                "asn": f"AS{asn}",
                "policy_class": cur_cls,
                "group": cur_pol["group"],
                "note": cur_pol["note"],
            }
            prop = {
                "asn": f"AS{asn}",
                "policy_class": "SHARED_INFRA",
                "group": cur_pol["group"],
                "note": "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks",
            }
            out.append(build_maintenance_action(
                action_type="RECLASSIFY_POLICY_CLASS",
                target_file="geoip_RU_company_asn_policy.tsv",
                original_record=orig,
                proposed_record=prop,
                evidence_fingerprint=fp,
                base_sha=base_sha,
                reason=str(f.get("resolution") or "Confirmed mixed/shared hosting evidence"),
                source="findings",
                source_key=fkey,
                subject_asn=asn,
                evidence_fetched_at=ev_ts,
                now=current,
            ))
        elif rec_action in {"OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP", "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION"}:
            if asn in company_reg:
                orig_comp = {"asn": f"AS{asn}", **company_reg[asn]}
                out.append(build_maintenance_action(
                    action_type="REMOVE_STALE_RULE",
                    target_file="geoip_RU_company_asns.tsv",
                    original_record=orig_comp,
                    proposed_record={},
                    evidence_fingerprint=fp,
                    base_sha=base_sha,
                    reason=f"Remove AS{asn} due to {rec_action}",
                    source="findings",
                    source_key=fkey,
                    subject_asn=asn,
                    evidence_fetched_at=ev_ts,
                    now=current,
                ))
            if asn in overlay_reg:
                orig_ov = {"asn": f"AS{asn}", **overlay_reg[asn]}
                out.append(build_maintenance_action(
                    action_type="REMOVE_STALE_RULE",
                    target_file="v42-verified-service-overlay.tsv",
                    original_record=orig_ov,
                    proposed_record={},
                    evidence_fingerprint=fp,
                    base_sha=base_sha,
                    reason=f"Remove overlay AS{asn} due to {rec_action}",
                    source="findings",
                    source_key=fkey,
                    subject_asn=asn,
                    evidence_fetched_at=ev_ts,
                    now=current,
                ))
    return out


def actions_from_review_report(
    review_report: dict[str, Any],
    *,
    base_sha: str = "",
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Convert proposed_maintenance_actions from v42_review_schedule into canonical actions."""
    current = now or datetime.now(timezone.utc)
    out: list[dict[str, Any]] = []
    for item in review_report.get("proposed_maintenance_actions") or []:
        if not isinstance(item, dict):
            continue
        out.append(build_maintenance_action(
            action_type=str(item.get("action_type") or ""),
            target_file=str(item.get("target_file") or ""),
            original_record=dict(item.get("original_record") or {}),
            proposed_record=dict(item.get("proposed_record") or {}),
            evidence_fingerprint=str(item.get("evidence_fingerprint") or ""),
            rules_version=str(item.get("rules_version") or MAINTENANCE_RULES_VERSION),
            base_sha=base_sha,
            reason=str(item.get("reason") or ""),
            requires_fixed_input_comparison=bool(item.get("requires_fixed_input_comparison")),
            mandatory_checks=list(item.get("mandatory_checks") or ["build", "publish-preflight"]),
            mandatory_check_results=dict(item.get("mandatory_check_results") or {}),
            source=str(item.get("source") or "review_schedule"),
            source_key=str(item.get("source_key") or ""),
            subject_asn=item.get("subject_asn"),
            evidence_fetched_at=str(item.get("evidence_fetched_at") or current.isoformat()),
            now=current,
        ))
    return out


def _apply_tsv_actions(
    target_file: str,
    original_text: str,
    file_actions: list[dict[str, Any]],
) -> str:
    """Apply ordered validated actions to a TSV file deterministically."""
    if target_file == "v41-static-overrides.tsv":
        parse_overrides(io.StringIO(original_text), target_file)
    lines = original_text.splitlines()
    if not lines:
        raise ValueError(f"Empty TSV file: {target_file}")

    comment_prefix: list[str] = []
    has_header = True
    if target_file == "geoip_RU_company_asns.tsv":
        has_header = False
        headers = ["asn", "group", "entity", "evidence"]
        data_lines: list[str] = []
        for raw in lines:
            if raw.lstrip().startswith("#"):
                comment_prefix.append(raw)
            elif raw.strip():
                data_lines.append(raw)
        header_line = ""
    else:
        header_line = lines[0]
        headers = header_line.split("\t")
        data_lines = [raw for raw in lines[1:] if raw.strip()]

    policy_col_aliases = {
        "ASN": "asn",
        "EXCEPTION_CLASS": "policy_class",
        "COMPANY_GROUP": "group",
        "POLICY_NOTE": "note",
    }

    rows: list[dict[str, str]] = []
    for raw in data_lines:
        parts = raw.split("\t")
        while len(parts) < len(headers):
            parts.append("")
        rows.append(dict(zip(headers, parts[:len(headers)])))

    def _canonical_map(rec: dict[str, Any]) -> dict[str, str]:
        mapped: dict[str, str] = {}
        for k, v in rec.items():
            mapped[k] = _sanitize_tsv_field(str(v))
        for hdr, alias in policy_col_aliases.items():
            if hdr in headers and alias in mapped and hdr not in mapped:
                mapped[hdr] = mapped[alias]
            if alias in headers and hdr in mapped and alias not in mapped:
                mapped[alias] = mapped[hdr]
        return mapped

    for act in file_actions:
        atype = act["action_type"]
        orig = _canonical_map(act.get("original_record") or {})
        prop = _canonical_map(act.get("proposed_record") or {})

        if atype == "ADD_ASN":
            new_row = {h: prop.get(h, "") for h in headers}
            new_id = _row_identity(target_file, new_row)
            if any(_row_identity(target_file, r) == new_id for r in rows):
                raise ValueError(f"Duplicate row on ADD_ASN in {target_file}: {new_id}")
            rows.append(new_row)
            continue

        orig_id = _row_identity(target_file, orig)
        matched_idx = None
        for idx, r in enumerate(rows):
            if _row_identity(target_file, r) == orig_id:
                matched_idx = idx
                break
        if matched_idx is None:
            raise ValueError(f"Target row not found in {target_file} for {atype}: {orig_id}")

        if atype == "REMOVE_STALE_RULE":
            rows.pop(matched_idx)
        else:
            updated = dict(rows[matched_idx])
            for h in headers:
                if h in prop and prop[h] != "":
                    updated[h] = prop[h]
            rows[matched_idx] = updated

    out_lines = list(comment_prefix)
    if has_header:
        out_lines.append(header_line)
    for r in rows:
        out_lines.append("\t".join(_sanitize_tsv_field(r.get(h, "")) for h in headers))
    return "\n".join(out_lines) + "\n"


def _verify_registry_invariants(
    *,
    data_dir: Path,
    company_txt_path: Path,
    updated_contents: dict[str, str],
    guard_path: Path,
) -> None:
    """Verify post-edit invariants on temporary or on-disk content."""
    # Check company TSV/TXT sync if company_asns touched
    if "geoip_RU_company_asns.tsv" in updated_contents and "geoip_RU_company_asns.txt" in updated_contents:
        if updated_contents["geoip_RU_company_asns.tsv"] != updated_contents["geoip_RU_company_asns.txt"]:
            raise ValueError("geoip_RU_company_asns.tsv and geoip_RU_company_asns.txt out of sync")

    # Header-only is valid; never plan a malformed registry.
    if "v41-static-overrides.tsv" in updated_contents:
        parse_overrides(io.StringIO(updated_contents["v41-static-overrides.tsv"]), "v41-static-overrides.tsv")


def plan_maintenance_batch(
    actions: list[dict[str, Any]],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    base_sha: str = "",
    branch: str = MANAGED_MAINTENANCE_BRANCH,
    max_actions: int = DEFAULT_MAX_BATCH_ASNS,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate actions, resolve conflicts, and compute deterministic diffs."""
    current = now or datetime.now(timezone.utc)
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH
    global_guard_asns = load_global_guard_asns(guard_path)

    valid_actions: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for act in actions:
        ok, reason = validate_maintenance_action(
            act,
            data_dir=data_dir,
            global_guard_asns=global_guard_asns,
            now=current,
            max_evidence_age_days=max_evidence_age_days,
        )
        if ok:
            valid_actions.append(act)
        else:
            rej = dict(act)
            rej["execution_status"] = "REJECTED_POLICY"
            rej["rejection_reason"] = reason
            rejected.append(rej)

    resolved = resolve_asn_action_conflicts(valid_actions)
    blocked = rejected + resolved["blocked"]
    candidates = resolved["accepted"][:max_actions]
    deferred_cap = resolved["accepted"][max_actions:]

    by_file: dict[str, list[dict[str, Any]]] = {}
    for act in candidates:
        by_file.setdefault(act["target_file"], []).append(act)

    # Keep geoip_RU_company_asns.txt synchronized whenever geoip_RU_company_asns.tsv is edited
    updated_contents: dict[str, str] = {}
    original_contents: dict[str, str] = {}
    for target_file, file_acts in sorted(by_file.items()):
        path = data_dir / target_file
        orig_text = path.read_text(encoding="utf-8")
        original_contents[target_file] = orig_text
        updated_contents[target_file] = _apply_tsv_actions(target_file, orig_text, file_acts)

    if "geoip_RU_company_asns.tsv" in updated_contents and company_txt_path.is_file():
        original_contents["geoip_RU_company_asns.txt"] = company_txt_path.read_text(encoding="utf-8")
        updated_contents["geoip_RU_company_asns.txt"] = updated_contents["geoip_RU_company_asns.tsv"]

    _verify_registry_invariants(
        data_dir=data_dir,
        company_txt_path=company_txt_path,
        updated_contents=updated_contents,
        guard_path=guard_path,
    )

    diffs: dict[str, str] = {}
    touched_files: list[str] = []
    for label in sorted(updated_contents):
        before = original_contents[label]
        after = updated_contents[label]
        if before != after:
            rel_path = "geoip_RU_company_asns.txt" if label == "geoip_RU_company_asns.txt" else f".github/data/{label}"
            touched_files.append(rel_path)
            diffs[label] = "".join(
                difflib.unified_diff(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    fromfile=f"a/{rel_path}",
                    tofile=f"b/{rel_path}",
                )
            )

    fp_payload = json.dumps(
        [{"action_id": a["action_id"], "fp": a["evidence_fingerprint"]} for a in candidates],
        sort_keys=True,
    ).encode("utf-8")
    batch_fp = hashlib.sha256(fp_payload).hexdigest() if touched_files else ""
    batch_id = f"mnt-{current.strftime('%Y%m%dT%H%M%SZ')}-{batch_fp[:12]}" if touched_files else ""

    return {
        "has_changes": bool(touched_files),
        "batch_id": batch_id,
        "evidence_fingerprint": batch_fp,
        "rules_version": MAINTENANCE_RULES_VERSION,
        "base_sha": base_sha,
        "branch": branch,
        "created_at": current.isoformat(),
        "selected_actions": candidates,
        "blocked_actions": blocked,
        "conflicts": resolved["conflicts"],
        "deferred": deferred_cap,
        "touched_files": touched_files,
        "updated_contents": updated_contents,
        "diffs": diffs,
    }


def apply_maintenance_plan(
    plan: dict[str, Any],
    state: dict[str, Any],
    *,
    data_dir: Path = DATA_DIR,
    company_txt_path: Path = DEFAULT_COMPANY_TXT_PATH,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> str:
    """Atomically apply planned maintenance changes and record batch in state."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    if not plan.get("has_changes"):
        return ""

    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    if not guard_path.is_file():
        guard_path = DEFAULT_GLOBAL_GUARD_PATH

    updated_contents = plan.get("updated_contents") or {}
    if "v41-static-overrides.tsv" in updated_contents:
        # Check the current file and planned replacement before any write.
        read_overrides(data_dir / "v41-static-overrides.tsv")
        parse_overrides(io.StringIO(updated_contents["v41-static-overrides.tsv"]), "v41-static-overrides.tsv")

    for label, content in updated_contents.items():
        dest = company_txt_path if label == "geoip_RU_company_asns.txt" else (data_dir / label)
        atomic_write(dest, content)

    # Re-verify core loaders on disk after write
    comp_tsv = data_dir / "geoip_RU_company_asns.tsv"
    pol_tsv = data_dir / "geoip_RU_company_asn_policy.tsv"
    if comp_tsv.is_file() and pol_tsv.is_file():
        reg = read_company_registry(comp_tsv, global_guard_path=guard_path)
        read_policy(pol_tsv, reg, global_guard_path=guard_path)
    ov_tsv = data_dir / "v42-verified-service-overlay.tsv"
    if ov_tsv.is_file() and "v42-verified-service-overlay.tsv" in (plan.get("updated_contents") or {}):
        read_overlay_registry(ov_tsv, global_guard_path=guard_path)
    so_tsv = data_dir / "v41-static-overrides.tsv"
    if so_tsv.is_file() and "v41-static-overrides.tsv" in (plan.get("updated_contents") or {}):
        read_overrides(so_tsv)

    batch_id = str(plan["batch_id"])
    batches = state.setdefault("batches", {})
    actions_map = state.setdefault("actions", {})
    action_ids: list[str] = []
    for act in plan.get("selected_actions") or []:
        aid = str(act["action_id"])
        action_ids.append(aid)
        stored = dict(act)
        stored["execution_status"] = "VALIDATION_PENDING"
        stored["updated_at"] = now_iso
        actions_map[aid] = stored

    batches[batch_id] = {
        "batch_id": batch_id,
        "action_ids": action_ids,
        "touched_files": list(plan.get("touched_files") or []),
        "branch": str(plan.get("branch") or MANAGED_MAINTENANCE_BRANCH),
        "pr_number": None,
        "pr_url": "",
        "head_sha": "",
        "base_sha": str(plan.get("base_sha") or ""),
        "evidence_fingerprint": str(plan.get("evidence_fingerprint") or ""),
        "rules_version": str(plan.get("rules_version") or MAINTENANCE_RULES_VERSION),
        "status": "VALIDATION_PENDING",
        "ci_status": "NOT_STARTED",
        "ci_checks": {},
        "auto_merge_enabled": False,
        "merge_sha": "",
        "error_reasons": [],
        "created_at": str(plan.get("created_at") or now_iso),
        "updated_at": now_iso,
        "next_check_at": (current + timedelta(hours=6)).isoformat(),
    }
    save_maintenance_state(state_path, state)
    return batch_id


def record_maintenance_validation_outcome(
    state: dict[str, Any],
    batch_id: str,
    *,
    passed: bool,
    error_reason: str = "",
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    batch = (state.get("batches") or {}).get(batch_id)
    if not isinstance(batch, dict):
        return
    new_status = "PLANNED" if passed else "VALIDATION_FAILED"
    batch["status"] = new_status
    batch["updated_at"] = now_iso
    if not passed and error_reason and error_reason not in batch.setdefault("error_reasons", []):
        batch["error_reasons"].append(error_reason)
    for aid in batch.get("action_ids") or []:
        act = (state.get("actions") or {}).get(aid)
        if isinstance(act, dict):
            act["execution_status"] = new_status
            act["updated_at"] = now_iso
    if state_path is not None:
        save_maintenance_state(state_path, state)


def record_maintenance_auth_blocked(
    state: dict[str, Any],
    *,
    batch_id: str | None = None,
    plan: dict[str, Any] | None = None,
    reason: str = "missing_auto_admission_token",
    state_path: Path | None = None,
    now: datetime | None = None,
) -> str:
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    batches = state.setdefault("batches", {})
    actions_map = state.setdefault("actions", {})
    bid = batch_id or str((plan or {}).get("batch_id") or "")
    if bid and isinstance(batches.get(bid), dict):
        batch = batches[bid]
        batch["status"] = "BLOCKED_AUTHORIZATION"
        batch["updated_at"] = now_iso
        if reason and reason not in batch.setdefault("error_reasons", []):
            batch["error_reasons"].append(reason)
    elif plan and plan.get("has_changes") and bid:
        action_ids = []
        for act in plan.get("selected_actions") or []:
            aid = str(act["action_id"])
            action_ids.append(aid)
            st = dict(act)
            st["execution_status"] = "BLOCKED_AUTHORIZATION"
            st["updated_at"] = now_iso
            actions_map[aid] = st
        batches[bid] = {
            "batch_id": bid,
            "action_ids": action_ids,
            "touched_files": list(plan.get("touched_files") or []),
            "branch": str(plan.get("branch") or MANAGED_MAINTENANCE_BRANCH),
            "pr_number": None,
            "pr_url": "",
            "head_sha": "",
            "base_sha": str(plan.get("base_sha") or ""),
            "evidence_fingerprint": str(plan.get("evidence_fingerprint") or ""),
            "status": "BLOCKED_AUTHORIZATION",
            "error_reasons": [reason] if reason else [],
            "created_at": now_iso,
            "updated_at": now_iso,
        }
    if state_path is not None:
        save_maintenance_state(state_path, state)
    return bid


def rollback_uncreated_maintenance_pr(
    state: dict[str, Any],
    batch_id: str,
    *,
    reason: str,
    is_auth_error: bool = False,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    if is_auth_error:
        record_maintenance_auth_blocked(state, batch_id=batch_id, reason=reason, state_path=state_path, now=now)
        return
    current = (now or datetime.now(timezone.utc)).isoformat()
    batch = (state.get("batches") or {}).get(batch_id)
    if not isinstance(batch, dict):
        return
    batch["status"] = "PUSH_OR_PR_FAILED"
    batch["updated_at"] = current
    if reason and reason not in batch.setdefault("error_reasons", []):
        batch["error_reasons"].append(reason)
    for aid in batch.get("action_ids") or []:
        act = (state.get("actions") or {}).get(aid)
        if isinstance(act, dict):
            act["execution_status"] = "REQUEUED"
            act["updated_at"] = current
    if state_path is not None:
        save_maintenance_state(state_path, state)


def record_maintenance_pr_created(
    state: dict[str, Any],
    batch_id: str,
    *,
    pr_number: int,
    pr_url: str,
    head_sha: str,
    base_sha: str,
    auto_merge_enabled: bool = False,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> None:
    if pr_number <= 0:
        raise ValueError(f"Invalid pr_number: {pr_number}")
    if not _SHA40_RE.fullmatch(head_sha) or not _SHA40_RE.fullmatch(base_sha):
        raise ValueError("head_sha and base_sha must be 40-char lowercase hex SHAs")
    current = (now or datetime.now(timezone.utc)).isoformat()
    batch = (state.get("batches") or {}).get(batch_id)
    if not isinstance(batch, dict):
        raise ValueError(f"Unknown maintenance batch: {batch_id}")
    batch["pr_number"] = int(pr_number)
    batch["pr_url"] = str(pr_url)
    batch["head_sha"] = head_sha
    batch["base_sha"] = base_sha
    batch["auto_merge_enabled"] = bool(auto_merge_enabled)
    batch["ci_status"] = "PENDING"
    batch["status"] = "PR_CREATED"
    batch["updated_at"] = current
    for aid in batch.get("action_ids") or []:
        act = (state.get("actions") or {}).get(aid)
        if isinstance(act, dict):
            act["execution_status"] = "PR_CREATED"
            act["pr_number"] = int(pr_number)
            act["pr_url"] = str(pr_url)
            act["head_sha"] = head_sha
            act["updated_at"] = current
    if state_path is not None:
        save_maintenance_state(state_path, state)


def reconcile_maintenance_state(
    state: dict[str, Any],
    *,
    github_prs: list[dict[str, Any]],
    current_main_sha: str,
    published_manifest: dict[str, Any] | None = None,
    published_release_confirmed: bool = False,
    is_ancestor_fn: Callable[[str, str], bool] | None = None,
    has_valid_token: bool = True,
    token_error: str = "",
    state_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile open/merged/closed maintenance PRs with GitHub and release state."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    pr_by_number = {int(pr["number"]): pr for pr in github_prs if isinstance(pr, dict) and pr.get("number")}

    batches = state.setdefault("batches", {})
    actions_map = state.setdefault("actions", {})
    actions_taken: list[dict[str, Any]] = []
    active_pr_locked = False
    lock_reason = ""
    mutated = False

    for batch_id in sorted(batches):
        batch = batches[batch_id]
        if not isinstance(batch, dict):
            continue
        b_status = str(batch.get("status") or "")
        if b_status in {"PUBLISHED", "CLOSED_WITHOUT_MERGE", "SUPERSEDED_REQUEUED", "PUSH_OR_PR_FAILED"}:
            continue
        if b_status == "BLOCKED_AUTHORIZATION":
            if has_valid_token:
                batch["status"] = "SUPERSEDED_REQUEUED"
                batch["updated_at"] = now_iso
                for aid in batch.get("action_ids") or []:
                    if aid in actions_map:
                        actions_map[aid]["execution_status"] = "REQUEUED"
                        actions_map[aid]["updated_at"] = now_iso
                actions_taken.append({"batch_id": batch_id, "action": "requeue_after_auth_restored"})
                mutated = True
            elif token_error:
                if token_error not in batch.setdefault("error_reasons", []):
                    batch["error_reasons"].append(token_error)
                mutated = True
            continue

        if b_status in {"APPLIED", "MERGED"}:
            merge_sha = str(batch.get("merge_sha") or "")
            pub_ok = _is_merge_published(
                merge_sha,
                published_manifest=published_manifest,
                published_release_confirmed=published_release_confirmed,
                is_ancestor_fn=is_ancestor_fn,
            )
            if pub_ok:
                batch["status"] = "PUBLISHED"
                batch["updated_at"] = now_iso
                for aid in batch.get("action_ids") or []:
                    if aid in actions_map:
                        actions_map[aid]["execution_status"] = "PUBLISHED"
                        actions_map[aid]["updated_at"] = now_iso
                actions_taken.append({"batch_id": batch_id, "action": "confirmed_published"})
                mutated = True
            continue

        pr_num = batch.get("pr_number")
        pr = pr_by_number.get(int(pr_num)) if pr_num else None
        if pr is None:
            continue

        pr_state = str(pr.get("state") or "").upper()
        if pr_state == "OPEN":
            ci_state, checks_map, failed_checks = _evaluate_pr_checks(pr)
            batch["ci_checks"] = checks_map
            batch["updated_at"] = now_iso
            if ci_state == "FAILED":
                batch["ci_status"] = "FAILED"
                batch["status"] = "CI_FAILED"
                actions_taken.append({"batch_id": batch_id, "action": "ci_failed", "failed_checks": failed_checks})
            elif ci_state == "PENDING":
                batch["ci_status"] = "PENDING"
                batch["status"] = "CI_PENDING"
                active_pr_locked = True
                lock_reason = lock_reason or "ci_in_progress"
                actions_taken.append({"batch_id": batch_id, "action": "wait_ci_pending"})
            else:
                batch["ci_status"] = "SUCCESS"
                batch["status"] = "MERGE_PENDING"
                if pr.get("autoMergeRequest"):
                    active_pr_locked = True
                    lock_reason = lock_reason or "auto_merge_in_progress"
                actions_taken.append({"batch_id": batch_id, "action": "merge_pending"})
            for aid in batch.get("action_ids") or []:
                if aid in actions_map:
                    actions_map[aid]["execution_status"] = batch["status"]
                    actions_map[aid]["updated_at"] = now_iso
            mutated = True
        elif pr_state == "CLOSED":
            batch["status"] = "CLOSED_WITHOUT_MERGE"
            batch["updated_at"] = now_iso
            for aid in batch.get("action_ids") or []:
                if aid in actions_map:
                    actions_map[aid]["execution_status"] = "REQUEUED"
                    actions_map[aid]["updated_at"] = now_iso
            actions_taken.append({"batch_id": batch_id, "action": "closed_without_merge"})
            mutated = True
        elif pr_state == "MERGED":
            merge_sha = str((pr.get("mergeCommit") or {}).get("oid") or pr.get("merge_commit_sha") or "")
            batch["merge_sha"] = merge_sha
            pub_ok = _is_merge_published(
                merge_sha,
                published_manifest=published_manifest,
                published_release_confirmed=published_release_confirmed,
                is_ancestor_fn=is_ancestor_fn,
            )
            new_st = "PUBLISHED" if pub_ok else "APPLIED"
            batch["status"] = new_st
            batch["updated_at"] = now_iso
            for aid in batch.get("action_ids") or []:
                if aid in actions_map:
                    actions_map[aid]["execution_status"] = new_st
                    actions_map[aid]["merge_sha"] = merge_sha
                    actions_map[aid]["updated_at"] = now_iso
            actions_taken.append({"batch_id": batch_id, "action": f"merged_{new_st.lower()}"})
            mutated = True

    if mutated and state_path is not None:
        save_maintenance_state(state_path, state)

    return {
        "actions": actions_taken,
        "active_pr_locked": active_pr_locked,
        "lock_reason": lock_reason,
        "required_checks": list(REQUIRED_PR_CHECKS),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_from = sub.add_parser("from-reports")
    p_from.add_argument("--findings-state", type=Path, default=None)
    p_from.add_argument("--review-report", type=Path, default=None)
    p_from.add_argument("--maintenance-state", type=Path, required=True)
    p_from.add_argument("--data-dir", type=Path, default=DATA_DIR)
    p_from.add_argument("--company-txt", type=Path, default=DEFAULT_COMPANY_TXT_PATH)
    p_from.add_argument("--base-sha", default="")
    p_from.add_argument("--max-actions", type=int, default=DEFAULT_MAX_BATCH_ASNS)
    p_from.add_argument("--apply", action="store_true")
    p_from.add_argument("--plan-out", type=Path, default=None)

    args = parser.parse_args(argv)
    m_state = load_maintenance_state(args.maintenance_state)
    collected: list[dict[str, Any]] = []
    if args.findings_state and args.findings_state.is_file():
        f_state = json.loads(args.findings_state.read_text(encoding="utf-8"))
        collected.extend(actions_from_findings_state(f_state, data_dir=args.data_dir, base_sha=args.base_sha))
    if args.review_report and args.review_report.is_file():
        r_rep = json.loads(args.review_report.read_text(encoding="utf-8"))
        collected.extend(actions_from_review_report(r_rep, base_sha=args.base_sha))

    plan = plan_maintenance_batch(
        collected,
        data_dir=args.data_dir,
        company_txt_path=args.company_txt,
        base_sha=args.base_sha,
        max_actions=min(max(args.max_actions, 1), DEFAULT_MAX_BATCH_ASNS),
    )
    if args.apply and plan["has_changes"]:
        apply_maintenance_plan(
            plan,
            m_state,
            data_dir=args.data_dir,
            company_txt_path=args.company_txt,
            state_path=args.maintenance_state,
        )

    summary = {
        "has_changes": plan["has_changes"],
        "batch_id": plan["batch_id"],
        "evidence_fingerprint": plan["evidence_fingerprint"],
        "base_sha": plan["base_sha"],
        "touched_files": plan["touched_files"],
        "selected_action_ids": [a["action_id"] for a in plan["selected_actions"]],
        "blocked_count": len(plan["blocked_actions"]),
        "conflicts": plan["conflicts"],
        "updated_contents": plan["updated_contents"],
        "selected_actions": plan["selected_actions"],
        "diffs": plan["diffs"],
    }
    if args.plan_out:
        atomic_write(args.plan_out, json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "updated_contents"}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
