#!/usr/bin/env python3
"""Audit and automated investigation of dated GeoIP v41/v42 registries."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from build_company_asn_prefix_classes_v41 import read_company_registry
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns
from v42_asn_audit import BoundedHttpClient
from v42_asn_research import (
    AuditBudgetExpired,
    IntervalSet,
    SourceUnavailableError,
    atomic_write,
    collect_asn_evidence,
    load_dat_coverage_sets,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_SOON_DAYS = 14
AGED_EVIDENCE_DAYS = 90
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})

# (filename, date_column, id_columns, advisory_only, note)
DATE_SPECS: tuple[tuple[str, str, tuple[str, ...], bool, str], ...] = (
    ("v41-legacy-retention.tsv", "review_on", ("prefix",), True, "Legacy v38/v39 retention; unused in V42_PIPELINE_MODE=v42"),
    ("v41-temporary-release-retention.tsv", "review_on", ("prefix",), False, "Temporary release retention"),
    ("v41-static-overrides.tsv", "review_after", ("cidr", "asn"), False, "Static DIRECT overrides"),
    ("v41-reviewed-corporate-byoip.tsv", "review_after", ("prefix", "company"), False, "Reviewed corporate BYOIP"),
    ("v41-reviewed-reachable-cdn.tsv", "review_after", ("address", "provider"), False, "Reviewed reachable CDN hosts"),
    ("v41-reviewed-unreachable.tsv", "review_after", ("cidr", "kind"), False, "Reviewed unreachable prefixes"),
    ("v41-routing-fixtures.tsv", "review_after", ("service", "address"), False, "Client routing fixtures"),
    ("v41-regional-admission-exclusions.tsv", "checked_on", ("prefix", "origin_asn"), True, "Regional admission exclusions (checked_on)"),
    ("v41-reviewed-ipv6-admission-exclusions.tsv", "checked_on", ("prefix", "origin_asn"), True, "Reviewed IPv6 admission exclusions (checked_on)"),
    ("v42-verified-service-overlay.tsv", "reviewed_at", ("asn", "service"), True, "Verified Service Overlay (reviewed_at)"),
)

REGISTRY_POLICIES: dict[str, dict[str, Any]] = {
    "v41-legacy-retention.tsv": {
        "kind": "legacy_retention",
        "evidence_required": ["prefix-overview", "rir-stats-country", "dat_coverage", "independent_direct_basis"],
        "confirmation_criteria": "Verify current origin, RIR country, and DAT coverage; never auto-restore historical retention",
        "renewal_condition": "Never renewed; completed historical reviews receive HISTORICAL_REVIEW_COMPLETED",
        "modification_condition": "New independent regional/corporate evidence triggers normal admission queue",
        "termination_condition": "HISTORICAL_REVIEW_COMPLETED recorded in persistent review state",
        "mandatory_checks": ["dat_coverage_check", "rir_country_check"],
        "recheck_interval_days": 365,
    },
    "v41-temporary-release-retention.tsv": {
        "kind": "temporary_retention",
        "evidence_required": ["prefix-overview", "rir-stats-country", "dat_coverage"],
        "confirmation_criteria": "Prefix still required for temporary continuity and not in global guard",
        "renewal_condition": "Active regional continuity need with valid evidence",
        "modification_condition": "Covered by corporate ASN or RIR source -> migrate via PR",
        "termination_condition": "Confirmed redundant across fixed-input replay + CI",
        "mandatory_checks": ["build", "publish-preflight", "routing_fixtures"],
        "recheck_interval_days": 30,
    },
    "v41-static-overrides.tsv": {
        "kind": "static_override",
        "evidence_required": ["ripe_whois_rdap", "rir_delegated", "bgp_announcements", "rpki", "corporate_membership", "dat_coverage", "global_guard"],
        "confirmation_criteria": "Ownership intact, not in global guard, and override still provides BGP-independent DIRECT guarantee",
        "renewal_condition": "RETAIN_AND_RENEW when non-regional RIR or BGP sensitivity makes override necessary",
        "modification_condition": "OWNERSHIP_CHANGED or prefix change triggers corrective PR",
        "termination_condition": "REDUNDANT_OVERRIDE confirmed by fixed-input comparison with/without override AND BGP-loss stability + CI",
        "mandatory_checks": ["build", "publish-preflight", "fixed_input_comparison"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-corporate-byoip.tsv": {
        "kind": "corporate_byoip",
        "evidence_required": ["prefix-whois", "prefix-overview", "corporate_registry"],
        "confirmation_criteria": "Corporate ownership and origin/route stability confirmed",
        "renewal_condition": "Confirmed BYOIP ownership by listed company",
        "modification_condition": "Origin/owner change -> PR update",
        "termination_condition": "Prefix transferred to third party -> PR removal",
        "mandatory_checks": ["build", "publish-preflight"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-reachable-cdn.tsv": {
        "kind": "reachable_cdn",
        "evidence_required": ["dns_resolution", "bgp_origin", "reachability_evidence"],
        "confirmation_criteria": "CDN host remains reachable and correctly routed",
        "renewal_condition": "Confirmed reachable CDN routing",
        "modification_condition": "Provider/IP change -> PR update",
        "termination_condition": "Host retired -> PR removal",
        "mandatory_checks": ["build", "lint"],
        "recheck_interval_days": 60,
    },
    "v41-reviewed-unreachable.tsv": {
        "kind": "reviewed_unreachable",
        "evidence_required": ["prefix-overview", "reachability_probe"],
        "confirmation_criteria": "Prefix remains unreachable/unrouted",
        "renewal_condition": "Confirmed unreachable",
        "modification_condition": "Prefix becomes reachable -> PR review",
        "termination_condition": "Reclassified via PR",
        "mandatory_checks": ["build"],
        "recheck_interval_days": 90,
    },
    "v41-routing-fixtures.tsv": {
        "kind": "routing_fixtures",
        "evidence_required": ["dns_resolution", "dat_coverage", "routing_matrix"],
        "confirmation_criteria": "All golden routing fixture expectations hold",
        "renewal_condition": "Fixture passes routing matrix",
        "modification_condition": "Service IP change -> PR update",
        "termination_condition": "Service decommissioned -> PR removal",
        "mandatory_checks": ["build", "validate_v41_routing_matrix"],
        "recheck_interval_days": 60,
    },
    "v41-regional-admission-exclusions.tsv": {
        "kind": "regional_exclusions",
        "evidence_required": ["prefix-overview", "rir-stats-country"],
        "confirmation_criteria": "Exclusion reason remains valid",
        "renewal_condition": "Confirmed non-eligible/excluded",
        "modification_condition": "Re-admission evidence -> PR",
        "termination_condition": "Removed via PR",
        "mandatory_checks": ["build"],
        "recheck_interval_days": 90,
    },
    "v41-reviewed-ipv6-admission-exclusions.tsv": {
        "kind": "ipv6_exclusions",
        "evidence_required": ["prefix-overview", "rir-stats-country"],
        "confirmation_criteria": "IPv6 exclusion reason remains valid",
        "renewal_condition": "Confirmed excluded",
        "modification_condition": "Regional IPv6 evidence -> PR",
        "termination_condition": "Removed via PR",
        "mandatory_checks": ["build", "v41_unobserved_ipv6_guard"],
        "recheck_interval_days": 90,
    },
    "v42-verified-service-overlay.tsv": {
        "kind": "verified_service_overlay",
        "evidence_required": ["ripe_whois_rdap", "bgp_announcements", "global_guard", "dns_bgp_audit"],
        "confirmation_criteria": "Service ASN remains dedicated to verified RU service and clean of Global Guard",
        "renewal_condition": "Active service verification",
        "modification_condition": "Excluded prefixes or ownership changed -> PR",
        "termination_condition": "Service retired -> PR removal",
        "mandatory_checks": ["build", "publish-preflight"],
        "recheck_interval_days": 90,
    },
}


def load_review_state(path: Path | None) -> dict[str, Any]:
    default = {"schema": "v42-review-state-v1", "entries": {}}
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            return default
        data.setdefault("schema", "v42-review-state-v1")
        return data
    except (OSError, ValueError):
        return default


def save_review_state(path: Path | None, state: dict[str, Any]) -> None:
    if path is None:
        return
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _classify_review_date(target: date, as_of: date, soon_days: int, is_checked_stamp: bool) -> str:
    if is_checked_stamp:
        age = (as_of - target).days
        if age > AGED_EVIDENCE_DAYS:
            return "AGED"
        return "OK"
    if target <= as_of:
        return "OVERDUE"
    if target <= as_of + timedelta(days=soon_days):
        return "DUE_SOON"
    return "OK"


def _dat_prefix_coverage(prefix: str, dat_ru_set: IntervalSet | None) -> tuple[int, int]:
    if dat_ru_set is None:
        return 0, 0
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return 0, 0
    total = int(net.num_addresses)
    cov = dat_ru_set.overlap_ips(net.version, int(net.network_address), int(net.broadcast_address))
    return cov, total


def investigate_legacy_retention_entry(
    *,
    prefix: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate a legacy v38/v39 retention prefix without auto-restoring it."""
    cov_ips, total_ips = _dat_prefix_coverage(prefix, dat_ru_set)
    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": "No HTTP client configured; keeping historical TSV untouched",
        }

    try:
        q = urllib.parse.urlencode({"resource": prefix})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
        rir = client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "status": "SOURCE_UNAVAILABLE",
            "prefix": prefix,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": f"Source unavailable ({exc}); keeping historical state",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    locs = sorted({str(x.get("location") or "").upper() for x in (rir.get("located_resources") or []) if x.get("location")})
    announced = bool(po.get("announced", bool(origins)))
    has_regional_basis = any(c in REGIONAL_COUNTRIES for c in locs)

    return {
        "decision": "HISTORICAL_REVIEW_COMPLETED",
        "status": "HISTORICAL_REVIEW_COMPLETED",
        "prefix": prefix,
        "origins": origins,
        "rir_countries": locs,
        "announced": announced,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "independent_direct_basis": has_regional_basis,
        "checked_at": now.isoformat(),
        "note": "Legacy retention unused in v42; historical TSV preserved untouched",
    }


def investigate_static_override_entry(
    *,
    cidr: str,
    asn_str: str,
    client: BoundedHttpClient | None,
    dat_ru_set: IntervalSet | None,
    company_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
    fixed_input_without_override_covered: bool | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Investigate a static override entry (e.g., Yandex Turkey AS212066)."""
    asn = int(asn_str.upper().lstrip("AS"))
    cov_ips, total_ips = _dat_prefix_coverage(cidr, dat_ru_set)
    in_company = asn in company_registry
    in_guard = asn in global_guard_asns

    if in_guard:
        return {
            "decision": "OWNERSHIP_CHANGED",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": f"AS{asn} is in Global Guard; requires immediate corrective review",
        }

    if client is None:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": "No HTTP client configured; preserving existing override",
        }

    try:
        ev = collect_asn_evidence(asn, client=client)
        q = urllib.parse.urlencode({"resource": cidr})
        po = client.get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?{q}").get("data") or {}
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        return {
            "decision": "EVIDENCE_INSUFFICIENT",
            "cidr": cidr,
            "asn": asn,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": f"Upstream source unavailable ({exc}); preserving existing override",
        }

    origins = sorted({int(a["asn"]) for a in (po.get("asns") or []) if "asn" in a})
    reg_country = ev.get("registration_country") or "UNKNOWN"
    holder = (ev.get("holder") or "").strip()

    if origins and asn not in origins:
        return {
            "decision": "OWNERSHIP_CHANGED",
            "cidr": cidr,
            "asn": asn,
            "observed_origins": origins,
            "holder": holder,
            "registration_country": reg_country,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": f"Prefix {cidr} originated by {origins} instead of AS{asn}",
        }

    # Foreign/non-regional RIR registration (e.g. AE for AS212066) means BGP-independent
    # static override remains protective even when AS212066 is in company_registry.
    if reg_country not in REGIONAL_COUNTRIES:
        return {
            "decision": "RETAIN_AND_RENEW",
            "cidr": cidr,
            "asn": asn,
            "in_company_registry": in_company,
            "holder": holder,
            "registration_country": reg_country,
            "observed_origins": origins,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
            "note": (
                f"AS{asn} has registration_country={reg_country}; static override remains necessary "
                "for BGP-independent DIRECT protection"
            ),
        }

    if in_company and fixed_input_without_override_covered is True:
        return {
            "decision": "REDUNDANT_OVERRIDE",
            "cidr": cidr,
            "asn": asn,
            "in_company_registry": in_company,
            "holder": holder,
            "registration_country": reg_country,
            "dat_covered_ips": cov_ips,
            "total_ips": total_ips,
            "checked_at": now.isoformat(),
            "note": "Fixed-input comparison confirms full coverage without override",
        }

    return {
        "decision": "RETAIN_AND_RENEW",
        "cidr": cidr,
        "asn": asn,
        "in_company_registry": in_company,
        "holder": holder,
        "registration_country": reg_country,
        "observed_origins": origins,
        "dat_covered_ips": cov_ips,
        "total_ips": total_ips,
        "checked_at": now.isoformat(),
        "recommended_next_review": (now.date() + timedelta(days=90)).isoformat(),
        "note": "Retaining override pending full fixed-input redundancy proof",
    }


def audit_review_dates(
    data_dir: Path = DATA_DIR,
    *,
    as_of: date | None = None,
    soon_days: int = DEFAULT_SOON_DAYS,
    review_state_path: Path | None = None,
    client: BoundedHttpClient | None = None,
    dat_path: Path | None = None,
    investigate_due: bool = True,
) -> dict[str, Any]:
    """Inspect all review-dated TSV registries and investigate due/overdue entries."""
    today = as_of or date.today()
    now_dt = datetime(today.year, today.month, today.day, tzinfo=timezone.utc)
    review_state = load_review_state(review_state_path)
    state_entries: dict[str, Any] = review_state.setdefault("entries", {})

    dat_ru_set: IntervalSet | None = None
    if dat_path is not None and dat_path.is_file():
        dat_ru_set = load_dat_coverage_sets(dat_path=dat_path)["ru"]

    company_registry: dict[int, dict[str, str]] = {}
    comp_tsv = data_dir / "geoip_RU_company_asns.tsv"
    if comp_tsv.is_file():
        company_registry = read_company_registry(comp_tsv)
    guard_path = data_dir / "v41-global-infrastructure-asns.tsv"
    global_guard_asns = load_global_guard_asns(guard_path if guard_path.is_file() else DEFAULT_GLOBAL_GUARD_PATH)

    items: list[dict[str, Any]] = []
    counts = {"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0, "MISSING_FILE": 0}
    file_summaries: list[dict[str, Any]] = []
    investigations: list[dict[str, Any]] = []

    for filename, date_col, id_cols, is_advisory, note in DATE_SPECS:
        path = data_dir / filename
        if not path.is_file():
            counts["MISSING_FILE"] += 1
            file_summaries.append({"file": filename, "status": "MISSING_FILE", "rows": 0, "note": note})
            continue

        is_checked_stamp = date_col in {"checked_on", "reviewed_at"}
        row_count = 0
        file_counts = {"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0}
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            for row in reader:
                if not row or not any((v or "").strip() for v in row.values()):
                    continue
                raw_date = (row.get(date_col) or "").strip()
                if not raw_date:
                    continue
                row_count += 1
                parsed = date.fromisoformat(raw_date)
                label = " | ".join((row.get(c) or "").strip() for c in id_cols if (row.get(c) or "").strip())
                entry_key = f"{filename}:{label}"
                prev_state = state_entries.get(entry_key) or {}

                # Completed historical legacy review does not emit recurring overdue/advisory warnings
                if filename == "v41-legacy-retention.tsv" and prev_state.get("status") == "HISTORICAL_REVIEW_COMPLETED":
                    counts["HISTORICAL_COMPLETED"] += 1
                    file_counts["HISTORICAL_COMPLETED"] += 1
                    continue

                state = _classify_review_date(parsed, today, soon_days, is_checked_stamp)
                if state != "OK" and investigate_due and client is not None:
                    inv: dict[str, Any] | None = None
                    if filename == "v41-legacy-retention.tsv":
                        inv = investigate_legacy_retention_entry(
                            prefix=(row.get("prefix") or "").strip(),
                            client=client,
                            dat_ru_set=dat_ru_set,
                            now=now_dt,
                        )
                        if inv.get("status") == "HISTORICAL_REVIEW_COMPLETED":
                            state_entries[entry_key] = inv
                            investigations.append({"file": filename, "entry": label, **inv})
                            counts["HISTORICAL_COMPLETED"] += 1
                            file_counts["HISTORICAL_COMPLETED"] += 1
                            continue
                    elif filename == "v41-static-overrides.tsv":
                        inv = investigate_static_override_entry(
                            cidr=(row.get("cidr") or "").strip(),
                            asn_str=(row.get("asn") or "").strip(),
                            client=client,
                            dat_ru_set=dat_ru_set,
                            company_registry=company_registry,
                            global_guard_asns=global_guard_asns,
                            now=now_dt,
                        )
                        state_entries[entry_key] = inv
                        investigations.append({"file": filename, "entry": label, **inv})

                counts[state] += 1
                file_counts[state] += 1
                if state != "OK":
                    items.append({
                        "file": filename,
                        "entry": label,
                        "date_field": date_col,
                        "date": raw_date,
                        "status": state,
                        "advisory_only": is_advisory,
                        "days_delta": (parsed - today).days,
                        "note": note,
                        "last_investigation": state_entries.get(entry_key),
                    })
        file_summaries.append({
            "file": filename,
            "status": "PASS" if file_counts["OVERDUE"] == 0 else ("ADVISORY" if is_advisory else "REVIEW_DUE"),
            "rows": row_count,
            "counts": file_counts,
            "policy": REGISTRY_POLICIES.get(filename, {}),
            "note": note,
        })

    if review_state_path is not None:
        save_review_state(review_state_path, review_state)

    op_path = data_dir / "v41-reviewed-operator-prefixes.tsv"
    op_count = 0
    if op_path.is_file():
        with op_path.open(encoding="utf-8-sig", newline="") as stream:
            op_count = sum(1 for row in csv.DictReader(stream, delimiter="\t") if row and row.get("prefix"))

    overall_status = "PASS"
    if any(not item["advisory_only"] and item["status"] == "OVERDUE" for item in items):
        overall_status = "REVIEW_DUE"
    elif any(item["status"] in {"OVERDUE", "DUE_SOON"} for item in items):
        overall_status = "ADVISORY"

    return {
        "schema": "v42-review-schedule-v2",
        "as_of": today.isoformat(),
        "soon_days": soon_days,
        "status": overall_status,
        "counts": counts,
        "reviewed_operator_prefixes": {"count": op_count, "cap": 121},
        "files": file_summaries,
        "actionable_items": items,
        "investigations": investigations,
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## Review Schedule Audit (`{report['as_of']}`)",
        "",
        f"- **Status**: `{report['status']}`",
        (
            f"- **Counts**: OVERDUE={report['counts']['OVERDUE']}, DUE_SOON={report['counts']['DUE_SOON']}, "
            f"AGED={report['counts']['AGED']}, OK={report['counts']['OK']}, "
            f"HISTORICAL_COMPLETED={report['counts'].get('HISTORICAL_COMPLETED', 0)}"
        ),
        f"- **Reviewed operator prefixes**: `{report['reviewed_operator_prefixes']['count']}/{report['reviewed_operator_prefixes']['cap']}`",
        "",
    ]
    invs = report.get("investigations") or []
    if invs:
        lines.extend(["### Automated Review Investigations", "", "| File | Entry | Decision | Note |", "| --- | --- | --- | --- |"])
        for inv in invs:
            lines.append(f"| `{inv['file']}` | `{inv['entry']}` | `{inv['decision']}` | {inv.get('note', '')} |")
        lines.append("")

    items = report.get("actionable_items") or []
    if not items:
        lines.append("No overdue or upcoming review dates.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| File | Entry | Field | Date | Status | Advisory |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for item in items:
        lines.append(
            f"| `{item['file']}` | `{item['entry']}` | `{item['date_field']}` | `{item['date']}` | `{item['status']}` | `{item['advisory_only']}` |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--as-of", type=date.fromisoformat, default=None)
    parser.add_argument("--soon-days", type=int, default=DEFAULT_SOON_DAYS)
    parser.add_argument("--review-state", type=Path, default=None)
    parser.add_argument("--dat", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--no-investigate", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    client = None if args.no_investigate else BoundedHttpClient(cache_dir=args.cache_dir, timeout=8.0, max_retries=1)
    report = audit_review_dates(
        args.data_dir,
        as_of=args.as_of,
        soon_days=args.soon_days,
        review_state_path=args.review_state,
        client=client,
        dat_path=args.dat,
        investigate_due=not args.no_investigate,
    )
    md = format_markdown(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
