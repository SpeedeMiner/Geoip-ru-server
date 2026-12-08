#!/usr/bin/env python3
"""Audit manual review dates across GeoIP v41/v42 registries without mutating policy."""
from __future__ import annotations

import argparse
import csv
import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_SOON_DAYS = 14
AGED_EVIDENCE_DAYS = 90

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


def audit_review_dates(
    data_dir: Path = DATA_DIR,
    *,
    as_of: date | None = None,
    soon_days: int = DEFAULT_SOON_DAYS,
) -> dict[str, Any]:
    """Inspect all review-dated TSV registries and return a structured status report."""
    today = as_of or date.today()
    items: list[dict[str, Any]] = []
    counts = {"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "MISSING_FILE": 0}
    file_summaries: list[dict[str, Any]] = []

    for filename, date_col, id_cols, is_advisory, note in DATE_SPECS:
        path = data_dir / filename
        if not path.is_file():
            counts["MISSING_FILE"] += 1
            file_summaries.append({"file": filename, "status": "MISSING_FILE", "rows": 0, "note": note})
            continue

        is_checked_stamp = date_col in {"checked_on", "reviewed_at"}
        row_count = 0
        file_counts = {"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0}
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
                state = _classify_review_date(parsed, today, soon_days, is_checked_stamp)
                counts[state] += 1
                file_counts[state] += 1
                if state != "OK":
                    label = " | ".join((row.get(c) or "").strip() for c in id_cols if (row.get(c) or "").strip())
                    items.append({
                        "file": filename,
                        "entry": label,
                        "date_field": date_col,
                        "date": raw_date,
                        "status": state,
                        "advisory_only": is_advisory,
                        "days_delta": (parsed - today).days,
                        "note": note,
                    })
        file_summaries.append({
            "file": filename,
            "status": "PASS" if file_counts["OVERDUE"] == 0 else ("ADVISORY" if is_advisory else "REVIEW_DUE"),
            "rows": row_count,
            "counts": file_counts,
            "note": note,
        })

    # Also report reviewed operator prefix count against current cap (121)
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
        "schema": "v42-review-schedule-v1",
        "as_of": today.isoformat(),
        "soon_days": soon_days,
        "status": overall_status,
        "counts": counts,
        "reviewed_operator_prefixes": {"count": op_count, "cap": 121},
        "files": file_summaries,
        "actionable_items": items,
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## Review Schedule Audit (`{report['as_of']}`)",
        "",
        f"- **Status**: `{report['status']}`",
        f"- **Counts**: OVERDUE={report['counts']['OVERDUE']}, DUE_SOON={report['counts']['DUE_SOON']}, AGED={report['counts']['AGED']}, OK={report['counts']['OK']}",
        f"- **Reviewed operator prefixes**: `{report['reviewed_operator_prefixes']['count']}/{report['reviewed_operator_prefixes']['cap']}`",
        "",
    ]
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
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = audit_review_dates(args.data_dir, as_of=args.as_of, soon_days=args.soon_days)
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
