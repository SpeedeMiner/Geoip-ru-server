#!/usr/bin/env python3
"""Reproducible DNS/BGP Recall and Precision audit for GeoIP v42.

Evaluates GeoIP RU IPv4/IPv6 coverage on a curated control domain set.
Sample metrics reflect the control set only and are not global DB accuracy.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import urllib.parse
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from v42_asn_audit import BoundedHttpClient, SourceUnavailableError

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_DOMAINS_PATH = DATA_DIR / "v42-dns-audit-domains.tsv"
ALLOWED_POLICIES = frozenset({"DIRECT_REQUIRED", "PROXY_REQUIRED", "DOMAIN_POLICY", "UNKNOWN"})


def read_control_domains(path: Path = DEFAULT_DOMAINS_PATH) -> list[dict[str, str]]:
    """Read and validate the control domain TSV."""
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != ["domain", "category", "expected_policy", "notes"]:
            raise ValueError(f"{path}: invalid control domains header")
        for row in reader:
            domain = (row.get("domain") or "").strip().lower()
            category = (row.get("category") or "").strip()
            expected = (row.get("expected_policy") or "").strip()
            notes = (row.get("notes") or "").strip()
            if not domain or not category or expected not in ALLOWED_POLICIES or domain in seen:
                raise ValueError(f"{path}:{reader.line_num}: invalid or duplicate domain row")
            seen.add(domain)
            rows.append({"domain": domain, "category": category, "expected_policy": expected, "notes": notes})
    if not rows:
        raise ValueError(f"{path}: control domain list is empty")
    return rows


class IntervalIndex:
    """Fast sorted-interval membership index for IPv4 and IPv6 networks."""

    def __init__(self, networks: list[ipaddress._BaseNetwork]) -> None:
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._ends: dict[int, list[int]] = {4: [], 6: []}
        self._labels: dict[int, list[str]] = {4: [], 6: []}
        grouped: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for net in networks:
            grouped[net.version].append((int(net.network_address), int(net.broadcast_address), str(net)))
        for ver in (4, 6):
            for start, end, label in sorted(grouped[ver]):
                if self._ends[ver] and start <= self._ends[ver][-1] + 1:
                    if end > self._ends[ver][-1]:
                        self._ends[ver][-1] = end
                else:
                    self._starts[ver].append(start)
                    self._ends[ver].append(end)
                    self._labels[ver].append(label)

    def contains(self, ip_text: str) -> bool:
        addr = ipaddress.ip_address(ip_text)
        ver = addr.version
        val = int(addr)
        idx = bisect_right(self._starts[ver], val) - 1
        return idx >= 0 and val <= self._ends[ver][idx]


def load_ru_index(
    *,
    dat_path: Path | None = None,
    prefixes_path: Path | None = None,
) -> IntervalIndex:
    """Load RU IPv4/IPv6 intervals from geoip_RU.dat or a CIDR text file."""
    nets: list[ipaddress._BaseNetwork] = []
    if dat_path is not None and dat_path.is_file():
        import build_v41_overlay as b

        decoded = b.parse_geoip_dat(dat_path)
        nets.extend(decoded.get("RU", set()))
    elif prefixes_path is not None and prefixes_path.is_file():
        for raw in prefixes_path.read_text(encoding="utf-8", errors="replace").splitlines():
            token = raw.partition("#")[0].strip()
            if token:
                nets.append(ipaddress.ip_network(token, strict=False))
    else:
        raise ValueError("Either dat_path or prefixes_path must exist")
    return IntervalIndex(nets)


def doh_resolve(client: BoundedHttpClient, domain: str) -> dict[str, Any]:
    """Resolve A, AAAA, and CNAME records via DNS-over-HTTPS with explicit status."""
    a_records: list[str] = []
    aaaa_records: list[str] = []
    cnames: list[str] = []
    errors: list[str] = []
    statuses: dict[str, str] = {}

    for rtype in ("A", "AAAA"):
        url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": domain, "type": rtype})
        try:
            payload = client.get_json(url)
        except SourceUnavailableError as exc:
            errors.append(str(exc))
            statuses[rtype] = "DNS_UNAVAILABLE"
            continue
        rcode = payload.get("Status")
        answers = payload.get("Answer") or []
        if rcode == 3:
            statuses[rtype] = "NXDOMAIN"
            continue
        if rcode == 2:
            statuses[rtype] = "SERVFAIL"
            errors.append(f"SERVFAIL for {domain} {rtype}")
            continue
        if rcode not in (0, None):
            statuses[rtype] = f"RCODE_{rcode}"
            continue
        found_target = False
        for ans in answers:
            ans_type = ans.get("type")
            data = (ans.get("data") or "").strip().rstrip(".")
            if not data:
                continue
            if ans_type == 5:
                cnames.append(data)
            elif ans_type == 1 and rtype == "A":
                a_records.append(data)
                found_target = True
            elif ans_type == 28 and rtype == "AAAA":
                aaaa_records.append(data)
                found_target = True
        if found_target:
            statuses[rtype] = "OK"
        else:
            statuses[rtype] = "NO_AAAA" if rtype == "AAAA" else "NODATA"

    return {
        "A": sorted(set(a_records)),
        "AAAA": sorted(set(aaaa_records)),
        "CNAME": sorted(set(cnames)),
        "statuses": statuses,
        "errors": errors,
    }


def ripestat_ip_origin(client: BoundedHttpClient, ip_text: str) -> dict[str, Any]:
    """Lookup origin ASN(s) for an IP address via RIPEstat network-info."""
    url = "https://stat.ripe.net/data/network-info/data.json?" + urllib.parse.urlencode({"resource": ip_text})
    payload = client.get_json(url).get("data") or {}
    asns = sorted({f"AS{a}" for a in (payload.get("asns") or []) if str(a).isdigit()})
    return {"prefix": payload.get("prefix") or "", "asns": asns}


def _safe_rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den > 0 else None


def _compute_family_metrics(records: list[dict[str, Any]], family: str) -> dict[str, Any]:
    key = "ipv4" if family == "A" else "ipv6"
    tp = tn = fp = fn = unknown = resolved = 0
    for rec in records:
        fam = rec[key]
        if fam["ips"]:
            resolved += 1
        outcome = fam["outcome"]
        if outcome == "TP":
            tp += 1
        elif outcome == "TN":
            tn += 1
        elif outcome == "FP":
            fp += 1
        elif outcome == "FN":
            fn += 1
        elif outcome == "UNKNOWN":
            unknown += 1
    total = len(records)
    return {
        "total_domains": total,
        "resolved_domains": resolved,
        "resolved_share": _safe_rate(resolved, total),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "UNKNOWN": unknown,
        "recall": _safe_rate(tp, tp + fn),
        "precision": _safe_rate(tp, tp + fp),
        "specificity": _safe_rate(tn, tn + fp),
        "fpr": _safe_rate(fp, fp + tn),
    }


def _evaluate_family(
    expected_policy: str,
    ips: list[str],
    ru_index: IntervalIndex,
    dns_status: str = "OK",
) -> dict[str, Any]:
    if expected_policy == "DOMAIN_POLICY":
        in_ru = [ip for ip in ips if ru_index.contains(ip)] if ips else []
        out_ru = [ip for ip in ips if not ru_index.contains(ip)] if ips else []
        return {"ips": ips, "in_ru": in_ru, "out_ru": out_ru, "dns_status": dns_status, "outcome": "DOMAIN_POLICY"}
    if expected_policy == "UNKNOWN":
        in_ru = [ip for ip in ips if ru_index.contains(ip)] if ips else []
        out_ru = [ip for ip in ips if not ru_index.contains(ip)] if ips else []
        return {"ips": ips, "in_ru": in_ru, "out_ru": out_ru, "dns_status": dns_status, "outcome": "UNKNOWN_POLICY"}

    if not ips:
        return {"ips": [], "in_ru": [], "out_ru": [], "dns_status": dns_status, "outcome": "UNKNOWN"}

    in_ru = [ip for ip in ips if ru_index.contains(ip)]
    out_ru = [ip for ip in ips if not ru_index.contains(ip)]

    if expected_policy == "DIRECT_REQUIRED":
        outcome = "TP" if in_ru and not out_ru else "FN"
        return {"ips": ips, "in_ru": in_ru, "out_ru": out_ru, "dns_status": dns_status, "outcome": outcome}
    # PROXY_REQUIRED
    outcome = "FP" if in_ru else "TN"
    return {"ips": ips, "in_ru": in_ru, "out_ru": out_ru, "dns_status": dns_status, "outcome": outcome}


def run_dns_bgp_audit(
    *,
    domains_path: Path = DEFAULT_DOMAINS_PATH,
    ru_index: IntervalIndex,
    client: BoundedHttpClient | None = None,
    resolver: Callable[[str], dict[str, Any]] | None = None,
    asn_lookup: Callable[[str], dict[str, Any]] | None = None,
    previous_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run DNS + BGP + GeoIP RU evaluation across all control domains."""
    domains = read_control_domains(domains_path)
    resolve_fn = resolver or (lambda d: doh_resolve(client, d) if client is not None else {"A": [], "AAAA": [], "CNAME": [], "errors": ["No client"]})

    asn_cache: dict[str, dict[str, Any]] = {}
    records: list[dict[str, Any]] = []
    source_errors = 0

    for item in domains:
        domain = item["domain"]
        expected = item["expected_policy"]
        dns_res = resolve_fn(domain)
        if dns_res.get("errors"):
            source_errors += 1

        ips_all = dns_res.get("A", []) + dns_res.get("AAAA", [])
        origin_asns: set[str] = set()
        asn_unavailable = False
        for ip_text in ips_all[:16]:
            if ip_text not in asn_cache:
                if asn_lookup is not None:
                    asn_cache[ip_text] = asn_lookup(ip_text)
                elif client is not None:
                    try:
                        asn_cache[ip_text] = ripestat_ip_origin(client, ip_text)
                    except SourceUnavailableError:
                        asn_cache[ip_text] = {"prefix": "", "asns": [], "status": "SOURCE_UNAVAILABLE"}
                else:
                    asn_cache[ip_text] = {"prefix": "", "asns": [], "status": "SOURCE_UNAVAILABLE"}
            if asn_cache[ip_text].get("status") == "SOURCE_UNAVAILABLE":
                asn_unavailable = True
            origin_asns.update(asn_cache[ip_text].get("asns") or [])

        statuses = dns_res.get("statuses") or {}
        v4_status = statuses.get("A", "OK" if dns_res.get("A") else "NODATA")
        v6_status = statuses.get("AAAA", "OK" if dns_res.get("AAAA") else "NO_AAAA")
        v4_eval = _evaluate_family(expected, dns_res.get("A", []), ru_index, v4_status)
        v6_eval = _evaluate_family(expected, dns_res.get("AAAA", []), ru_index, v6_status)
        asn_status = "OK" if origin_asns else ("SOURCE_UNAVAILABLE" if asn_unavailable else ("ASN_UNKNOWN" if ips_all else "NO_IPS"))
        records.append({
            "domain": domain,
            "category": item["category"],
            "expected_policy": expected,
            "cname": dns_res.get("CNAME", []),
            "origin_asns": sorted(origin_asns),
            "asn_status": asn_status,
            "ipv4": v4_eval,
            "ipv6": v6_eval,
        })

    metrics_v4 = _compute_family_metrics(records, "A")
    metrics_v6 = _compute_family_metrics(records, "AAAA")

    prev_outcomes: dict[str, tuple[str, str]] = {}
    if previous_report:
        for r in previous_report.get("domains") or []:
            prev_outcomes[r["domain"]] = (r["ipv4"]["outcome"], r["ipv6"]["outcome"])

    deltas = [
        {
            "domain": r["domain"],
            "previous": prev_outcomes[r["domain"]],
            "current": (r["ipv4"]["outcome"], r["ipv6"]["outcome"]),
        }
        for r in records
        if r["domain"] in prev_outcomes and prev_outcomes[r["domain"]] != (r["ipv4"]["outcome"], r["ipv6"]["outcome"])
    ]

    status = "PASS"
    if (source_errors == len(domains) or metrics_v4["resolved_domains"] == 0) and domains:
        status = "SOURCE_UNAVAILABLE"
    elif source_errors > 0:
        status = "PARTIAL_SOURCE_UNAVAILABLE"
    elif metrics_v4["FP"] > 0 or metrics_v4["FN"] > 0 or metrics_v6["FP"] > 0 or metrics_v6["FN"] > 0:
        status = "REVIEW_REQUIRED"

    return {
        "schema": "v42-dns-bgp-audit-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_status": "FOUND" if previous_report else "MISSING_OR_EXPIRED",
        "note": "Control-domain sample only; not a global GeoIP accuracy claim. DOMAIN_POLICY (e.g. Telegram) and NO_AAAA are not counted as GeoIP FN.",
        "status": status,
        "metrics": {"ipv4": metrics_v4, "ipv6": metrics_v6},
        "deltas_vs_previous": deltas,
        "domains": records,
    }


def format_markdown(report: dict[str, Any]) -> str:
    v4 = report["metrics"]["ipv4"]
    v6 = report["metrics"]["ipv6"]
    lines = [
        "## DNS/BGP Recall & Precision Audit (Control Sample)",
        "",
        f"- **Status**: `{report['status']}` (baseline=`{report.get('baseline_status', 'UNKNOWN')}`)",
        f"- **IPv4**: resolved={v4['resolved_domains']}/{v4['total_domains']} ({v4['resolved_share']}), TP={v4['TP']}, TN={v4['TN']}, FP={v4['FP']}, FN={v4['FN']}, UNKNOWN={v4['UNKNOWN']}, Recall={v4['recall']}, Precision={v4['precision']}, Specificity={v4['specificity']}, FPR={v4['fpr']}",
        f"- **IPv6**: resolved={v6['resolved_domains']}/{v6['total_domains']} ({v6['resolved_share']}), TP={v6['TP']}, TN={v6['TN']}, FP={v6['FP']}, FN={v6['FN']}, UNKNOWN={v6['UNKNOWN']}, Recall={v6['recall']}, Precision={v6['precision']}, Specificity={v6['specificity']}, FPR={v6['fpr']}",
        f"- **Deltas vs previous**: {len(report['deltas_vs_previous'])}",
        "",
        "| Domain | Category | Expected | IPv4 | IPv6 | Origin ASNs |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["domains"]:
        if r["ipv4"]["outcome"] in {"FP", "FN"} or r["ipv6"]["outcome"] in {"FP", "FN"}:
            lines.append(
                f"| `{r['domain']}` | `{r['category']}` | `{r['expected_policy']}` | `{r['ipv4']['outcome']}` | `{r['ipv6']['outcome']}` | `{','.join(r['origin_asns'])}` |"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domains", type=Path, default=DEFAULT_DOMAINS_PATH)
    parser.add_argument("--dat", type=Path, default=None)
    parser.add_argument("--prefixes", type=Path, default=None)
    parser.add_argument("--previous-report", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    ru_index = load_ru_index(dat_path=args.dat, prefixes_path=args.prefixes)
    prev = None
    if args.previous_report and args.previous_report.is_file():
        prev = json.loads(args.previous_report.read_text(encoding="utf-8"))

    client = BoundedHttpClient(cache_dir=args.cache_dir)
    report = run_dns_bgp_audit(domains_path=args.domains, ru_index=ru_index, client=client, previous_report=prev)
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
