#!/usr/bin/env python3
"""Wave 13 shadow-only diagnostics from explicitly supplied offline inputs.

No production decision, registry mutation, network access or publication.
Provenance-relative exclusivity is not a leave-one-out rebuild.
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from audit_v42_ground_truth import (
    difference,
    intersect,
    interval,
    load_candidate,
    network,
    read_list,
    read_panel,
    size,
    union,
)
from v42_rpki_rov import load_snapshot


AF = {"ipv4": 4, "ipv6": 6}
OVERLAY = "verified-service-overlay"
OPERATORS = "reviewed-operator-prefixes"
PROTECTED = "verified-service-resolver-protected"
POSITIVE = frozenset({
    OVERLAY, OPERATORS, "rir-resource-RU", "rir-resource-BY", "rir-resource-KZ",
    "rir-rukzby-selected-origin-protected", "core-company-asn-origins",
    "static-override", "temporary-release-retention", "reviewed-reachable-cdn",
})
SHARED = frozenset({"shared-infrastructure-asn-origins", "shared-infrastructure-classification"})
RF_PENDING = "NEEDS_P1_P7_RF_VERIFICATION"
OPERATOR_STATES = (
    "CORROBORATED_STABLE", "VALID_BUT_SINGLE_SOURCE", "EXPIRED_OR_STALE_NEEDS_RENEWAL",
    "ORIGIN_DRIFT_OR_BGP_MISMATCH", "UNANNOUNCED_OR_ABSENT_IN_BGP",
    "INSUFFICIENT_METADATA_OR_HISTORY",
)


def utc(value):
    if not isinstance(value, str):
        raise ValueError("explicit ISO-8601 UTC timestamp required")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.utcoffset() != timedelta(0) or "T" not in value:
        raise ValueError("explicit ISO-8601 UTC timestamp required")
    return stamp.astimezone(timezone.utc)


def fresh(item, now, start="observed_at"):
    try:
        return utc(item[start]) <= now < utc(item["expires_at"])
    except (KeyError, TypeError, ValueError):
        return False


def ranges(prefixes):
    nets = [network(x) if isinstance(x, str) else x for x in prefixes]
    return {af: union(interval(n) for n in nets if n.version == version)
            for af, version in AF.items()}


def stats(items):
    v4, v6 = size(items["ipv4"]), size(items["ipv6"])
    return {"ipv4": v4, "ipv6": v6,
            "ipv6_48_equivalent": str(Fraction(v6, 1 << 80)),
            "ipv6_64_equivalent": str(Fraction(v6, 1 << 64))}


def intersection(a, b):
    return {af: intersect(a[af], b[af]) for af in AF}


def subtraction(a, b):
    return {af: difference(a[af], b[af]) for af in AF}


def coverage(own, direct, other):
    published = intersection(own, direct)
    return {"included": stats(own), "published": stats(published),
            "exclusive": stats(subtraction(published, other))}


def scope(prefix):
    net = network(prefix)
    return "HOST" if net.prefixlen == net.max_prefixlen else "PREFIX"


def https(value):
    if not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
        return bool(url.scheme == "https" and url.hostname and url.path not in ("", "/")
                    and not url.username and not url.password and not url.fragment
                    and not any(c.isspace() for c in value))
    except ValueError:
        return False


def valid_binding(item, prefix, service, now):
    """Shape/freshness check of caller-supplied, independently verified evidence.

    Does not authenticate provider documents or perform RF checks.
    """
    if not isinstance(item, dict):
        return False
    if (item.get("schema") != "wave13-service-evidence-v1"
            or item.get("claim_type") != "SERVICE_BINDING"
            or item.get("subject") != prefix or item.get("service") != service
            or item.get("scope") != scope(prefix) or not fresh(item, now)
            or not https(item.get("source_url"))
            or not all(isinstance(item.get(k), str) and item[k].strip()
                       for k in ("issuer", "lineage_id"))):
        return False
    if item.get("method") == "OFFICIAL_SERVICE_PREFIX":
        return scope(prefix) == "PREFIX"
    return (item.get("method") == "MATCHED_DNS_SNI_ENDPOINT" and scope(prefix) == "HOST"
            and all(isinstance(item.get(k), str) and item[k].strip() for k in ("dns_name", "sni")))


def service_status(prefix, service, evidence, now, shared, broad):
    if any(valid_binding(item, prefix, service, now) for item in evidence):
        return "SERVICE_BOUND_PROVEN"
    if shared:
        return "OVERLAPS_CDN_OR_SHARED_INFRA"
    return "PARTIALLY_BOUND_BROAD_ASN" if broad else "UNPROVEN_SERVICE_LINK"


def renewal(service, prefixes, evidence, now, active):
    matching = [x for x in evidence if isinstance(x, dict) and x.get("service") == service
                and x.get("subject") in prefixes]
    valid = sum(any(valid_binding(x, p, service, now) for x in matching) for p in prefixes)
    scope_bad = any(x.get("scope") != scope(x["subject"]) for x in matching)
    ttl_bad = any(not fresh(x, now) for x in matching)
    if prefixes and valid == len(prefixes):
        status = "VALID_TYPED_SERVICE_EVIDENCE"
    elif scope_bad:
        status = "SCOPE_AMBIGUOUS"
    elif ttl_bad or not active:
        status = "EXPIRED_OR_MISSING_TTL"
    else:
        status = "ACTIVITY_ONLY_INSUFFICIENT"
    return {"status": status, "valid_target_count": valid, "target_count": len(prefixes),
            "typed_evidence_gate_pass": bool(prefixes) and valid == len(prefixes),
            "missing_or_expired_evidence_ttl": ttl_bad or valid < len(prefixes),
            "scope_not_proven_for_all_targets": valid < len(prefixes),
            "allows_auto_renewal": False, "rf_status": RF_PENDING}


def operator_status(prefix, asn, metadata, history, now):
    metadata = metadata if isinstance(metadata, dict) else {}
    current = [x for x in history if fresh(x, now)]
    complete = [x for x in current if x.get("complete") is True]
    if any(set(x.get("overlapping_origins", [])) - {asn} for x in current):
        return "ORIGIN_DRIFT_OR_BGP_MISMATCH"
    if (len({utc(x["observed_at"]).date() for x in complete}) >= 2
            and all(x.get("overlap") is False for x in complete)
            and not any(x.get("overlap") for x in current)):
        return "UNANNOUNCED_OR_ABSENT_IN_BGP"
    if metadata.get("verified_at") and metadata.get("expires_at"):
        try:
            verified, expires = utc(metadata["verified_at"]), utc(metadata["expires_at"])
            if verified <= now and expires <= now:
                return "EXPIRED_OR_STALE_NEEDS_RENEWAL"
        except (TypeError, ValueError):
            pass
    stable = len({utc(x["observed_at"]).date() for x in current
                  if asn in x.get("covering_origins", [])}) >= 2
    evidence_sources = metadata.get("sources")
    if not isinstance(evidence_sources, list):
        evidence_sources = []
    sources = {(x["lineage_id"], x["source_url"]) for x in evidence_sources
               if isinstance(x, dict) and isinstance(x.get("lineage_id"), str)
               and x["lineage_id"].strip() and https(x.get("source_url"))
               and x.get("claim_type") == "OPERATOR_PREFIX" and x.get("subject") == prefix}
    if (not stable or not fresh(metadata, now, "verified_at") or not sources
            or any(x.get("overlap") is False for x in complete)):
        return "INSUFFICIENT_METADATA_OR_HISTORY"
    independent = len({x[0] for x in sources}) >= 2 and len({x[1] for x in sources}) >= 2
    return "CORROBORATED_STABLE" if independent else "VALID_BUT_SINGLE_SOURCE"


def metadata_age(metadata, now):
    if not isinstance(metadata, dict):
        return None
    try:
        stamp = utc(metadata["verified_at"])
        return (now - stamp) // timedelta(seconds=1) if stamp <= now else None
    except (KeyError, ValueError, TypeError):
        return None


def rov(snapshot, prefix, asn, exact_observed):
    result = snapshot.validate(prefix, asn).to_dict()
    if not exact_observed and result["status"] != "UNKNOWN":
        result.update(status="UNKNOWN", reason="POLICY_PREFIX_NOT_OBSERVED_EXACT_ROUTE")
    result["exact_route_observed"] = exact_observed
    return result


def tsv(path, required):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        header = reader.fieldnames or []
        if len(set(header)) != len(header) or not set(required) <= set(header):
            raise ValueError(f"{path}: invalid header")
        out = []
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"{path}:{reader.line_num}: malformed record")
            out.append(row)
        return out


def valid_asn(value):
    if not isinstance(value, str) or not re.fullmatch(r"AS[1-9][0-9]{0,9}", value):
        raise ValueError(f"invalid ASN: {value!r}")
    if int(value[2:]) > 4294967295:
        raise ValueError(f"invalid ASN: {value}")
    return value


def read_history(paths, selected, now):
    windows = []
    for path in paths:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("schema") != "wave13-origin-history-v1":
            raise ValueError(f"{path}: invalid origin-history schema")
        for row in doc["snapshots"]:
            stamp = utc(row["observed_at"])
            expires = utc(row["expires_at"])
            if (stamp > now or expires <= stamp or type(row["complete"]) is not bool
                    or not isinstance(row.get("source"), str) or not row["source"].strip()):
                raise ValueError(f"{path}: invalid observation window")
            routes = [(network(x["prefix"]), sorted({valid_asn(a) for a in x["origins"]}))
                      for x in row["routes"]]
            if any(not origins for _, origins in routes):
                raise ValueError(f"{path}: origin list cannot be empty")
            windows.append({"observed_at": stamp.isoformat(), "expires_at": expires.isoformat(),
                            "complete": row["complete"], "source": row["source"], "routes": routes})
    for stamp_path in selected:
        stamp, filename = stamp_path.split("=", 1)
        if utc(stamp) > now:
            raise ValueError("future selected-origin observation")
        path = Path(filename)
        routes = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            prefix, _, comment = line.partition("#")
            if "STATIC-DIRECT" in comment:
                continue
            origins = sorted(set(re.findall(r"\bAS[1-9][0-9]*\b", comment)))
            if not origins:
                raise ValueError(f"{path}: missing origin")
            routes.append((network(prefix.strip()), [valid_asn(a) for a in origins]))
        windows.append({"observed_at": utc(stamp).isoformat(), "expires_at": None,
                        "complete": False, "source": "selected-origin-inventory",
                        "routes": routes})
    return sorted(windows, key=lambda x: (x["observed_at"], x["source"]))


def observations(prefix, windows):
    net = network(prefix)
    out = []
    for window in windows:
        matches = [(n, origins) for n, origins in window["routes"]
                   if n.version == net.version and n.overlaps(net)]
        out.append({k: v for k, v in window.items() if k != "routes"} | {
            "overlap": bool(matches),
            "overlapping_origins": sorted({a for _, origins in matches for a in origins}),
            "covering_origins": sorted({a for n, origins in matches if net.subnet_of(n) for a in origins}),
            "exact_origins": sorted({a for n, origins in matches if n == net for a in origins}),
        })
    return out


def diagnostic_ranges(own, direct, others, private, hard, mandatory, protected, panel):
    result = coverage(own, direct, others)
    published = intersection(own, direct)
    panel_ranges = {af: union(r for x in panel if x["af"] == af for r in x["ranges"])
                    for af in AF}
    result.update(
        panel_ids=sorted(x["entry_id"] for x in panel if intersect(own[x["af"]], x["ranges"])),
        panel_overlap=stats(intersection(own, panel_ranges)),
        protected_overlay_overlap=stats(intersection(own, protected)),
        private_overlap=stats(intersection(published, private)),
        effective_hard_input_overlap=stats(intersection(own, hard)),
        effective_hard_published_overlap=stats(intersection(published, hard)),
        mandatory_hard_input_overlap=(stats(intersection(own, mandatory)) if mandatory is not None else None),
        mandatory_hard_overlap=(stats(intersection(published, mandatory)) if mandatory is not None else None),
    )
    return result


def exclusion_inventory(paths, overlay_rows, now):
    out = []
    for row in overlay_rows:
        for prefix in row.get("excluded_prefixes", "-").split(","):
            if prefix != "-":
                out.append({"registry": OVERLAY, "asn": row["asn"], "prefix": str(network(prefix)),
                            "scope": scope(prefix), "reviewed_at": row["reviewed_at"],
                            "claim_type": "OVERLAY_EXCLUSION", "status": "EXPIRED_OR_MISSING_TTL",
                            "allows_auto_renewal": False})
    for path in paths:
        for row in tsv(path, ()):
            prefix = row.get("prefix") or row.get("cidr")
            if prefix is None:
                addr = ipaddress.ip_address(row["address"])
                prefix = f"{addr}/{addr.max_prefixlen}"
            item = {"registry": path.name, "prefix": str(network(prefix)), "scope": scope(prefix),
                    "claim_type": "EXCLUSION_NOT_SERVICE_BINDING", "record": row,
                    "allows_auto_renewal": False}
            checked = row.get("checked_on")
            if checked:
                item["scheduler_review_due"] = (
                    datetime.fromisoformat(checked).date() + timedelta(days=90)).isoformat()
            review = row.get("review_after")
            item["status"] = ("EXPIRED_OR_MISSING_TTL"
                              if not review or datetime.fromisoformat(review).date() < now.date()
                              else "NOT_SERVICE_RENEWAL")
            out.append(item)
    return sorted(out, key=lambda x: (x["registry"], x.get("asn", ""), x["prefix"]))


def build_report(args):
    now = utc(args.as_of)
    candidate = load_candidate(args.production_direct, args.private)
    direct, private = candidate["RU"], candidate["PRIVATE"]
    provenance = tsv(args.provenance, ("source_id", "category", "service", "asn_list", "prefix"))
    for row in provenance:
        row["net"] = network(row["prefix"])
    overlay_registry = tsv(args.overlay_registry, ("asn", "service", "country", "reviewed_at"))
    operators = tsv(args.operator_registry, ("country", "prefix", "origin_asn"))
    panel = read_panel(args.panel)
    hard = ranges(read_list(args.hard_exclusions))
    mandatory = ranges(read_list(args.mandatory_exclusions)) if args.mandatory_exclusions else None
    history = read_history(args.origin_history, args.selected_bgp, now)
    evidence = json.loads(args.evidence.read_text(encoding="utf-8")) if args.evidence else {}
    proofs = evidence.get("service_evidence", [])
    metadata = evidence.get("operator_metadata", {})
    snapshot = load_snapshot(args.vrp, as_of=now)
    overlay = [x for x in provenance if x["source_id"] == OVERLAY]
    op = [x for x in provenance if x["source_id"] == OPERATORS]
    positive = [x for x in provenance if x["source_id"] in POSITIVE
                or (x["source_id"] == "shared-infrastructure-classification"
                    and x["category"].startswith("LOCAL_CLOUD"))]
    shared = ranges(x["net"] for x in provenance if x["source_id"] in SHARED)
    protected = ranges(x["net"] for x in provenance if x["source_id"] == PROTECTED)
    reg_asns = [valid_asn(x["asn"]) for x in overlay_registry]
    if len(set(reg_asns)) != len(reg_asns) or set(reg_asns) != {x["asn_list"] for x in overlay}:
        raise ValueError("overlay registry and provenance ASN mismatch")
    reg_pairs = {(str(network(x["prefix"])), valid_asn(x["origin_asn"])) for x in operators}
    if len(reg_pairs) != len(operators) or reg_pairs != {(str(x["net"]), x["asn_list"]) for x in op}:
        raise ValueError("operator registry and provenance mismatch")
    operator_ranges = ranges(x["net"] for x in op)
    if any(sum(x["net"].num_addresses for x in op if x["net"].version == version)
           != size(operator_ranges[af]) for af, version in AF.items()):
        raise ValueError("overlapping operator prefixes")
    gap = subtraction(direct, ranges(x["net"] for x in positive))
    complete_basis = all(not gap[af] for af in AF)

    def diag(rows, others):
        return diagnostic_ranges(ranges(x["net"] for x in rows), direct,
                                 ranges(x["net"] for x in others), private, hard,
                                 mandatory, protected, panel)

    overlay_report, renewal_report = [], []
    for row in sorted(overlay_registry, key=lambda x: int(x["asn"][2:])):
        asn, service = row["asn"], row["service"]
        entries = [x for x in overlay if x["asn_list"] == asn]
        if any(x["service"] != service or x["category"] != row["country"] for x in entries):
            raise ValueError(f"{asn}: registry/provenance service or country mismatch")
        prefixes = sorted({str(x["net"]) for x in entries})
        exclusions = [x for x in row.get("excluded_prefixes", "-").split(",") if x != "-"]
        if any(intersection(ranges(prefixes), ranges(exclusions)).values()):
            raise ValueError(f"{asn}: excluded prefix in overlay provenance")
        targets = []
        for prefix in prefixes:
            net = network(prefix)
            overlap = bool(intersect(ranges([net])[f"ipv{net.version}"], shared[f"ipv{net.version}"]))
            hist = observations(prefix, history)
            exact = any(asn in x["exact_origins"] and fresh(x, now) for x in hist)
            targets.append({"prefix": prefix, "af": f"ipv{net.version}", "service": service,
                            "scope": scope(prefix), "shared_inventory_overlap": overlap,
                            "status": service_status(prefix, service, proofs, now, overlap,
                                                     len(prefixes) > 1 or net.prefixlen < (24 if net.version == 4 else 48)),
                            "rf_status": RF_PENDING, "origin_history": hist,
                            "rov": rov(snapshot, prefix, asn, exact)})
        overlay_report.append({"asn": asn, "service": service, "country": row["country"],
                               "registry": row, "targets": targets,
                               "prefix_counts": {af: sum(x["af"] == af for x in targets) for af in AF},
                               "coverage": diag(entries, [x for x in positive if x not in entries])})
        renewal_report.append({"asn": asn, "service": service, "reviewed_at": row["reviewed_at"],
                               "scheduler_review_due": (
                                   datetime.fromisoformat(row["reviewed_at"]).date()
                                   + timedelta(days=90)).isoformat(),
                               **renewal(service, prefixes, proofs, now, bool(prefixes))})
    operator_report = []
    other = [x for x in positive if x["source_id"] != OPERATORS]
    other_ranges = ranges(x["net"] for x in other)
    for row in sorted(operators, key=lambda x: (network(x["prefix"]).version,
                                               int(network(x["prefix"]).network_address),
                                               network(x["prefix"]).prefixlen)):
        prefix, asn = row["prefix"], row["origin_asn"]
        hist = observations(prefix, history)
        meta = metadata.get(prefix, {})
        exact = any(asn in x["exact_origins"] and fresh(x, now) for x in hist)
        own = ranges([prefix])
        operator_report.append({"prefix": prefix, "origin_asn": asn, "country": row["country"],
                                "metadata": meta, "verified_age_seconds": metadata_age(meta, now),
                                "origin_history": hist,
                                "status": operator_status(prefix, asn, meta, hist, now),
                                "rf_status": RF_PENDING, "rov": rov(snapshot, prefix, asn, exact),
                                "coverage": diagnostic_ranges(own, direct, other_ranges, private,
                                                              hard, mandatory, protected, panel)})
    return {
        "schema": "v42-wave13-diagnostics-v1", "mode": "advisory",
        "as_of": now.isoformat(), "proves_geolocation": False, "allows_auto_admission": False,
        "allows_auto_renewal": False, "exclusive_basis_complete": complete_basis,
        "exclusive_meaning": "published intersection minus other represented positive provenance; not policy replay",
        "summary": {
            "overlay_asns": len(overlay_report), "operator_records": len(operator_report),
            "operator_statuses": {s: sum(x["status"] == s for x in operator_report) for s in OPERATOR_STATES},
            "overlay_coverage": diag(overlay, [x for x in positive if x["source_id"] != OVERLAY]),
            "operator_coverage": diag(op, other), "direct_unexplained_by_provenance": stats(gap),
            "ru_private_overlap": stats(intersection(direct, private)),
            "ru_effective_hard_overlap": stats(intersection(direct, hard)),
            "ru_mandatory_hard_overlap": stats(intersection(direct, mandatory)) if mandatory is not None else None,
            "history_windows": [{k: v for k, v in x.items() if k != "routes"} for x in history],
            "rpki_snapshot": snapshot.metadata(),
        },
        "overlay": overlay_report, "renewal": renewal_report, "operators": operator_report,
        "exclusions": exclusion_inventory(args.renewal_exclusions, overlay_registry, now),
    }


def format_json(report):
    return json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n"


def format_markdown(report):
    lines = ["# Wave 13 advisory diagnostics", "", f"- as_of: {report['as_of']}",
             "- No admission, renewal, publication or deletion is authorized.",
             "- Exclusivity is relative to the supplied positive provenance, not a policy replay.", "",
             "## Summary", ""]
    for key, value in sorted(report["summary"].items()):
        lines.append(f"- {key}: {json.dumps(value, sort_keys=True, ensure_ascii=True)}")
    lines += ["", "## Overlay", "", "| ASN | IPv4 exclusive | IPv6 /48 equivalent exclusive |",
              "|---|---:|---:|"]
    for row in report["overlay"]:
        count = row["coverage"]["exclusive"]
        lines.append(f"| {row['asn']} | {count['ipv4']} | {count['ipv6_48_equivalent']} |")
    lines += ["", "## Renewal", "", "| ASN | Status |", "|---|---|"]
    for row in report["renewal"]:
        lines.append(f"| {row['asn']} | {row['status']} |")
    lines += ["", "Detailed per-prefix evidence, history, exclusions and RF targets are in JSON.", ""]
    return "\n".join(lines)


def digest(path):
    with path.open("rb") as stream:
        h = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", required=True)
    for name in ("production-direct", "provenance", "overlay-registry", "operator-registry",
                 "panel", "hard-exclusions", "json-out", "md-out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("private", "mandatory-exclusions", "evidence", "vrp"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--origin-history", type=Path, action="append", default=[])
    parser.add_argument("--selected-bgp", action="append", default=[], metavar="UTC=PATH")
    parser.add_argument("--renewal-exclusions", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    paths = [args.production_direct, args.private, args.provenance, args.overlay_registry,
             args.operator_registry, args.panel, args.hard_exclusions, args.mandatory_exclusions,
             args.evidence, args.vrp, *args.origin_history, *args.renewal_exclusions,
             *(Path(x.split("=", 1)[1]) for x in args.selected_bgp)]
    if args.production_direct.suffix.lower() not in (".dat", ".txt", ".cidr", ".list", ".json"):
        parser.error("use local DAT, text or decompiled JSON; no external tools")
    for path in (args.private, args.hard_exclusions, args.mandatory_exclusions):
        if path and path.suffix.lower() not in (".txt", ".cidr", ".list", ".json"):
            parser.error("use local CIDR text or decompiled JSON for masks")
    outputs = [args.json_out.resolve(), args.md_out.resolve()]
    if (outputs[0] == outputs[1] or any(x.exists() for x in outputs)
            or any(x in {p.resolve() for p in paths if p} for x in outputs)
            or any(".github" in x.parts for x in outputs)):
        parser.error("output files must be distinct new files outside .github")
    report = build_report(args)
    report["input_sha256"] = [{"name": p.name, "sha256": digest(p)} for p in paths if p and p.is_file()]
    with args.json_out.open("x", encoding="utf-8") as out:
        out.write(format_json(report))
    with args.md_out.open("x", encoding="utf-8") as out:
        out.write(format_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
