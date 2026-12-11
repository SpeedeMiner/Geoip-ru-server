#!/usr/bin/env python3
"""Wave 14A: frozen, IP-only exclusive-RIR inventory; never an admission gate."""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime
from fractions import Fraction
from pathlib import Path

import audit_v42_ground_truth as gt

CATEGORIES = (
    "ISP_AND_TELECOM_ACCESS",
    "BANKS_AND_FINTECH",
    "GOVERNMENT_AND_PUBLIC_SECTOR",
    "REGIONAL_HOSTING_AND_LOCAL_CLOUD",
    "ENTERPRISE_AND_CORPORATE",
    "FOREIGN_OR_DUAL_USE_RISK",
    "UNCLASSIFIED_OR_NO_METADATA",
)
UNKNOWN = CATEGORIES[-1]
PROTECTED = ("CORE", "LOCAL_CLOUD", "VERIFIED_SERVICE_OVERLAY")
AF = gt.FAMILIES
DECISION = {
    "rir-rukzby-selected-origin-protected", "core-company-asn-origins",
    "static-override", "verified-service-overlay", "reviewed-operator-prefixes",
    "reviewed-reachable-cdn", "temporary-release-retention",
}
FOREIGN = {"regional-admission-exclusion", "reviewed-ipv6-admission-exclusion"}


def utc(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)", value):
        raise ValueError("explicit ISO-8601 UTC timestamp required")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def tsv(path, fields):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        if tuple(reader.fieldnames or ()) != tuple(fields):
            raise ValueError(f"unexpected TSV schema: {path}")
        rows = list(reader)
    if any(None in row or any(v is None for v in row.values()) for row in rows):
        raise ValueError(f"malformed TSV: {path}")
    return rows


def nets(path):
    return [gt.network(line.partition("#")[0].strip())
            for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.partition("#")[0].strip()]


def ranges(networks):
    networks = list(networks)
    return {af: gt.union(gt.interval(n) for n in networks if n.version == v)
            for af, v in AF.items()}


def join(*groups):
    return {af: gt.union(r for group in groups for r in group[af]) for af in AF}


def read_rir(path):
    rows = tsv(path, ("country", "prefix", "registry", "status"))
    status = {key: [] for key in ("allocated", "assigned", "legacy")}
    for row in rows:
        if (row["country"] not in {"RU", "BY", "KZ"}
                or row["registry"] not in {"afrinic", "apnic", "arin", "lacnic", "ripencc"}
                or row["status"] not in status):
            raise ValueError("unexpected RIR registration")
        n = gt.network(row["prefix"])
        if not n.prefixlen:
            raise ValueError("RIR default route")
        status[row["status"]].append(n)
    if not rows:
        raise ValueError("empty RIR inventory")
    return {key: ranges(value) for key, value in status.items()}


def metadata_rows(path, as_of):
    rows = tsv(path, ("prefix", "category", "provenance", "verified_at"))
    result = {key: [] for key in CATEGORIES}
    for row in rows:
        if (row["category"] not in result or not row["provenance"].strip()
                or utc(row["verified_at"]) > as_of):
            raise ValueError("invalid/future category evidence")
        result[row["category"]].append(gt.network(row["prefix"]))
    return result


def research_rows(path, as_of):
    """Only explicit purpose + sufficient regional/ownership evidence; no name heuristics."""
    result = {key: [] for key in CATEGORIES}
    mapping = {"ISP": CATEGORIES[0], "HOSTING": CATEGORIES[3], "CLOUD": CATEGORIES[3]}
    for row in json.loads(path.read_text(encoding="utf-8"))["candidates"].values():
        category = mapping.get(row.get("infrastructure_type"))
        if (category is None or row.get("evidence_status") != "SUFFICIENT"
                or row.get("regional_confidence") != "HIGH"
                or row.get("ownership_confidence") != "HIGH"
                or row.get("registration_country") not in {"RU", "BY", "KZ"}
                or row.get("infrastructure_confidence") not in {"HIGH", "MEDIUM"}
                or not row.get("decision_record", {}).get("sources")):
            continue
        if utc(row["last_researched_at"]) > as_of:
            raise ValueError("future research evidence")
        for key in ("active_ipv4_prefixes", "active_ipv6_prefixes"):
            result[category].extend(gt.network(n) for n in row[key])
    return result


def provenance_inputs(path, selected, regional, policy, byoip):
    """Reconstruct the live v42 decision union, not the advisory provenance union.

    Caller must bind all files to the same immutable snapshot/main. This adapter
    is specific to the authoritative-core contract reviewed in Wave 14A.
    """
    rows = tsv(path, ("source_id", "category", "service", "tier", "asn_list", "domains", "prefix"))
    if not {"rir-rukzby-selected-origin-protected", "core-company-asn-origins"} <= {
            row["source_id"] for row in rows}:
        raise ValueError("incomplete authoritative-core provenance")
    cloud_asns = {row["ASN"] for row in tsv(policy, (
        "ASN", "EXCEPTION_CLASS", "COMPANY_GROUP", "POLICY_NOTE"))
        if row["EXCEPTION_CLASS"] == "SHARED_INFRA"
        and "LOCAL_CLOUD" in row["POLICY_NOTE"].split("; ")}
    if not cloud_asns:
        raise ValueError("missing LOCAL_CLOUD policy")

    def cloud(path):
        result = []
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            prefix, sep, evidence = line.partition("#")
            if not prefix.strip():
                continue
            origins = set(re.findall(r"\bAS\d+\b", evidence))
            if not sep or not origins:
                raise ValueError("missing selected-origin evidence")
            if origins & cloud_asns:
                result.append(gt.network(prefix.strip()))
        return result

    def pick(ids):
        return [gt.network(row["prefix"]) for row in rows if row["source_id"] in ids]

    protected = {
        "CORE": ranges(pick({"core-company-asn-origins"})),
        "LOCAL_CLOUD": ranges(cloud(regional)),
        "VERIFIED_SERVICE_OVERLAY": ranges(pick({"verified-service-overlay"})),
    }
    # Corporate BYOIP uses an explicit reviewed registry, empty on this baseline.
    corporate = [gt.network(row["prefix"]) for row in tsv(
        byoip, ("prefix", "company", "evidence_url", "checked_on", "review_after"))]
    non_rir = ranges(pick(DECISION) + corporate + cloud(selected) + cloud(regional))
    return non_rir, protected, pick(FOREIGN)


def mandatory(path, telegram):
    result = nets(telegram)
    if not result:
        raise ValueError("empty official Telegram input")
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        prefix, sep, comment = line.partition("#")
        if not prefix.strip():
            continue
        if not sep or not comment.strip().startswith("sources="):
            raise ValueError("missing hard-input provenance")
        tags = set(comment.strip().removeprefix("sources=").split(","))
        if not tags or not tags <= {
                "reviewed-rkn-ip-record", "runetfreedom-static-telegram", "antifilter-subnet.lst"}:
            raise ValueError("unknown hard-input provenance")
        if tags & {"reviewed-rkn-ip-record", "runetfreedom-static-telegram"}:
            result.append(gt.network(prefix.strip()))
    return ranges(result)


def partition(exclusive, masks, unknown):
    """Conflicting or absent claims go to unknown; no precedence by brand/name."""
    parts = {}
    for key, mask in masks.items():
        if key == unknown:
            continue
        competitors = gt.union(r for label, values in masks.items()
                               if label != key for r in values)
        parts[key] = gt.difference(gt.intersect(exclusive, mask), competitors)
    parts[unknown] = gt.difference(exclusive, gt.union(
        r for values in parts.values() for r in values))
    if (sum(gt.size(x) for x in parts.values()) != gt.size(exclusive)
            or gt.union(r for values in parts.values() for r in values) != exclusive):
        raise ValueError("partition is not exact")
    return parts


def fraction(n, d):
    return str(Fraction(n, d)) if d else None


def stats(values, af):
    n = gt.size(values)
    result = {"intervals": len(values), "addresses": str(n)}
    if af == "ipv6":
        result.update(equivalent_48=fraction(n, 1 << 80),
                      equivalent_64=fraction(n, 1 << 64))
    return result


def histogram(values, af):
    address = ipaddress.IPv4Address if af == "ipv4" else ipaddress.IPv6Address
    counts = Counter(n.prefixlen for lo, hi in values
                     for n in ipaddress.summarize_address_range(address(lo), address(hi - 1)))
    return dict(sorted(counts.items()))


def describe(values, af, bgp, bgp_scope, protected):
    result = stats(values, af)
    n = gt.size(values)
    result["prefix_lengths"] = histogram(values, af)
    if bgp is None:
        result["bgp"] = {"scope": "NOT_MEASURED"}
    else:
        observed = gt.intersect(values, bgp[af])
        blocks = sum(bool(gt.intersect([r], bgp[af])) for r in values)
        result["bgp"] = {
            "scope": bgp_scope, "observed": stats(observed, af),
            "blocks_with_evidence": blocks,
            "block_share": fraction(blocks, len(values)),
            "address_share": fraction(gt.size(observed), n),
            "not_observed": stats(gt.difference(values, bgp[af]), af),
            "unannounced": (stats(gt.difference(values, bgp[af]), af)
                            if bgp_scope == "global_snapshot" else None),
        }
    result["protected"] = {
        key: stats(gt.intersect(values, group[af]), af) for key, group in protected.items()}
    p = gt.intersect(values, gt.union(r for group in protected.values() for r in group[af]))
    result["protected_union"] = stats(p, af)
    result["protected_address_share"] = fraction(gt.size(p), n)
    result["protected_block_share"] = fraction(
        sum(bool(gt.intersect([r], p)) for r in values), len(values))
    return result


def metric_delta(old, new):
    result = {}
    for key in ("precision", "recall", "f1"):
        a, b = old[key], new[key]
        result[key] = (str(Fraction(b["numerator"], b["denominator"])
                           - Fraction(a["numerator"], a["denominator"]))
                       if a["denominator"] and b["denominator"] else None)
    return result


def analyze(baseline, rir_status, non_rir, metadata, panel, protected, hard,
            effective, *, bgp=None, bgp_scope="selected_origins"):
    if set(protected) != set(PROTECTED) or set(metadata) != set(CATEGORIES):
        raise ValueError("incomplete category or protection inventory")
    rir = join(*rir_status.values())
    report = {"schema": "v42-wave14a-exclusive-rir-v1", "mode": "advisory",
              "proves_geolocation": False, "allows_auto_admission": False,
              "allows_auto_removal": False, "baseline_panel": gt.evaluate(panel, baseline),
              "families": {}, "what_if": {}, "step2": "NO_GO"}
    parts = {}
    for af in AF:
        ru = baseline["RU"][af]
        r = gt.intersect(ru, rir[af])
        overlap = gt.intersect(r, non_rir[af])
        exclusive = gt.difference(r, non_rir[af])
        if gt.union(exclusive + overlap) != r or gt.intersect(exclusive, overlap):
            raise ValueError("invalid RIR/non-RIR partition")
        unattributed = gt.difference(ru, gt.union(rir[af] + non_rir[af]))
        if unattributed:
            raise ValueError("incomplete decision-source inventory")
        guards = {"private": baseline["PRIVATE"][af], "mandatory": hard[af],
                  "effective": effective[af]}
        guard_counts = {key: str(gt.size(gt.intersect(ru, values)))
                        for key, values in guards.items()}
        if any(int(n) for n in guard_counts.values()):
            raise ValueError("baseline RU overlaps PRIVATE/hard exclusion")
        parts[af] = partition(exclusive, {key: metadata[key][af] for key in CATEGORIES}, UNKNOWN)
        statuses = partition(exclusive, {key: group[af] for key, group in rir_status.items()},
                             "CONFLICT_OR_UNKNOWN")
        report["families"][af] = {
            "production_direct": stats(ru, af), "direct_intersect_rir": stats(r, af),
            "overlap_with_non_rir": stats(overlap, af), "partition_exact": True,
            "exclusive": describe(exclusive, af, bgp, bgp_scope, protected),
            "exclusive_share": fraction(gt.size(exclusive), gt.size(ru)),
            "guard_overlaps": guard_counts,
            "rir_status": {key: stats(values, af) for key, values in statuses.items()},
            "categories": {key: describe(values, af, bgp, bgp_scope, protected)
                           for key, values in parts[af].items()},
        }
    for category in CATEGORIES:
        candidate = {"RU": {af: gt.difference(baseline["RU"][af], parts[af][category])
                            for af in AF}, "PRIVATE": baseline["PRIVATE"]}
        after = gt.evaluate(panel, candidate)
        changes = gt.compare(panel, baseline, candidate)
        hits = []
        for row in panel:
            n = gt.size(gt.intersect(row["ranges"], parts[row["af"]][category]))
            if n:
                hits.append({k: row[k] for k in ("entry_id", "stratum", "af", "expected_route")}
                            | {"addresses": str(n)})
        losses = {af: report["families"][af]["categories"][category]["protected"] for af in AF}
        protected_loss = any(int(s["addresses"]) for group in losses.values() for s in group.values())
        risk = bool(changes["new_false_proxy"]) or protected_loss
        affected = any(parts[af][category] for af in AF)
        report["what_if"][category] = {
            "panel_intersections": hits, "panel_after": after,
            "paired_changes": changes,
            "metric_delta": {
                "overall": metric_delta(report["baseline_panel"]["overall"], after["overall"]),
                "by_af": {af: metric_delta(report["baseline_panel"]["by_af"][af],
                                           after["by_af"][af]) for af in AF},
            },
            "by_af": {af: {
                key: {"entries": sum(row["af"] == af for row in changes[key]),
                      "addresses": str(sum(int(row["changed_addresses"]) for row in changes[key]
                                           if row["af"] == af))}
                for key in ("new_false_proxy", "fixed_false_direct")} for af in AF},
            "removed": {af: stats(parts[af][category], af) for af in AF},
            "protected_loss": losses,
            "recommendation": ("NO_GO_UNKNOWN" if category == UNKNOWN else
                               "NO_GO_PROTECTED_OR_PANEL_LOSS" if risk else
                               "TARGETED_REVIEW_ONLY" if affected else "NO_CANDIDATES_MEASURED"),
            "allows_auto_removal": False,
        }
    return report


def render_json(report):
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_markdown(report):
    lines = ["# Wave 14A — exclusive RIR (read-only)", "",
             f"As of: {report.get('as_of', 'synthetic')}. No production decision.", "",
             "| AF | DIRECT | DIRECT ∩ RIR | Exclusive | Intervals | Non-RIR overlap | Share |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for af, f in report["families"].items():
        lines.append(f"| {af} | {f['production_direct']['addresses']} | "
                     f"{f['direct_intersect_rir']['addresses']} | {f['exclusive']['addresses']} | "
                     f"{f['exclusive']['intervals']} | {f['overlap_with_non_rir']['addresses']} | "
                     f"{f['exclusive_share']} |")
    lines += ["", "| Category | AF | Addresses | Blocks | /48 eq | BGP block share | "
              "Protected addresses | New FP (entries/addresses) | Fixed FD (entries/addresses) | "
              "Δ Precision/Recall/F1 | Recommendation |",
              "|---|---|---:|---:|---:|---:|---:|---|---|---|---|"]
    for key, w in report["what_if"].items():
        for af, f in report["families"].items():
            c = f["categories"][key]
            a, b = (w["by_af"][af][name] for name in ("new_false_proxy", "fixed_false_direct"))
            d = w["metric_delta"]["by_af"][af]
            lines.append(f"| {key} | {af} | {c['addresses']} | {c['intervals']} | "
                         f"{c.get('equivalent_48', 'N/A')} | {c['bgp'].get('block_share')} | "
                         f"{c['protected_union']['addresses']} | {a['entries']}/{a['addresses']} | "
                         f"{b['entries']}/{b['addresses']} | "
                         f"{d['precision']}/{d['recall']}/{d['f1']} | {w['recommendation']} |")
    lines += ["", "Panel intersections (IDs only; OBSERVE is not a route label):"]
    for key, w in report["what_if"].items():
        ids = ", ".join(f"{r['stratum']}:{r['entry_id']}" for r in w["panel_intersections"])
        lines.append(f"- {key}: {ids or 'none'}")
    lines += ["", "FP in the table means new false-PROXY, FD means fixed false-DIRECT.",
              "Selected-origin non-observation is not global BGP absence. Unknown stays protected "
              "from automatic action. Panel metrics are policy sentinels, not national error rates.",
              "Step 2: NO_GO until independent evidence and paired replay. RPKI: NOT_MEASURED.", ""]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--as-of", required=True, type=utc)
    for name in ("production-direct", "rir", "panel", "mandatory-tagged", "telegram",
                 "effective-hard", "json-out", "md-out"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("private", "metadata", "research-state", "provenance", "selected-origins",
                 "regional-origins", "company-policy", "byoip", "core", "local-cloud",
                 "verified-service-overlay", "bgp"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--non-rir", type=Path, action="append", default=[])
    p.add_argument("--bgp-scope", choices=("selected_origins", "global_snapshot"),
                   default="selected_origins")
    a = p.parse_args(argv)
    try:
        if a.production_direct.suffix.lower() not in (".dat", ".txt", ".cidr", ".list", ".json"):
            raise ValueError("supply DAT or decoded pure IP input; no network or subprocess")
        if a.private and a.private.suffix.lower() not in (".txt", ".cidr", ".list", ".json"):
            raise ValueError("supply decoded PRIVATE")
        if not (a.metadata or a.research_state):
            raise ValueError("explicit category metadata or research-state required")
        baseline = gt.load_candidate(a.production_direct, a.private)
        panel = gt.read_panel(a.panel)
        if any(utc(r["verified_at"]) > a.as_of for r in panel):
            raise ValueError("future panel evidence")
        metadata = {key: [] for key in CATEGORIES}
        for source in (metadata_rows(a.metadata, a.as_of) if a.metadata else {},
                       research_rows(a.research_state, a.as_of) if a.research_state else {}):
            for key, values in source.items():
                metadata[key].extend(values)
        if a.provenance:
            if not all((a.selected_origins, a.regional_origins, a.company_policy, a.byoip)):
                raise ValueError("provenance mode requires selected/regional origins, policy and BYOIP")
            non_rir, protected, foreign = provenance_inputs(
                a.provenance, a.selected_origins, a.regional_origins, a.company_policy, a.byoip)
            metadata[CATEGORIES[5]].extend(foreign)
            if any((a.core, a.local_cloud, a.verified_service_overlay)):
                raise ValueError("do not mix explicit and provenance protection masks")
        else:
            if not a.non_rir or not all((a.core, a.local_cloud, a.verified_service_overlay)):
                raise ValueError("explicit mode requires non-RIR and all protection masks")
            non_rir = ranges([])
            protected = dict(zip(PROTECTED, (ranges(nets(path)) for path in
                                             (a.core, a.local_cloud, a.verified_service_overlay))))
        non_rir = join(non_rir, ranges(n for path in a.non_rir for n in nets(path)))
        for key, group in protected.items():
            if any(gt.difference(group[af], non_rir[af]) for af in AF):
                raise ValueError(f"protected source omitted from non-RIR inventory: {key}")
        if a.bgp_scope == "global_snapshot" and not a.bgp:
            raise ValueError("explicit global BGP snapshot required")
        bgp_path = a.bgp or a.selected_origins
        bgp = ranges(nets(bgp_path)) if bgp_path else None
        if a.bgp_scope == "global_snapshot" and not a.bgp:
            raise ValueError("selected origin input cannot be called global")
        report = analyze(baseline, read_rir(a.rir), non_rir,
                         {key: ranges(values) for key, values in metadata.items()},
                         panel, protected, mandatory(a.mandatory_tagged, a.telegram),
                         ranges(nets(a.effective_hard)), bgp=bgp, bgp_scope=a.bgp_scope)
        report["as_of"] = a.as_of.isoformat().replace("+00:00", "Z")
        report["rpki"] = {"status": "NOT_MEASURED", "proves_geolocation": False,
                          "allows_auto_admission": False}
        inputs = {key: value for key, value in vars(a).items()
                  if isinstance(value, Path) and key not in {"json_out", "md_out"}}
        inputs.update({f"non_rir_{i}": path for i, path in enumerate(a.non_rir)})
        report["input_sha256"] = {key: hashlib.sha256(path.read_bytes()).hexdigest()
                                  for key, path in sorted(inputs.items())}
        outputs = (a.json_out, a.md_out)
        if (len({path.resolve() for path in outputs}) != 2
                or any(path.exists() or path.is_symlink() for path in outputs)):
            raise ValueError("output paths must be distinct new files")
        for path, data in zip(outputs, (render_json(report), render_markdown(report))):
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(data)
        return 0
    except (ValueError, OSError, KeyError, TypeError, csv.Error) as exc:
        p.exit(2, f"invalid diagnostic input: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
