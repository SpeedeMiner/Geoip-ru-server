#!/usr/bin/env python3
"""Gate required source availability, size and interval-level semantic drift."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
from v41_diagnostic_sources import ADVISORY_DAT

ADVISORY = frozenset(ADVISORY_DAT)


class SourceHealthError(ValueError):
    """Typed, bounded failure; never serialize raw input records."""

    def __init__(self, code, source, message):
        super().__init__(message)
        self.code = code
        self.source = source

    def report(self):
        return {"contract": "F-043-v2", "publication_allowed": False, "semantic_status": "FAIL", "needs_review": True,
                "reason_code": self.code, "source": self.source, "required": True}

REQUIRED = frozenset({
    "davoyan-geoip.dat", "grimbird-geoip.dat",
    "hydra-geoip.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
    "loyalsoldier-by.dat", "loyalsoldier-private.dat", "loyalsoldier-ru.dat",
    "escapingworm-operator-cidr.txt", "w1zardz-ru-ipv4.txt", "kyoresuas-ru-standard-ipv4.txt",
    "kyoresuas-ru-standard-ipv6.txt", "kyoresuas-services.json", "telegram-official-cidrs.txt",
    "delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
    "delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
    "iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz", "antifilter-ip.lst", "antifilter-subnet.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
})


def required_sources(mode):
    from v42_sources import RETIRED
    return REQUIRED - RETIRED if mode == "v42" else REQUIRED


def advisory_sources(mode):
    from v42_sources import RETIRED
    return ADVISORY - RETIRED if mode == "v42" else ADVISORY


def read_provenance(path, required=REQUIRED):
    found = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != ["SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"]:
            raise ValueError("unexpected input provenance schema")
        for row in reader:
            name = row.get("LOCAL_FILE")
            if name not in required | ADVISORY:
                continue
            if name in ADVISORY and name not in required:
                if (None not in row and row["STATUS"] == "downloaded"
                        and re.fullmatch(r"[0-9a-f]{64}", row["SHA256"] or "")
                        and (row["BYTES"] or "").isdigit() and int(row["BYTES"]) > 0):
                    found[name] = int(row["BYTES"])
                continue
            if (None in row or name in found or row["STATUS"] != "downloaded"
                    or not re.fullmatch(r"[0-9a-f]{64}", row["SHA256"])
                    or not row["BYTES"].isdigit() or int(row["BYTES"]) <= 0):
                raise SourceHealthError("MANDATORY_PROVENANCE_INVALID", name,
                                        f"invalid or duplicate required provenance: {name}")
            found[name] = int(row["BYTES"])
    if not required <= set(found):
        raise SourceHealthError("MANDATORY_SOURCE_MISSING", ",".join(sorted(required - set(found))),
                                f"missing required provenance: {sorted(required - set(found))}")
    return found


# Snapshot #458 retains the last known full-profile evidence for the six
# sources removed by v42. Never use it for still-active sources.
ROLLBACK_REFERENCE = Path(__file__).resolve().parent.parent / "data/v42-legacy-source-health-458.tsv"
ROLLBACK_SHA256 = "a91953f10b9ba4153ce626d020c5539393ecbfd1b206181fcd12c084efdbba31"


def read_previous(path, required, previous_manifest=None):
    retired = REQUIRED - required_sources("v42")
    if required != REQUIRED or previous_manifest is None:
        return read_provenance(path, required)
    prior = json.loads(previous_manifest.read_text(encoding="utf-8"))
    if prior.get("input_provenance_sha256") != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError("previous provenance does not match previous manifest")
    if prior.get("pipeline_contract") != "v42-normalized-v1" or "base_v37_sha256" in prior:
        return read_provenance(path, required)
    with path.open(encoding="utf-8", newline="") as stream:
        names = {row.get("LOCAL_FILE") for row in csv.DictReader(stream, delimiter="\t")}
    if names & retired:
        # A full-profile v42 predecessor still has its own baseline; partial
        # evidence is an error, not a reason to fall back.
        return read_provenance(path, required)
    current = read_provenance(path, required - retired)
    if hashlib.sha256(ROLLBACK_REFERENCE.read_bytes()).hexdigest() != ROLLBACK_SHA256:
        raise ValueError("pinned rollback provenance checksum mismatch")
    pinned = read_provenance(ROLLBACK_REFERENCE, retired)
    current.update({name: pinned[name] for name in retired})
    print("::notice::Legacy source health: restored six retired-source baselines from snapshot #458")
    return current


def compare(previous, current, required=REQUIRED, *, advisory=ADVISORY):
    rows = [{"file": name, "previous_bytes": previous[name], "current_bytes": current[name],
             "required": True, "needs_review": current[name] * 2 < previous[name]} for name in sorted(required)]
    # Availability policy takes precedence over diagnostic/routing role.
    for name in sorted(advisory - required):
        before, after = previous.get(name, 0), current.get(name, 0)
        rows.append({"file": name, "previous_bytes": before, "current_bytes": after,
                     "required": False, "needs_review": not after or after * 2 < before})
    return rows


def enforce(rows, report_only=False):
    for row in rows:
        if not row.get("required", True) and row["needs_review"]:
            print(f"::warning::Advisory source missing or below 50%: {row['file']}", flush=True)
    if any(row.get("required", True) and row["needs_review"] for row in rows) and not report_only:
        raise SourceHealthError("MANDATORY_SIZE_LOSS", "provenance",
                                "required source size fell below 50% of previous release; repair or explicitly revise the source guard")



def selected_origin_records(path):
    """Retain ASN labels rather than silently reducing origin evidence to CIDRs."""
    import ipaddress

    result = {}
    with path.open(encoding="utf-8") as stream:
        for raw in stream:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            prefix, sep, labels = line.partition("#")
            if not sep or not re.fullmatch(r"AS[1-9][0-9]*(?:,AS[1-9][0-9]*)*", labels.strip()):
                raise SourceHealthError("INVALID_ORIGIN_LABEL", "selected-origins", "invalid origin record")
            net = ipaddress.ip_network(prefix.strip(), strict=True)
            values = [int(label[2:]) for label in labels.strip().split(",")]
            if net in result or len(set(values)) != len(values):
                raise SourceHealthError("DUPLICATE_RECORD", "selected-origins", "duplicate origin record")
            if any(asn > 4294967295 for asn in values):
                raise SourceHealthError("INVALID_ORIGIN_LABEL", "selected-origins", "invalid ASN range")
            result[net] = frozenset(values)
    if not result:
        raise SourceHealthError("EMPTY_SOURCE", "selected-origins", "empty selected origin inventory")
    return result


def interval_delta_digest(added, removed):
    """Canonical SHA-256 of sorted disjoint added and removed interval sets."""
    digest = hashlib.sha256()
    digest.update(b"A\n")
    for start, end in added:
        digest.update(f"{start:032x}-{end:032x}\n".encode("ascii"))
    digest.update(b"R\n")
    for start, end in removed:
        digest.update(f"{start:032x}-{end:032x}\n".encode("ascii"))
    return digest.hexdigest()


def is_rir_non_allocation_pool(name):
    return name.startswith("delegated-") and name.endswith((":available", ":reserved"))


def extract_regional_asn_ranges(rir_records):
    """Extract sorted merged (first, last) ASN ranges for RU/BY/KZ allocations."""
    ranges = []
    for records in rir_records.values():
        for country, first, count, status in records:
            if country in {"RU", "BY", "KZ"} and status in {"allocated", "assigned", "legacy"} and count > 0:
                ranges.append((first, first + count - 1))
    if not ranges:
        return []
    ranges.sort()
    merged = [ranges[0]]
    for first, last in ranges[1:]:
        prev_first, prev_last = merged[-1]
        if first <= prev_last + 1:
            merged[-1] = (prev_first, max(prev_last, last))
        else:
            merged.append((first, last))
    return merged


def asn_in_ranges(asn, ranges):
    from bisect import bisect_right

    if not ranges:
        return False
    pos = bisect_right(ranges, (asn, 1 << 64)) - 1
    return pos >= 0 and ranges[pos][0] <= asn <= ranges[pos][1]


def load_curated_admissible_asns(data_dir=None):
    """Load curated corporate and verified-service-overlay ASNs from repo data."""
    root = Path(data_dir) if data_dir is not None else Path(__file__).resolve().parent.parent / "data"
    asns = set()
    for filename in ("geoip_RU_company_asns.tsv", "v42-verified-service-overlay.tsv"):
        path = root / filename
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split("\t", 1)[0].strip()
            if token.upper() == "ASN":
                continue
            digits = token[2:] if token.upper().startswith("AS") else token
            if re.fullmatch(r"[1-9][0-9]*", digits):
                value = int(digits)
                if 0 < value <= 4294967295:
                    asns.add(value)
    return frozenset(asns)


def compare_selected_origins(previous, candidate, *, regional_asn_ranges=None, company_asns=None,
                             global_guard_asns=None, fallback_admission_iv=None):
    """Evaluate origin ASN replacements against confirmed admission basis.

    MOAS additions or removals retaining a common origin are reported, not blocked.
    When admissibility context (RIR regional ASNs / curated ASNs) is supplied,
    origin ASN replacement that preserves a confirmed admissible basis is reported
    as a non-blocking warning; replacement losing admission basis blocks.
    Without admissibility context, replacement fails closed.
    """
    from build_v41_overlay import intervals, subtract

    has_context = regional_asn_ranges is not None or company_asns is not None
    guard = global_guard_asns or frozenset()
    curated = company_asns or frozenset()
    ranges = regional_asn_ranges or ()

    def asn_admissible(asn):
        return asn not in guard and (asn in curated or asn_in_ranges(asn, ranges))

    rows = []
    for family in (4, 6):
        common = {net for net in previous.keys() & candidate.keys() if net.version == family}
        changed = sum(previous[net] != candidate[net] for net in common)
        replaced_nets = {net for net in common if not (previous[net] & candidate[net])}
        replaced = len(replaced_nets)
        if not has_context:
            reasons = ["ORIGIN_LABEL_REPLACED"] if replaced else []
            affected_iv = intervals(replaced_nets, family) if replaced else []
            rows.append({
                "source": "selected-origin-labels", "family": family,
                "common_records": len(common), "changed_records": changed,
                "replaced_records": replaced,
                "affected_intervals_digest": interval_delta_digest(affected_iv, []),
                "reasons": reasons, "needs_review": bool(reasons),
            })
            continue

        unconfirmed_nets = set()
        for net in replaced_nets:
            new_asns = candidate[net]
            if any(asn in guard for asn in new_asns):
                has_origin_basis = False
            else:
                has_origin_basis = any(asn_admissible(asn) for asn in new_asns)
            if has_origin_basis:
                continue
            if fallback_admission_iv is not None and not subtract(intervals({net}, family), fallback_admission_iv[family]):
                continue
            unconfirmed_nets.add(net)

        admissible_replaced = replaced - len(unconfirmed_nets)
        if unconfirmed_nets:
            reasons = ["ORIGIN_ADMISSION_LOST"]
            blocking = list(reasons)
            warnings = [{"reason_code": "ORIGIN_LABEL_REPLACED", "records": admissible_replaced}] if admissible_replaced else []
            affected_iv = intervals(unconfirmed_nets, family)
        elif replaced:
            reasons = ["ORIGIN_LABEL_REPLACED"]
            blocking = []
            warnings = [{"reason_code": "ORIGIN_LABEL_REPLACED", "records": replaced}]
            affected_iv = []
        else:
            reasons, blocking, warnings, affected_iv = [], [], [], []
        row = {
            "source": "selected-origin-labels", "family": family,
            "common_records": len(common), "changed_records": changed,
            "replaced_records": replaced,
            "admissible_replaced_records": admissible_replaced,
            "unconfirmed_replaced_records": len(unconfirmed_nets),
            "affected_intervals_digest": interval_delta_digest(affected_iv, []),
            "reasons": reasons, "needs_review": bool(blocking),
        }
        if warnings or replaced:
            row["blocking_reasons"] = blocking
            row["warnings"] = warnings
        rows.append(row)
    return rows


def source_inventory(origins, rir, telegram, manifest):
    """Parse materialized decision inputs and the mandatory Telegram exclusion."""
    from validate_v41_priority_loss import read_regions
    from validate_v41_telegram import read_telegram_feed

    bindings = (
        (origins, manifest["regional_origin_prefixes"]["selected_origin_input_sha256"]),
        (rir, manifest["input_sha256"]["regional_rir_inventory"]),
        (telegram, manifest["telegram_official"]["input_sha256"]),
    )
    for path, expected in bindings:
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"semantic source not bound to manifest: {path.name}")
    result = {"RIR:" + country: nets for country, nets in read_regions(rir).items()}
    selected = set(selected_origin_records(origins))
    result["selected-origins"] = selected
    result["Telegram"] = read_telegram_feed(telegram)
    for name, nets in result.items():
        if not nets:
            raise SourceHealthError("EMPTY_SOURCE", name, f"empty semantic source: {name}")
        if any(n.prefixlen < (8 if n.version == 4 else 16) for n in nets):
            raise SourceHealthError("OVERBROAD_PREFIX", name, f"overbroad semantic source: {name}")
    return result


def upstream_inventory(root, provenance):
    """Decode the mandatory PRIVATE and IPv4 service source, not just their byte lengths."""
    from build_v41_overlay import parse_cidr_file, parse_geoip_dat

    names = {"loyalsoldier-private.dat", "w1zardz-ru-ipv4.txt"}
    rows = {}
    with provenance.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            name = row["LOCAL_FILE"]
            if name not in names:
                continue
            raw = (root / name).read_bytes()
            if (name in rows or row["STATUS"] != "downloaded"
                    or int(row["BYTES"]) != len(raw)
                    or hashlib.sha256(raw).hexdigest() != row["SHA256"]):
                raise ValueError(f"unbound mandatory semantic input: {name}")
            rows[name] = raw
    if rows.keys() != names:
        raise ValueError("missing mandatory raw semantic inputs")
    private = parse_geoip_dat(root / "loyalsoldier-private.dat")["PRIVATE"]
    service, stats = parse_cidr_file(root / "w1zardz-ru-ipv4.txt", allow_hosts=True)
    if stats["invalid_rows"] or any(net.version != 4 for net in service):
        raise SourceHealthError("INVALID_RECORD_OR_AF", "W1ZARDZ:IPv4", "invalid or non-IPv4 W1ZARDZ source")
    if stats["valid_rows"] != len(service):
        raise SourceHealthError("DUPLICATE_RECORD", "W1ZARDZ:IPv4", "duplicate W1ZARDZ source record")
    if any(net.prefixlen < 8 for net in service):
        raise SourceHealthError("OVERBROAD_PREFIX", "W1ZARDZ:IPv4", "overbroad W1ZARDZ source")
    if {net.version for net in private} != {4, 6}:
        raise ValueError("PRIVATE source must contain both address families")
    return {"Loyalsoldier:PRIVATE": private, "W1ZARDZ:IPv4": service}


def compare_semantics(previous, candidate, *, protected=frozenset({"Telegram", "Loyalsoldier:PRIVATE"})):
    """Compare exact union intervals, not serialized bytes or summed CIDRs."""
    from build_v41_overlay import intervals, interval_size, subtract

    if not previous or previous.keys() != candidate.keys():
        raise ValueError("semantic source inventory mismatch")
    rows = []
    for name in sorted(previous):
        if not previous[name] or not candidate[name] or any(
                net.prefixlen == 0 for net in previous[name] | candidate[name]):
            raise ValueError(f"empty or overbroad semantic source: {name}")
        for family in (4, 6):
            before = intervals(previous[name], family)
            after = intervals(candidate[name], family)
            old_count, new_count = interval_size(before), interval_size(after)
            added_iv = subtract(after, before)
            removed_iv = subtract(before, after)
            added = interval_size(added_iv)
            removed = interval_size(removed_iv)
            old_records = sum(net.version == family for net in previous[name])
            new_records = sum(net.version == family for net in candidate[name])
            rows.append(semantic_row(name, family, {
                "previous_addresses": str(old_count), "current_addresses": str(new_count),
                "added": str(added), "removed": str(removed),
                "affected_intervals_digest": interval_delta_digest(added_iv, removed_iv),
                "previous_records": old_records, "current_records": new_records,
            }, protected))
    return rows


RIR_POOL_NON_BLOCKING_REASONS = frozenset({
    "EXCESSIVE_EXPANSION",
    "EXCESSIVE_LOSS",
    "RECORD_COUNT_COLLAPSE",
    "ADDRESS_FAMILY_CHANGED",
})


def semantic_row(name, family, delta, protected):
    old_count, new_count, added, removed = (
        int(delta[key]) for key in ("previous_addresses", "current_addresses", "added", "removed"))
    reasons = []
    if (added or removed) and delta["current_records"] * 2 < delta["previous_records"]:
        reasons.append("RECORD_COUNT_COLLAPSE")
    if bool(old_count) != bool(new_count):
        reasons.append("ADDRESS_FAMILY_CHANGED")
    if added * 2 > old_count:
        reasons.append("EXCESSIVE_EXPANSION")
    if removed * 10 > old_count:
        reasons.append("EXCESSIVE_LOSS")
    if name in protected and removed:
        reasons.append("PROTECTED_SEGMENT_LOST")
    if is_rir_non_allocation_pool(name):
        blocking = [r for r in reasons if r not in RIR_POOL_NON_BLOCKING_REASONS]
        warnings = [{"reason_code": r} for r in reasons if r not in blocking]
        row = {"source": name, "family": family, **delta, "reasons": reasons, "needs_review": bool(blocking)}
        if warnings:
            row["blocking_reasons"] = blocking
            row["warnings"] = warnings
        return row
    return {"source": name, "family": family, **delta, "reasons": reasons, "needs_review": bool(reasons)}



def enforce_semantics(rows, report_only=False):
    if any(row["needs_review"] for row in rows) and not report_only:
        raise SourceHealthError("MANDATORY_SEMANTIC_DRIFT", "comparison",
                                "mandatory source semantic drift requires review; publication blocked")



# v42 mandatory raw source classes; routing advisory roles do not relax availability.
RAW_DAT = {
    "hydra-geoip.dat": {"DIRECT", "WHITELIST", "PRIVATE"},
    "loyalsoldier-ru.dat": {"RU"},
    "loyalsoldier-by.dat": {"BY"},
    "loyalsoldier-private.dat": {"PRIVATE"},
    "v2fly-geoip.dat": {"RU", "BY", "KZ"},
}
RAW_RIR = {
    "delegated-afrinic-latest": "afrinic",
    "delegated-apnic-latest": "apnic",
    "delegated-arin-extended-latest": "arin",
    "delegated-lacnic-latest": "lacnic",
    "delegated-ripencc-latest": "ripencc",
}
RAW_BLOCK = frozenset({
    "antifilter-ip.lst", "antifilter-subnet.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
})


def bound_inputs(provenance, paths):
    read_provenance(provenance, frozenset(paths))
    found = set()
    with provenance.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            name = row["LOCAL_FILE"]
            if name not in paths:
                continue
            path = paths[name]
            with path.open("rb") as data:
                digest = hashlib.file_digest(data, "sha256").hexdigest()
            if path.stat().st_size != int(row["BYTES"]) or digest != row["SHA256"]:
                raise SourceHealthError("INPUT_BINDING_MISMATCH", name, "input does not match provenance")
            found.add(name)
    if found != paths.keys():
        raise SourceHealthError("MANDATORY_SOURCE_MISSING", "raw corpus", "missing mandatory raw source")


def strict_dat_inventory(path, expected):
    from build_v41_overlay import parse_geoip_dat, protobuf_fields

    categories = parse_geoip_dat(path)
    if not expected <= categories.keys() or any(not nets for nets in categories.values()):
        raise ValueError("missing or empty DAT category")
    for number, wire, entry in protobuf_fields(path.read_bytes()):
        if (number, wire) != (1, 2):
            raise ValueError("unexpected DAT root field")
        fields = list(protobuf_fields(entry))
        category = next(value.decode("ascii").upper() for n, w, value in fields if (n, w) == (1, 2))
        if sum((n, w) == (2, 2) for n, w, _ in fields) != len(categories[category]):
            raise ValueError("duplicate DAT network record")
    for category in expected - {"PRIVATE"}:
        if any(n.prefixlen < (8 if n.version == 4 else 24) for n in categories[category]):
            raise ValueError("overbroad decision DAT prefix")
    if any(n.prefixlen == 0 for nets in categories.values() for n in nets):
        raise ValueError("default DAT route")
    if path.name == "loyalsoldier-private.dat" and {n.version for n in categories["PRIVATE"]} != {4, 6}:
        raise ValueError("PRIVATE address family mismatch")
    return {f"{path.name}:{category}": nets for category, nets in categories.items()}


def strict_block_inventory(path):
    from prepare_blocked_sources_v41 import parse_line

    nets = set()
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        net = parse_line(line)
        if net is None or net.prefixlen < (8 if net.version == 4 else 16) or net in nets:
            raise ValueError("invalid, broad or duplicate block record")
        nets.add(net)
    if not nets:
        raise ValueError("empty block source")
    if path.name != "geoip_RU_v38_approved_blocked_baseline.txt" and any(n.version != 4 for n in nets):
        raise ValueError("block source address family mismatch")
    return nets


def strict_iana_inventory(path, family):
    import ipaddress

    header = ["Address Block", "Name", "RFC", "Allocation Date", "Termination Date", "Source",
              "Destination", "Forwardable", "Globally Reachable", "Reserved-by-Protocol"]
    groups, seen = {}, set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != header:
            raise ValueError("invalid IANA CSV schema")
        for row in reader:
            if None in row or any(v is None for v in row.values()) or not row["Name"] or not row["RFC"]:
                raise ValueError("invalid IANA record")
            flag = re.sub(r"\s*\[\d+\]", "", row["Globally Reachable"]).strip()
            if flag not in {"True", "False", "N/A", ""} or (not flag and not row["Termination Date"]):
                raise ValueError("invalid IANA reachability flag")
            for token in row["Address Block"].split(","):
                net = ipaddress.ip_network(re.sub(r"\s*\[\d+\]", "", token).strip(), strict=True)
                if net.version != family or net.prefixlen == 0 or net in seen:
                    raise ValueError("invalid IANA family, default or duplicate record")
                seen.add(net)
                groups.setdefault(f"{path.name}:{flag or 'terminated'}", set()).add(net)
    if not seen or not {f"{path.name}:True", f"{path.name}:False"} <= groups.keys():
        raise ValueError("empty or incomplete IANA guard")
    return groups


def strict_rir_inventory(path, registry):
    import ipaddress
    from collections import Counter
    from build_rir_rukzby_prefixes import snapshot_header

    lines = path.read_text(encoding="utf-8-sig").splitlines()
    header = snapshot_header(lines, registry)
    totals, summaries = Counter(), {}
    seen, asns, groups = set(), set(), {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [v.strip() for v in line.split("|")]
        if fields == header:
            continue
        if fields[0] != registry:
            raise ValueError("wrong RIR registry")
        if len(fields) == 6 and fields[5].lower() == "summary":
            if fields[2] in summaries:
                raise ValueError("duplicate RIR summary")
            summaries[fields[2]] = int(fields[4])
            continue
        if len(fields) < 7:
            raise ValueError("malformed RIR row")
        _, country, kind, start, value, _, status = fields[:7]
        if kind not in {"asn", "ipv4", "ipv6"} or status not in {
                "allocated", "assigned", "legacy", "reserved", "available"}:
            raise ValueError("unknown RIR record class")
        key = (country, kind, start, value, status)
        if key in seen:
            raise ValueError("duplicate RIR record")
        seen.add(key)
        totals[kind] += 1
        if kind == "asn":
            first, count = int(start), int(value)
            if first < 0 or count <= 0 or first + count > 2**32:
                raise ValueError("invalid RIR ASN range")
            asns.add((country, first, count, status))
            continue
        if kind == "ipv4":
            first, count = ipaddress.IPv4Address(start), int(value)
            if count <= 0 or int(first) + count > 2**32:
                raise ValueError("invalid RIR IPv4 range")
            nets = list(ipaddress.summarize_address_range(first, ipaddress.IPv4Address(int(first) + count - 1)))
        else:
            nets = [ipaddress.IPv6Network(f"{start}/{value}", strict=True)]
        if any(n.prefixlen == 0 or (status in {"allocated", "assigned", "legacy"}
                                  and n.prefixlen < (8 if n.version == 4 else 16)) for n in nets):
            raise ValueError("overbroad RIR allocation")
        groups.setdefault(f"{path.name}:{status}", set()).update(nets)
        groups.setdefault(f"{path.name}:all", set()).update(nets)
    if (set(summaries) != {"asn", "ipv4", "ipv6"} or totals != summaries
            or sum(totals.values()) != int(header[3]) or not all(totals.values()) or not asns):
        raise ValueError("incomplete RIR inventory")
    return groups, asns


def strict_ipverse_inventory(path, **validation_options):
    import ipaddress
    from verify_v41_ipverse_archive import validate_ipverse

    validate_ipverse(path, **validation_options)
    nets, assignments = set(), set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith("/aggregated.json"):
                continue
            obj = json.load(archive.extractfile(member))
            for family in (4, 6):
                seen = set()
                for value in obj["prefixes"][f"ipv{family}"]:
                    net = ipaddress.ip_network(value, strict=True)
                    if net.version != family or net.prefixlen == 0 or net in seen:
                        raise ValueError("invalid IPverse family, default or duplicate record")
                    seen.add(net)
                    assignments.add((obj["asn"], net))
                nets.update(seen)
    if {n.version for n in nets} != {4, 6}:
        raise ValueError("incomplete IPverse address families")
    return nets, assignments


def full_raw_inventory(upstream, registry, block, ipverse, provenance, *, bulk=None):
    """Parse all active availability-mandatory sources; report aggregates only."""
    paths = {name: upstream / name for name in (*RAW_DAT, "v2fly-geoip.dat.sha256sum",
                                                 "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt")}
    paths.update({name: registry / name for name in (*RAW_RIR, "iana-ipv4-special-registry.csv",
                                                    "iana-ipv6-special-registry.csv")})
    paths.update({name: block / name for name in RAW_BLOCK})
    paths["as-ip-blocks.tar.gz"] = ipverse
    if set(paths) != required_sources("v42"):
        raise SourceHealthError("MANDATORY_INVENTORY_INCOMPLETE", "raw corpus", "raw source coverage mismatch")
    bound_inputs(provenance, paths)
    nets, records = {}, {}
    for name, path in sorted(paths.items()):
        try:
            if name in RAW_DAT:
                if bulk is None:
                    nets.update(strict_dat_inventory(path, RAW_DAT[name]))
                else:
                    bulk["dat"].append({"name": name, "path": str(path), "expected": sorted(RAW_DAT[name])})
            elif name in RAW_RIR:
                if bulk is None:
                    groups, records[name] = strict_rir_inventory(path, RAW_RIR[name])
                    nets.update(groups)
                else:
                    bulk["rir"].append({"name": name, "path": str(path), "registry": RAW_RIR[name]})
            elif name in RAW_BLOCK:
                if name == IP:
                    nets[name] = host_inventory(path)
                elif bulk is None:
                    nets[name] = strict_block_inventory(path)
                else:
                    bulk["block"].append({"name": name, "path": str(path)})
            elif name.startswith("iana-"):
                nets.update(strict_iana_inventory(path, 4 if "ipv4" in name else 6))
            elif name == "as-ip-blocks.tar.gz":
                if bulk is None:
                    nets[name], records[name] = strict_ipverse_inventory(path)
                else:
                    bulk["ipverse"] = str(path)
            elif name == "telegram-official-cidrs.txt":
                from validate_v41_telegram import read_telegram_feed
                nets[name] = read_telegram_feed(path)
            elif name == "w1zardz-ru-ipv4.txt":
                from build_v41_overlay import parse_cidr_file
                values, stats = parse_cidr_file(path)
                if (stats["invalid_rows"] or stats["valid_rows"] != len(values) or
                        any(n.version != 4 or n.prefixlen < 8 for n in values)):
                    raise ValueError("invalid W1ZARDZ records")
                nets[name] = values
            elif name == "v2fly-geoip.dat.sha256sum":
                raw = path.read_text(encoding="ascii").strip()
                match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?geoip\.dat", raw)
                if not match or match[1].lower() != hashlib.sha256(paths["v2fly-geoip.dat"].read_bytes()).hexdigest():
                    raise ValueError("V2Fly checksum mismatch")
        except (OSError, ValueError, KeyError, TypeError, EOFError, OverflowError, tarfile.TarError) as exc:
            raise SourceHealthError("MANDATORY_RAW_SEMANTIC_INVALID", name, "invalid raw source semantics") from exc
    return nets, records


def read_source_sentinels(path, policy):
    """Use existing reviewed fixtures, bound to the current policy manifest."""
    import ipaddress

    if hashlib.sha256(path.read_bytes()).hexdigest() != policy["input_sha256"]["routing_fixtures"]:
        raise SourceHealthError("INPUT_BINDING_MISMATCH", "routing-fixtures", "unbound routing fixtures")
    result = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if not {"address", "expected"} <= set(reader.fieldnames or []):
            raise ValueError("invalid source sentinel schema")
        for row in reader:
            address = ipaddress.ip_address(row["address"])
            role = row["expected"]
            if role not in {"DIRECT", "PROXY", "PRIVATE"} or (address in result and result[address] != role):
                raise ValueError("invalid source sentinel role")
            result[address] = role
    if set(result.values()) != {"DIRECT", "PROXY", "PRIVATE"}:
        raise ValueError("incomplete source sentinel roles")
    return result


def sentinel_roles(name):
    """Only compare controls relevant to a source's existing semantic role."""
    if name in {"Telegram", "telegram-official-cidrs.txt"}:
        return {"PROXY"}
    if name in {"Loyalsoldier:PRIVATE", "loyalsoldier-private.dat:PRIVATE", "hydra-geoip.dat:PRIVATE"}:
        return {"PRIVATE"}
    if name.startswith("iana-"):
        return {"PRIVATE", "PROXY"} if name.endswith(":False") else {"DIRECT", "PROXY"}
    if name in RAW_BLOCK:
        return {"PROXY"}
    if name == "as-ip-blocks.tar.gz":
        return {"DIRECT", "PROXY"}
    if (name == "selected-origins" or name.startswith("RIR:") or name.startswith("delegated-")
            or name in {"W1ZARDZ:IPv4", "w1zardz-ru-ipv4.txt", "hydra-geoip.dat:DIRECT",
                        "hydra-geoip.dat:WHITELIST", "loyalsoldier-ru.dat:RU", "loyalsoldier-by.dat:BY",
                        "v2fly-geoip.dat:RU", "v2fly-geoip.dat:BY", "v2fly-geoip.dat:KZ"}):
        return {"DIRECT"}
    return set()


def compare_sentinels(previous, candidate, sentinels):
    """Review loss of a role-matched control previously covered by this source.

    A source is not required to contain controls it never covered. No fixture
    adds any route or confers trust on an advisory source.
    """
    from bisect import bisect_right
    from build_v41_overlay import intervals

    def covered(index, address):
        value = int(address)
        pos = bisect_right(index, (value, 1 << address.max_prefixlen)) - 1
        return pos >= 0 and index[pos][0] <= value <= index[pos][1]

    rows = []
    for name in sorted(previous):
        roles = sentinel_roles(name)
        if not roles:
            continue
        for family in (4, 6):
            controls = [addr for addr, role in sentinels.items() if role in roles and addr.version == family]
            if not controls:
                continue
            old, new = intervals(previous[name], family), intervals(candidate[name], family)
            baseline = [addr for addr in controls if covered(old, addr)]
            lost = sum(not covered(new, addr) for addr in baseline)
            reasons = ["PROTECTED_SENTINEL_LOST"] if lost else []
            rows.append({"source": name, "family": family, "check": "sentinels",
                         "previous_controls": len(baseline), "lost_controls": lost,
                         "reasons": reasons, "needs_review": bool(reasons)})
    return rows


def compare_raw_inventories(previous, candidate, *, sentinels=None):
    old, old_records = previous
    new, new_records = candidate
    protected = {name for name in old if protected_raw_source(name)}
    rows = compare_semantics(old, new, protected=protected)
    for row in rows:
        name, family = row["source"], row["family"]
        add_raw_reasons(row, any(n.version == family and n.prefixlen < (8 if family == 4 else 16)
                                 for n in new[name] - old[name]))
    if sentinels is not None:
        rows.extend(compare_sentinels(old, new, sentinels))
    rows.extend(compare_record_inventories(old_records, new_records))
    return rows


def protected_raw_source(name):
    return name.startswith(("iana-", "geoip_RU_v38_")) or name in {
        "loyalsoldier-private.dat:PRIVATE", "telegram-official-cidrs.txt"}


def add_raw_reasons(row, has_new_broad):
    if has_new_broad and not is_rir_non_allocation_pool(row["source"]):
        row["reasons"].append("NEW_OVERBROAD_PREFIX")
    if row["source"].startswith("geoip_RU_v38_") and int(row["added"]):
        row["reasons"].append("PINNED_SEGMENT_CHANGED")
    if is_rir_non_allocation_pool(row["source"]):
        blocking = [r for r in row["reasons"] if r not in RIR_POOL_NON_BLOCKING_REASONS]
        if blocking or "blocking_reasons" in row:
            row["blocking_reasons"] = blocking
        row["needs_review"] = bool(blocking)
    else:
        row["needs_review"] = bool(row["reasons"])


def record_row(name, previous, current, added, removed):
    reasons = ["RECORD_ASSIGNMENT_DRIFT"] if not current or added * 2 > previous or removed * 10 > previous else []
    return {"source": name, "family": "record", "previous_records": previous,
            "current_records": current, "added_records": added, "removed_records": removed,
            "reasons": reasons, "needs_review": bool(reasons)}


def compare_record_inventories(previous, candidate):
    if previous.keys() != candidate.keys():
        raise SourceHealthError("MANDATORY_INVENTORY_INCOMPLETE", "record corpus", "record inventory mismatch")
    rows = []
    for name in sorted(previous):
        before, after = previous[name], candidate[name]
        rows.append(record_row(name, len(before), len(after), len(after - before), len(before - after)))
    return rows


def bound_ris_inputs(bundle, policy, root):
    from v41_riswhois import verify_bundle

    guard = policy["global_infrastructure_guard"]
    with bundle.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != guard["ris_inputs_sha256"]:
            raise ValueError("RIS archive is not bound to policy")
    meta = verify_bundle(bundle, root)
    if meta["sources"] != guard["ris_sources"]:
        raise ValueError("RIS source metadata differs from policy")
    return meta["sources"]


def ris_inventory(bundle, policy, *, minimum_rows=None):
    """Verify and parse available RIS evidence without changing optional RIS policy."""
    from v41_ipv6_evidence import MIN_RIS_PREFIXLEN
    from v41_riswhois import MIN_PEERS, parse_dump

    try:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "ris"
            sources = bound_ris_inputs(bundle, policy, root)
            result = {}
            for family in (4, 6):
                row = sources[str(family)]
                if row["status"] == "unknown":
                    result[family] = None
                    continue
                routes, counts = parse_dump(root / f"riswhoisdump.IPv{family}.gz", family, minimum_rows)
                if counts != row["counts"]:
                    raise ValueError("RIS parsed counts differ from manifest")
                minimum = 8 if family == 4 else MIN_RIS_PREFIXLEN
                groups = {"strong": set(), "weak": set(), "broad": set(), "broad_origins": {}}
                for net, origins in routes.items():
                    if net.prefixlen < minimum:
                        groups["broad"].add(net)
                        groups["broad_origins"][net] = origins
                        continue
                    if any(peers >= MIN_PEERS for peers in origins.values()):
                        groups["strong"].add(net)
                    if any(0 < peers < MIN_PEERS for peers in origins.values()):
                        groups["weak"].add(net)
                if not groups["strong"]:
                    raise ValueError("available RIS has no strong observations")
                result[family] = groups
                del routes
            return result
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError) as exc:
        raise SourceHealthError("RIS_SEMANTIC_INVALID", "RIS", "invalid available RIS evidence") from exc


def load_global_guard_asns(path):
    """Read the canonical Global Guard TSV, failing closed on invalid evidence."""
    if path is None:
        return None
    try:
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t", strict=True)
            required = {"ASN", "PROVIDER", "POLICY", "EVIDENCE_URL", "IPVERSE_OWNER", "IPVERSE_EVIDENCE"}
            if (not reader.fieldnames or set(reader.fieldnames) != required
                    or len(reader.fieldnames) != len(required)):
                return None
            seen, active = set(), set()
            for row in reader:
                if None in row or any(not value or not value.strip() for value in row.values()):
                    return None
                asn_text = row["ASN"].removeprefix("AS")
                if not re.fullmatch(r"[0-9]+", asn_text):
                    return None
                asn = int(asn_text)
                policy = row["POLICY"]
                if (not 0 < asn <= 4294967295 or asn in seen
                        or policy not in {"SHADOW_ONLY", "DENY_GEOIP_ONLY"}):
                    return None
                seen.add(asn)
                if policy == "DENY_GEOIP_ONLY":
                    active.add(asn)
            return frozenset(active) if active else None
    except (OSError, ValueError, csv.Error):
        return None


def ipv6_broad_diagnostics(old, new, previous_assignments, candidate_assignments, global_guard_asns):
    """Prove policy-inert broad observations, not merely broad prefix lengths.

    IPv6 coverage and service evidence exclude these prefixes. The global
    guard still consumes raw RIS: weak rows cannot add providers/conflicts,
    but an exact weak ipverse match can suppress an otherwise valid conflict.
    Only bound ipverse assignments from BOTH generations and a valid, nonempty
    active Global Guard registry can prove the required absence.
    """
    from v41_riswhois import MIN_PEERS

    before, after = old["broad"], new["broad"]
    old_origins, new_origins = old.get("broad_origins", {}), new.get("broad_origins", {})
    complete = old_origins.keys() == before and new_origins.keys() == after
    reasons, blocking, warnings = [], [], []
    if not complete:
        blocking.append("RIS_BROAD_EVIDENCE_INCOMPLETE")
    if any(old_origins.get(net) != new_origins.get(net) for net in before & after):
        blocking.append("RIS_BROAD_ORIGIN_EVIDENCE_CHANGED")

    def safe(net, origins):
        if (not complete or previous_assignments is None or candidate_assignments is None
                or not global_guard_asns or len(origins[net]) != 1):
            return False
        asn, peers = next(iter(origins[net].items()))
        return (0 < asn <= 4294967295 and 0 < peers < MIN_PEERS
                and asn not in global_guard_asns
                and (asn, net) not in previous_assignments
                and (asn, net) not in candidate_assignments)

    for changed, origins, reason in (
            (after - before, new_origins, "NEW_OVERBROAD_RIS_PREFIX"),
            (before - after, old_origins, "REMOVED_OVERBROAD_RIS_PREFIX")):
        if not changed:
            continue
        reasons.append(reason)
        safe_count = sum(safe(net, origins) for net in changed)
        if safe_count:
            warnings.append({"reason_code": reason, "records": safe_count})
        if safe_count != len(changed):
            blocking.append(reason)
    reasons.extend(reason for reason in blocking if reason not in reasons)
    return reasons, blocking, warnings


def broad_ipverse_assignments(raw_inventory):
    """Keep only possible exact IPv6 broad matches from the validated corpus."""
    from v41_ipv6_evidence import MIN_RIS_PREFIXLEN

    return {pair for pair in raw_inventory[1]["as-ip-blocks.tar.gz"]
            if pair[1].version == 6 and pair[1].prefixlen < MIN_RIS_PREFIXLEN}


def compare_ris_inventory(previous, candidate, *, previous_assignments=None, candidate_assignments=None,
                          global_guard_asns=None):
    """Compare available guard evidence; UNKNOWN never proves route absence."""
    from build_v41_overlay import intervals, interval_size, subtract

    rows = []
    for family in (4, 6):
        old, new = previous[family], candidate[family]
        if old is None or new is None:
            rows.append(ris_unknown(family, old is not None, new is not None))
            continue
        for label in ("strong", "weak", "broad"):
            before, after = intervals(old[label], family), intervals(new[label], family)
            baseline = interval_size(before)
            added_iv = subtract(after, before)
            removed_iv = subtract(before, after)
            added = interval_size(added_iv)
            removed = interval_size(removed_iv)
            diagnostics = None
            if label == "broad" and family == 6:
                diagnostics = ipv6_broad_diagnostics(
                    old, new, previous_assignments, candidate_assignments, global_guard_asns)
            rows.append(ris_row(family, label, {
                "previous_addresses": str(baseline), "added": str(added), "removed": str(removed),
                "affected_intervals_digest": interval_delta_digest(added_iv, removed_iv),
                "previous_records": len(old[label]), "current_records": len(new[label]),
                "new_broad": bool(family == 4 and label == "broad" and new[label] - old[label]),
            }, diagnostics))
    return rows


def ris_unknown(family, previous, current):
    return {"source": "RIS", "family": family, "semantic_status": "UNKNOWN",
            "previous_available": previous, "current_available": current,
            "reasons": ["RIS_EVIDENCE_UNAVAILABLE"], "needs_review": False}


def ris_row(family, label, delta, diagnostics):
    baseline, added, removed = (int(delta[key]) for key in ("previous_addresses", "added", "removed"))
    reasons, warnings = [], []
    if diagnostics is not None:
        reasons, blocking, warnings = diagnostics
    else:
        if label == "broad":
            if delta["new_broad"]:
                reasons.append("NEW_OVERBROAD_RIS_PREFIX")
        else:
            if added * 2 > baseline:
                reasons.append("EXCESSIVE_EXPANSION")
            if removed * 10 > baseline:
                reasons.append("EXCESSIVE_LOSS")
            if (added or removed or not delta["current_records"]) and delta["current_records"] * 2 < delta["previous_records"]:
                reasons.append("RECORD_COUNT_COLLAPSE")
        blocking = reasons
    row = {"source": f"RIS:{label}", "family": family,
           "semantic_status": "FAIL" if blocking else "WARNING" if warnings else "CHECKED",
           **{key: delta[key] for key in ("previous_records", "current_records", "added", "removed")},
           "reasons": reasons, "needs_review": bool(blocking)}
    if "affected_intervals_digest" in delta:
        row["affected_intervals_digest"] = delta["affected_intervals_digest"]
    if diagnostics is not None:
        row.update(blocking_reasons=blocking, warnings=warnings)
    return row


def write_semantic_inputs(path, derived, raw):
    with path.open("w", encoding="ascii") as stream:
        for scope, inventory in (("derived", derived), ("raw", raw)):
            for name, prefixes in inventory.items():
                if not prefixes:
                    raise ValueError("empty semantic source")
                stream.writelines(f"{scope}\t{name}\t{prefix}\n" for prefix in prefixes)


def go_ris_inputs(bundle, policy, root):
    try:
        sources = bound_ris_inputs(bundle, policy, root)
        inputs = []
        for family in (4, 6):
            row = sources[str(family)]
            if row["status"] == "unknown":
                inputs.append(None)
                continue
            counts = row["counts"]
            if set(counts) != {"rows", "excluded", "low_visibility", "as_set"}:
                raise ValueError("invalid RIS count schema")
            inputs.append({"path": str(root / f"riswhoisdump.IPv{family}.gz"),
                           "sha256": row["sha256"], "bytes": row["bytes"], "counts": counts})
        return inputs
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError) as exc:
        raise SourceHealthError("RIS_SEMANTIC_INVALID", "RIS", "invalid available RIS evidence") from exc


def apply_go_metrics(result, records, guard_asns):
    import ipaddress

    data_fields = ("previous_addresses", "current_addresses", "added", "removed",
                   "affected_intervals_digest", "previous_records", "current_records")
    inventories = []
    for key in ("derived", "raw"):
        semantic, sentinels = [], []
        for item in result[key]:
            name, family = item["source"], item["family"]
            protected = ({"Telegram", "Loyalsoldier:PRIVATE"} if key == "derived" else
                         {name} if protected_raw_source(name) else set())
            row = semantic_row(name, family, {field: item[field] for field in data_fields}, protected)
            if key == "raw":
                add_raw_reasons(row, item["new_broad"])
            semantic.append(row)
            if item["has_sentinels"]:
                lost = item["lost_sentinels"]
                sentinels.append({"source": name, "family": family, "check": "sentinels",
                                  "previous_controls": item["previous_sentinels"], "lost_controls": lost,
                                  "reasons": ["PROTECTED_SENTINEL_LOST"] if lost else [], "needs_review": bool(lost)})
        inventories.append((semantic, sentinels))
    records.extend(record_row(name, **delta) for name, delta in result.get("records", {}).items())
    assignments = result.get("assignments")
    if assignments is not None:
        records.append(record_row("as-ip-blocks.tar.gz", **assignments))
    records.sort(key=lambda row: row["source"])

    ris = []
    for family, availability in zip((4, 6), result["ris"], strict=True):
        previous, current = (availability[key] for key in ("previous_available", "current_available"))
        if not (previous and current):
            ris.append(ris_unknown(family, previous, current))
            continue
        for label, delta in zip(("strong", "weak", "broad"), availability["groups"], strict=True):
            diagnostics = None
            if family == 6 and label == "broad":
                old, new = ({ipaddress.ip_network(net): {int(asn): peers for asn, peers in origins.items()}
                             for net, origins in table.items()} for table in result["broad_origins"])
                before, after = ({(row["asn"], ipaddress.ip_network(row["prefix"])) for row in matches or ()}
                                 for matches in result["broad_assignments"])
                diagnostics = ipv6_broad_diagnostics(
                    {"broad": set(old), "broad_origins": old}, {"broad": set(new), "broad_origins": new},
                    before, after, guard_asns)
            ris.append(ris_row(family, label, delta, diagnostics))
    return inventories[0], [*inventories[1][0], *inventories[1][1], *records], ris


def compare_go_health(builder, derived, raw_inputs, ris_inputs, sentinels, guard_asns):
    from v41_riswhois import run_builder

    controls = {}
    for address, role in sentinels.items():
        controls.setdefault(role, []).append(str(address))
    roles, snapshots, records, current_hosts = {}, [], [], None
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for i, (inventory, raw_args, (bundle, policy)) in enumerate(zip(derived, raw_inputs, ris_inputs, strict=True)):
            spec = {"dat": [], "rir": [], "block": []}
            raw, labels = full_raw_inventory(*raw_args, bulk=spec)
            records.append(labels)
            if i == 1:
                current_hosts = raw[IP]
            for name in {*inventory, *raw, "as-ip-blocks.tar.gz", *(entry["name"] for entry in spec["block"])}:
                roles[name] = sorted(sentinel_roles(name))
            for entry in spec["rir"]:
                for status in ("allocated", "assigned", "legacy", "reserved", "available", "all"):
                    name = f"{entry['name']}:{status}"
                    roles[name] = sorted(sentinel_roles(name))
            for entry in spec["dat"]:
                # Only named role-matched categories participate in controls.
                for category in entry["expected"]:
                    name = f"{entry['name']}:{category}"
                    roles[name] = sorted(sentinel_roles(name))
            prefix_path = root / f"prefixes-{i}.tsv"
            write_semantic_inputs(prefix_path, inventory, raw)
            del raw
            spec.update(prefixes=str(prefix_path), ris=go_ris_inputs(bundle, policy, root / f"ris-{i}"))
            snapshots.append(spec)
        run_builder(builder, "source-health-inventory", {"snapshots": snapshots, "sentinels": controls,
                                                        "roles": roles}, root)
        result = json.loads((root / "health.json").read_bytes())
    if result.get("error"):
        error = result["error"]
        raise SourceHealthError(error["code"], error["source"], "invalid Go semantic inventory")
    inventories = apply_go_metrics(result, compare_record_inventories(*records), guard_asns)
    regional_ranges = [tuple(pair) for pair in (result.get("regional_asn_ranges") or ())]
    return (*inventories, current_hosts, regional_ranges)


def verify_previous_dat(dat_path, release_manifest_path, old_policy):
    raw = dat_path.read_bytes()
    release = json.loads(release_manifest_path.read_bytes())
    spec = release["assets"]["geoip_RU.dat"]
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != spec["bytes"] or digest != spec["sha256"]:
        raise SourceHealthError("INPUT_BINDING_MISMATCH", "previous-dat",
                                "previous DAT does not match pinned release manifest")
    if old_policy.get("output_sha256") and old_policy["output_sha256"] != digest:
        raise SourceHealthError("INPUT_BINDING_MISMATCH", "previous-dat",
                                "previous DAT does not match previous policy manifest")
    return digest


def load_reviewed_admission_nets(data_dir=None):
    """Load reviewed repo-pinned admission prefix layers (BYOIP, operator, static, CDN, HOLD)."""
    import ipaddress

    root = Path(data_dir) if data_dir is not None else Path(__file__).resolve().parent.parent / "data"
    nets = set()
    specs = (
        ("v41-reviewed-corporate-byoip.tsv", "prefix"),
        ("v41-reviewed-operator-prefixes.tsv", "prefix"),
        ("v41-static-overrides.tsv", "cidr"),
        ("v41-reviewed-reachable-cdn.tsv", "address"),
        ("v41-temporary-release-retention.tsv", "prefix"),
    )
    for filename, column in specs:
        path = root / filename
        if not path.is_file():
            continue
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if not reader.fieldnames or column not in reader.fieldnames:
                continue
            for row in reader:
                token = (row.get(column) or "").strip()
                if not token or token.startswith("#"):
                    continue
                nets.add(ipaddress.ip_network(token, strict=True))
    return nets


def load_verified_overlay_asns(data_dir=None):
    """Load verified-service-overlay ASNs and their excluded prefixes."""
    import ipaddress

    root = Path(data_dir) if data_dir is not None else Path(__file__).resolve().parent.parent / "data"
    path = root / "v42-verified-service-overlay.tsv"
    asns = {}
    if not path.is_file():
        return asns
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if not reader.fieldnames or "asn" not in reader.fieldnames:
            return asns
        for row in reader:
            token = (row.get("asn") or "").strip()
            if not token or token.startswith("#"):
                continue
            digits = token[2:] if token.upper().startswith("AS") else token
            if not re.fullmatch(r"[1-9][0-9]*", digits):
                continue
            excluded_raw = (row.get("excluded_prefixes") or "").strip()
            excluded = set()
            if excluded_raw and excluded_raw != "-":
                for item in excluded_raw.split(","):
                    item = item.strip()
                    if item:
                        excluded.add(ipaddress.ip_network(item, strict=True))
            asns[int(digits)] = excluded
    return asns


def extract_ipverse_overlay_nets(ipverse_path, overlay_asns):
    """Lazily extract prefixes for verified-service-overlay ASNs from bound ipverse archive."""
    import ipaddress

    if not ipverse_path or not overlay_asns:
        return set()
    targets = {f"/as/{asn}/aggregated.json": asn for asn in overlay_asns}
    nets = set()
    with tarfile.open(ipverse_path, "r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            matched_asn = None
            for suffix, asn in targets.items():
                if member.name.endswith(suffix):
                    matched_asn = asn
                    break
            if matched_asn is None:
                continue
            obj = json.load(archive.extractfile(member))
            excluded = overlay_asns[matched_asn]
            for family in (4, 6):
                for value in obj["prefixes"][f"ipv{family}"]:
                    net = ipaddress.ip_network(value, strict=True)
                    if net not in excluded:
                        nets.add(net)
    return nets


def load_mandatory_hard_exclusions(candidate_telegram_nets, candidate_private_nets, *,
                                   data_dir=None, include_confirmed_ip=True):
    """Build mandatory hard exclusion sets per family (PRIVATE, Telegram, CONFIRMED_IP)."""
    import ipaddress
    from build_v41_overlay import intervals
    from prepare_blocked_sources_v41 import TELEGRAM_PREFIXES, read_confirmed_ip_records

    nets = set(candidate_telegram_nets) | set(candidate_private_nets)
    nets.update(ipaddress.ip_network(p, strict=True) for p in TELEGRAM_PREFIXES)
    if include_confirmed_ip:
        root = Path(data_dir) if data_dir is not None else Path(__file__).resolve().parent.parent / "data"
        reviewed_rkn = root / "v41-reviewed-rkn-ip-records.tsv"
        if reviewed_rkn.is_file():
            nets.update(ipaddress.ip_network(p, strict=True) for p in read_confirmed_ip_records(reviewed_rkn))
    return {family: intervals(nets, family) for family in (4, 6)}


def compare_routing_outcome(previous_dat, candidate_dat, *, admission_nets=None,
                            mandatory_exclusions_iv=None, sentinels=None,
                            lazy_admission_loader=None):
    """Evaluate final routing outcome separately for IPv4 and IPv6.

    Uses exact normalized intervals for RU and PRIVATE. Non-zero justified RU
    deltas pass automatically; unconfirmed DIRECT expansion, protected coverage
    loss, and mandatory hard exclusion violations block fail-closed.
    """
    from bisect import bisect_right
    from build_v41_overlay import intersect, interval_size, intervals, parse_geoip_dat, subtract

    prev_cats = parse_geoip_dat(previous_dat)
    cand_cats = parse_geoip_dat(candidate_dat)
    for label, cats in (("previous", prev_cats), ("candidate", cand_cats)):
        if "RU" not in cats or "PRIVATE" not in cats or not cats["RU"] or not cats["PRIVATE"]:
            raise SourceHealthError("MANDATORY_SOURCE_INVALID", f"{label}-dat",
                                    f"missing RU or PRIVATE category in {label} DAT")

    def covered(index, address):
        value = int(address)
        pos = bisect_right(index, (value, 1 << address.max_prefixlen)) - 1
        return pos >= 0 and index[pos][0] <= value <= index[pos][1]

    admission_iv = (
        {family: intervals(admission_nets, family) for family in (4, 6)}
        if admission_nets is not None else None
    )
    lazy_loaded = False
    lazy_iv = None
    rows = []

    for family in (4, 6):
        prev_ru = intervals(prev_cats["RU"], family)
        cand_ru = intervals(cand_cats["RU"], family)
        prev_priv = intervals(prev_cats["PRIVATE"], family)
        cand_priv = intervals(cand_cats["PRIVATE"], family)

        added_ru = subtract(cand_ru, prev_ru)
        removed_ru = subtract(prev_ru, cand_ru)
        added_priv = subtract(cand_priv, prev_priv)
        removed_priv = subtract(prev_priv, cand_priv)

        # Mandatory hard exclusions: PRIVATE must never overlap RU, plus supplied exclusions.
        excl_iv = cand_priv
        if mandatory_exclusions_iv is not None:
            excl_iv = intervals(
                set(cand_cats["PRIVATE"]), family
            )
            hard_overlap_priv = intersect(cand_ru, excl_iv)
            hard_overlap_ext = intersect(cand_ru, mandatory_exclusions_iv[family])
            # Union of overlaps via exact intervals
            hard_overlap = hard_overlap_priv if not hard_overlap_ext else (
                hard_overlap_ext if not hard_overlap_priv else
                subtract(cand_ru, subtract(subtract(cand_ru, hard_overlap_priv), hard_overlap_ext))
            )
        else:
            hard_overlap = intersect(cand_ru, excl_iv)

        # Admission basis check for newly added RU intervals.
        unconfirmed_added = []
        if added_ru and admission_iv is not None:
            unconfirmed_added = subtract(added_ru, admission_iv[family])
            if unconfirmed_added and lazy_admission_loader is not None:
                if not lazy_loaded:
                    extra_nets = lazy_admission_loader()
                    lazy_iv = {f: intervals(extra_nets, f) for f in (4, 6)}
                    lazy_loaded = True
                if lazy_iv is not None:
                    unconfirmed_added = subtract(unconfirmed_added, lazy_iv[family])

        # Sentinel checks on final routing outcome.
        lost_direct = 0
        leaked_proxy = 0
        lost_private = 0
        if sentinels:
            for addr, role in sentinels.items():
                if addr.version != family:
                    continue
                if role == "DIRECT" and covered(prev_ru, addr) and not covered(cand_ru, addr):
                    lost_direct += 1
                elif role == "PROXY" and covered(cand_ru, addr):
                    leaked_proxy += 1
                elif role == "PRIVATE" and not covered(cand_priv, addr):
                    lost_private += 1

        ru_reasons = []
        if hard_overlap or leaked_proxy:
            ru_reasons.append("MANDATORY_HARD_EXCLUSION_VIOLATED")
        if lost_direct:
            ru_reasons.append("PROTECTED_COVERAGE_LOST")
        if unconfirmed_added:
            ru_reasons.append("UNCONFIRMED_DIRECT_EXPANSION")
        if bool(prev_ru) != bool(cand_ru):
            ru_reasons.append("ADDRESS_FAMILY_CHANGED")

        ru_digest = (
            interval_delta_digest(unconfirmed_added, [])
            if ru_reasons == ["UNCONFIRMED_DIRECT_EXPANSION"]
            else interval_delta_digest(hard_overlap or added_ru, removed_ru)
        )
        rows.append({
            "source": "routing-outcome:RU",
            "family": family,
            "previous_addresses": str(interval_size(prev_ru)),
            "current_addresses": str(interval_size(cand_ru)),
            "added": str(interval_size(added_ru)),
            "removed": str(interval_size(removed_ru)),
            "unconfirmed_added": str(interval_size(unconfirmed_added)),
            "hard_exclusion_overlap": str(interval_size(hard_overlap)),
            "lost_direct_sentinels": lost_direct,
            "leaked_proxy_sentinels": leaked_proxy,
            "affected_intervals_digest": ru_digest,
            "reasons": ru_reasons,
            "needs_review": bool(ru_reasons),
        })

        priv_reasons = []
        if removed_priv or lost_private:
            priv_reasons.append("PROTECTED_COVERAGE_LOST")
        if bool(prev_priv) != bool(cand_priv):
            priv_reasons.append("ADDRESS_FAMILY_CHANGED")
        rows.append({
            "source": "routing-outcome:PRIVATE",
            "family": family,
            "previous_addresses": str(interval_size(prev_priv)),
            "current_addresses": str(interval_size(cand_priv)),
            "added": str(interval_size(added_priv)),
            "removed": str(interval_size(removed_priv)),
            "lost_private_sentinels": lost_private,
            "affected_intervals_digest": interval_delta_digest(added_priv, removed_priv),
            "reasons": priv_reasons,
            "needs_review": bool(priv_reasons),
        })
    return rows



def verify_previous_policy(policy_path, release_manifest_path, provenance):
    raw = policy_path.read_bytes()
    release = json.loads(release_manifest_path.read_bytes())
    spec = release["assets"]["geoip_RU_v41_manifest.json"]
    if len(raw) != spec["bytes"] or hashlib.sha256(raw).hexdigest() != spec["sha256"]:
        raise ValueError("previous policy manifest does not match pinned release manifest")
    policy = json.loads(raw)
    if policy["input_provenance_sha256"] != hashlib.sha256(provenance.read_bytes()).hexdigest():
        raise ValueError("previous provenance does not match previous manifest")
    return policy


IP = "antifilter-ip.lst"
RESOLVER = "antifilter-ipresolve.lst"
PINNED = frozenset(n for n in RAW_BLOCK if n.startswith("geoip_RU_v38_"))
STATIC_TELEGRAM_SHA = "f13514771c014ed7d00703b8738e44947eb86247b60311f620f888d4db40564a"
NON_RECOVERABLE_SEMANTIC_REASONS = frozenset({
    "RECORD_COUNT_COLLAPSE",
    "ADDRESS_FAMILY_CHANGED",
    "NEW_OVERBROAD_PREFIX",
    "PROTECTED_SEGMENT_LOST",
    "PROTECTED_SENTINEL_LOST",
    "PINNED_SEGMENT_CHANGED",
    "PROTECTED_SEGMENT_CHANGED",
    "MANDATORY_HARD_EXCLUSION_VIOLATED",
    "PROTECTED_COVERAGE_LOST",
})


def canonical_deviation(row):
    """Canonical representation of a blocking semantic deviation, independent of unrelated inputs."""
    item = {
        "source": str(row.get("source", "")),
        "family": row.get("family"),
        "reasons": sorted(set(row.get("reasons") or ())),
    }
    for key in ("check", "baseline", "affected_intervals_digest"):
        if row.get(key):
            item[key] = row[key]
    if row.get("family") == "record":
        for key in ("previous_records", "current_records", "added_records", "removed_records"):
            if key in row:
                item[key] = row[key]
    else:
        for key in ("added", "removed", "unconfirmed_added", "hard_exclusion_overlap",
                    "unconfirmed_replaced_records", "replaced_records",
                    "lost_controls", "lost_direct_sentinels", "lost_private_sentinels",
                    "leaked_proxy_sentinels"):
            if key in row:
                item[key] = row[key]
    return item


def canonical_blocking_rows(blocking_rows):
    return sorted(
        (canonical_deviation(row) for row in blocking_rows),
        key=lambda row: (
            str(row.get("source", "")),
            str(row.get("family", "")),
            str(row.get("check", "")),
            str(row.get("baseline", "")),
        ),
    )


def semantic_review_digest(predecessor_sha, blocking_rows):
    """Bind semantic review confirmation to predecessor and canonical blocking deviations only."""
    if not re.fullmatch("[0-9a-f]{40}", predecessor_sha or "") or not blocking_rows:
        raise ValueError("missing reviewed semantic drift identity")
    rows_json = json.dumps(canonical_blocking_rows(blocking_rows), sort_keys=True, separators=(",", ":")).encode("utf-8")
    rows_digest = hashlib.sha256(rows_json).hexdigest()
    payload = {
        "contract": "F-043-v2-reviewed-recovery",
        "predecessor_release_sha": predecessor_sha,
        "blocking_rows_digest": rows_digest,
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return digest, rows_digest


def valid_reviewed_recovery(prior, policy):
    rec = prior.get("reviewed_recovery")
    if not isinstance(rec, dict):
        return False
    expected_keys = {
        "status", "review_digest", "predecessor_release_sha",
        "input_provenance_sha256", "candidate_sha256",
        "blocking_rows_digest", "blocking_sources", "blocking_row_count",
    }
    if set(rec) != expected_keys:
        return False
    return (rec["status"] == "REVIEWED_SEMANTIC_DRIFT"
            and rec["predecessor_release_sha"] == prior["predecessor_release_sha"]
            and rec["input_provenance_sha256"] == policy.get("input_provenance_sha256")
            and rec["candidate_sha256"] == policy.get("output_sha256")
            and bool(re.fullmatch("[0-9a-f]{64}", str(rec["review_digest"])))
            and bool(re.fullmatch("[0-9a-f]{64}", str(rec["blocking_rows_digest"])))
            and isinstance(rec["blocking_sources"], list) and bool(rec["blocking_sources"])
            and all(isinstance(s, str) and bool(s) for s in rec["blocking_sources"])
            and type(rec["blocking_row_count"]) is int and rec["blocking_row_count"] > 0)


def source_policy(name, mode):
    extra = {"Telegram", "runetfreedom-static-telegram", "selected-origins", "selected-origin-labels",
             "RIS", "RIR", "W1ZARDZ", "Loyalsoldier", "routing-outcome", RESOLVER}
    if (mode not in ("legacy", "v42") or name.split(":")[0] not in REQUIRED | extra
            or (mode == "v42" and name == RESOLVER)):
        raise SourceHealthError("UNKNOWN_SOURCE_CLASS", name, "unclassified source")
    role = "ROUTING_CRITICAL"
    if mode == "v42":
        if name == IP:
            role = "ADVISORY"
        elif name in PINNED:
            role = "HISTORICAL_EVIDENCE"
    return {"routing_role": role, "integrity_policy": "FAIL_CLOSED"}


def require_profile(policy, mode):
    from v42_legacy_compat import check_contract

    if mode == "v42":
        expected = {"pipeline_contract": "v42-normalized-v1",
                    "normalized_manifest_sha256": policy.get("normalized_manifest_sha256"),
                    "pre_overlay_sha256": policy.get("pre_overlay_sha256")}
        if policy.get("source_profile") != "v42-authoritative-core":
            raise ValueError("missing authoritative profile")
    elif mode == "legacy" and "source_profile" not in policy:
        expected = {"base_v37_sha256": policy.get("base_v37_sha256")}
    else:
        raise ValueError("unsupported pipeline")
    if (policy.get("reduced", mode == "v42") is not (mode == "v42")
            or any(not re.fullmatch("[0-9a-f]{64}", val or "")
                   for key, val in expected.items() if key.endswith("_sha256"))):
        raise ValueError("invalid profile binding")
    check_contract(policy, expected)


def verify_profile_files(policy, mode, root):
    import os
    from v42_legacy_compat import check_contract, contract, load_inputs
    if mode == "legacy":
        expected = {"base_v37_sha256": hashlib.sha256((root / os.environ["OUTPUT_FILE"]).read_bytes()).hexdigest()}
    else:
        directory = root / os.environ["NORMALIZED_DIR"]
        base, _, _, _ = load_inputs(directory, single_pass=True)
        expected = contract(directory, base)
    check_contract(policy, expected)


def host_inventory(path):
    from prepare_blocked_sources_v41 import MIN_HOST_FEED_APPROVED
    nets = strict_block_inventory(path)
    if len(nets) < MIN_HOST_FEED_APPROVED or any(net.prefixlen != 32 for net in nets):
        raise SourceHealthError("INVALID_HOST_FEED", path.name, "not a complete host list")
    return nets


def check_pins(old, new):
    from prepare_blocked_sources_v41 import TELEGRAM_PREFIXES
    static = hashlib.sha256("\n".join(sorted(TELEGRAM_PREFIXES)).encode()).hexdigest()
    if static != STATIC_TELEGRAM_SHA:
        raise SourceHealthError("PROTECTED_SEGMENT_CHANGED", "runetfreedom-static-telegram", "static Telegram changed")
    for name in PINNED:
        if old.get(name) != new.get(name) or not old.get(name):
            raise SourceHealthError("PINNED_SEGMENT_CHANGED", name, "pinned digest changed")


def block_digests(root):
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in RAW_BLOCK}


def block_policies(mode):
    enforced = RAW_BLOCK | {"runetfreedom-static-telegram", "telegram-official-cidrs.txt"}
    if mode == "legacy":
        enforced = enforced | {RESOLVER}
    return {n: source_policy(n, mode) for n in sorted(enforced)}


def health_report(mode, semantic, ref, healthy, observed, healthy_tag, current_tag, *,
                  integrity=True, provenance_sha=None, candidate_sha=None,
                  reviewed_semantic_drift_sha=None):
    from v41_publication_generation import valid_tag
    if (not re.fullmatch("[0-9a-f]{40}", ref or "") or not valid_tag(healthy_tag) or not valid_tag(current_tag)
            or not all(re.fullmatch("[0-9a-f]{64}", digest) for digest in (healthy, observed))):
        raise ValueError("missing snapshot identity")
    policies = block_policies(mode)
    losses = []
    blocking_rows = []
    critical = True
    recoverable_rows = True
    for row in semantic:
        role = source_policy(row["source"], mode)["routing_role"]
        if not row["needs_review"]:
            continue
        if (role == "ADVISORY" and row["family"] == 4 and row["reasons"] == ["EXCESSIVE_LOSS"]
                and int(row["removed"]) * 10 > int(row["previous_addresses"]) > 0):
            losses.append(row)
        else:
            reasons = set(row.get("reasons") or ())
            if role == "ROUTING_CRITICAL":
                critical = False
            if role != "ROUTING_CRITICAL" or reasons & {
                    "RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "NEW_OVERBROAD_PREFIX",
                    "MANDATORY_HARD_EXCLUSION_VIOLATED", "PROTECTED_COVERAGE_LOST"}:
                integrity = False
            if role != "ROUTING_CRITICAL" or not reasons or reasons & NON_RECOVERABLE_SEMANTIC_REASONS:
                recoverable_rows = False
            blocking_rows.append(row)
    can_recover = (integrity and not critical and bool(blocking_rows) and recoverable_rows
                   and bool(provenance_sha) and bool(candidate_sha))
    review_digest, rows_digest = (
        semantic_review_digest(ref, blocking_rows)
        if can_recover else (None, None)
    )
    reviewed_recovery = None
    if reviewed_semantic_drift_sha:
        if not re.fullmatch("[0-9a-f]{64}", reviewed_semantic_drift_sha):
            raise SourceHealthError("REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison",
                                    "invalid reviewed semantic drift digest")
        if can_recover and reviewed_semantic_drift_sha == review_digest:
            reviewed_recovery = {
                "status": "REVIEWED_SEMANTIC_DRIFT",
                "review_digest": review_digest,
                "predecessor_release_sha": ref,
                "input_provenance_sha256": provenance_sha,
                "candidate_sha256": candidate_sha,
                "blocking_rows_digest": rows_digest,
                "blocking_sources": sorted({r["source"] for r in blocking_rows}),
                "blocking_row_count": len(blocking_rows),
            }
        elif integrity and critical:
            raise SourceHealthError("REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison",
                                    "unexpected reviewed semantic drift digest")
    allowed = integrity and (critical or reviewed_recovery is not None)
    routing_status = "PASS" if critical else ("REVIEWED_RECOVERY" if reviewed_recovery is not None else "FAIL")
    degraded = []
    if losses and allowed:
        worst = max(100 * int(r["removed"]) / int(r["previous_addresses"]) for r in losses)
        degraded.append({"source": IP, "class": "ADVISORY", "family": 4,
                         "reason": "EXCESSIVE_LOSS", "removed_percent": round(worst, 6),
                         "status": "ADVISORY_SEMANTIC_DRIFT", "negative_evidence_allowed": False,
                         "blocking": False})
    advance = allowed and not losses
    report = {"contract": "F-043-v2", "pipeline_profile": mode, "predecessor_release_sha": ref,
              "publication_allowed": allowed, "integrity_status": "PASS" if integrity else "FAIL",
              "routing_critical_status": routing_status, "source_policies": policies,
              "advisory_status": "DEGRADED" if degraded else "PASS", "degraded_sources": degraded,
              "advisory_baselines": {IP: {"last_observed_sha256": observed,
                                          "last_healthy_sha256": observed if advance else healthy,
                                          "last_healthy_snapshot": current_tag if advance else healthy_tag}}}
    if reviewed_recovery is not None:
        report["reviewed_recovery"] = reviewed_recovery
    return report


def check_binding(policy, expected):
    if (not expected["publication_allowed"] or policy.get("predecessor_release_sha") != expected["predecessor_release_sha"]
            or json.dumps(policy.get("source_health"), sort_keys=True) != json.dumps(expected, sort_keys=True)):
        raise SourceHealthError("SOURCE_HEALTH_MISMATCH", "policy", "strict source health binding mismatch")


def baseline(policy, observed, previous_tag, archive, semantic, current):
    """Compare against both the immediate predecessor and the last healthy observation."""
    from v41_publication_generation import valid_tag
    if "source_health" not in policy and "predecessor_release_sha" not in policy:
        return observed, previous_tag  # migration from a pre-v2 release
    prior = policy["source_health"]
    item = prior["advisory_baselines"][IP]
    digest, tag = item["last_healthy_sha256"], item["last_healthy_snapshot"]
    routing_status = prior.get("routing_critical_status")
    routing_valid = (
        (routing_status == "PASS" and "reviewed_recovery" not in prior)
        or (routing_status == "REVIEWED_RECOVERY" and valid_reviewed_recovery(prior, policy))
    )
    if (prior["contract"] != "F-043-v2" or prior["publication_allowed"] is not True
            or prior["predecessor_release_sha"] != policy["predecessor_release_sha"]
            or prior["integrity_status"] != "PASS" or not routing_valid
            or item["last_observed_sha256"] != observed or not valid_tag(tag)):
        raise ValueError("invalid previous health evidence")
    if (not re.fullmatch("[0-9a-f]{40}", prior["predecessor_release_sha"])
            or prior["source_policies"] != block_policies(prior["pipeline_profile"])):
        raise ValueError("invalid predecessor source classification")
    if prior["advisory_status"] == "PASS":
        if digest != observed or tag != previous_tag or prior["degraded_sources"]:
            raise ValueError("invalid healthy baseline")
        return observed, previous_tag
    if (prior["advisory_status"] != "DEGRADED" or prior["pipeline_profile"] != "v42"
            or len(prior["degraded_sources"]) != 1 or prior["degraded_sources"][0]["source"] != IP
            or prior["degraded_sources"][0]["negative_evidence_allowed"] is not False
            or prior["degraded_sources"][0]["class"] != "ADVISORY"
            or prior["degraded_sources"][0]["status"] != "ADVISORY_SEMANTIC_DRIFT"
            or prior["degraded_sources"][0]["family"] != 4 or prior["degraded_sources"][0]["blocking"] is not False
            or prior["degraded_sources"][0]["reason"] != "EXCESSIVE_LOSS" or not archive):
        raise ValueError("missing last healthy snapshot")
    import tempfile
    with tempfile.TemporaryDirectory() as folder, tarfile.open(archive, "r:gz") as bundle:
        member = bundle.getmember(IP)
        if not member.isfile() or not (0 < member.size <= 32 * 1024 * 1024):
            raise ValueError("bad healthy snapshot member")
        raw = bundle.extractfile(member).read()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("healthy snapshot digest mismatch")
        path = Path(folder) / IP
        path.write_bytes(raw)
        rows = compare_semantics({IP: host_inventory(path)}, {IP: current})
        # A healthy recovery can itself remove transient addresses. Never
        # suppress mixed reasons, other sources, sentinels or structural checks.
        if not any(row["needs_review"] for row in rows):
            for row in semantic:
                if row["source"] == IP and row["family"] == 4 and row["reasons"] == ["EXCESSIVE_LOSS"]:
                    row.update(needs_review=False, recovered_against="last_healthy")
        for row in rows:
            row["baseline"] = "last_healthy"
        semantic.extend(rows)
    return digest, tag


def legacy_block_inventory(root, provenance):
    names = RAW_BLOCK | {RESOLVER}
    bound_inputs(provenance, {name: root / name for name in names})
    return {name: (host_inventory if name in (IP, RESOLVER) else strict_block_inventory)(root / name)
            for name in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("previous", "candidate", "manifest", "dat"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--previous-dat", type=Path)
    parser.add_argument("--previous-manifest", type=Path)
    parser.add_argument("--previous-release-manifest", type=Path)
    parser.add_argument("--previous-upstream-root", type=Path)
    parser.add_argument("--candidate-upstream-root", type=Path)
    for side in ("previous", "candidate"):
        for kind in ("registry-root", "block-root", "ipverse", "ris-bundle"):
            parser.add_argument(f"--{side}-{kind}", type=Path)
    for name in ("origins", "rir", "telegram"):
        parser.add_argument("--previous-" + name, type=Path)
        parser.add_argument("--candidate-" + name, type=Path)
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--predecessor-release-sha")
    parser.add_argument("--previous-tag")
    parser.add_argument("--candidate-tag")
    parser.add_argument("--healthy-archive", type=Path)
    parser.add_argument("--reviewed-semantic-drift-sha256")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--bind-health", action="store_true")
    action.add_argument("--check-health", action="store_true")
    parser.add_argument("--builder", type=Path)
    args = parser.parse_args()
    if args.report_only and (args.bind_health or args.check_health):
        parser.error("strict health required")
    data = json.loads(args.manifest.read_text(encoding="utf-8"))
    candidate_sha = hashlib.sha256(args.dat.read_bytes()).hexdigest()
    provenance_sha = hashlib.sha256(args.candidate.read_bytes()).hexdigest()
    if (data.get("output_sha256") != candidate_sha
            or data.get("input_provenance_sha256") != provenance_sha):
        raise ValueError("candidate DAT and source provenance do not match manifest")
    mode = os.environ.get("V42_PIPELINE_MODE")
    if not args.report_only:
        # Evaluate the mandatory host gate even for a rollback request against
        # reduced inputs. Never synthesize retired sources or a legacy policy.
        if mode == "legacy" and args.previous_block_root and args.candidate_block_root:
            hosts = []
            for root, provenance in ((args.previous_block_root, args.previous),
                                     (args.candidate_block_root, args.candidate)):
                bound_inputs(provenance, {IP: root / IP})
                hosts.append({IP: host_inventory(root / IP)})
            loss = compare_semantics(*hosts)
            if any(row["needs_review"] for row in loss):
                print(json.dumps({"semantic_sources": loss, "semantic_status": "FAIL"}), flush=True)
                enforce_semantics(loss)
        require_profile(data, mode)
        verify_profile_files(data, mode, args.manifest.parent)
    required = required_sources(mode)
    advisory = advisory_sources(mode)
    rows = compare(read_previous(args.previous, required, args.previous_manifest),
                   read_provenance(args.candidate, required), required, advisory=advisory)
    semantic_paths = [args.previous_origins, args.previous_rir, args.previous_telegram,
                      args.candidate_origins, args.candidate_rir, args.candidate_telegram]
    report = None
    semantic = []
    outcome_rows = []
    if (not args.report_only or any(semantic_paths) or args.previous_release_manifest
            or args.previous_upstream_root or args.candidate_upstream_root):
        if not all((*semantic_paths, args.previous_manifest, args.previous_release_manifest,
                    args.previous_upstream_root, args.candidate_upstream_root)):
            parser.error("semantic comparison requires both complete inventories and previous manifests")
        old_policy = verify_previous_policy(args.previous_manifest, args.previous_release_manifest, args.previous)
        old = source_inventory(*semantic_paths[:3], old_policy)
        new = source_inventory(*semantic_paths[3:], data)
        old.update(upstream_inventory(args.previous_upstream_root, args.previous))
        new.update(upstream_inventory(args.candidate_upstream_root, args.candidate))
        builder = args.builder if mode == "v42" else None
        prev_origins_map = selected_origin_records(args.previous_origins)
        cand_origins_map = selected_origin_records(args.candidate_origins)
        if not args.previous_block_root or not args.candidate_block_root:
            raise ValueError("missing block archives")
        before = block_digests(args.previous_block_root)
        after = block_digests(args.candidate_block_root)
        check_pins(before, after)
        outcome_rows = []

        if mode == "legacy":
            origin_rows = compare_selected_origins(prev_origins_map, cand_origins_map)
            semantic = [*compare_semantics(old, new), *origin_rows]
            previous_blocks = legacy_block_inventory(args.previous_block_root, args.previous)
            current_blocks = legacy_block_inventory(args.candidate_block_root, args.candidate)
            semantic.extend(compare_raw_inventories((previous_blocks, {}), (current_blocks, {})))
            current_hosts = current_blocks[IP]
        elif mode == "v42":
            from build_v41_overlay import intervals as build_intervals

            old_paths = (args.previous_registry_root, args.previous_block_root, args.previous_ipverse)
            new_paths = (args.candidate_registry_root, args.candidate_block_root, args.candidate_ipverse)
            if not all((*old_paths, *new_paths)):
                raise SourceHealthError("MANDATORY_INVENTORY_INCOMPLETE", "raw corpus",
                                        "full raw semantic comparison requires all archives")
            sentinels = read_source_sentinels(Path(__file__).resolve().parent.parent /
                                              "data/v41-routing-fixtures.tsv", data)
            raw_inputs = ((args.previous_upstream_root, *old_paths, args.previous),
                          (args.candidate_upstream_root, *new_paths, args.candidate))
            if not args.previous_ris_bundle or not args.candidate_ris_bundle:
                raise SourceHealthError("MANDATORY_INVENTORY_INCOMPLETE", "RIS", "missing RIS bundle")
            from v41_global_infrastructure_guard import REGISTRY
            guard_asns = load_global_guard_asns(REGISTRY)
            company_asns = load_curated_admissible_asns()
            reviewed_nets = load_reviewed_admission_nets()
            fallback_nets = (
                set().union(*(new[k] for k in ("RIR:RU", "RIR:BY", "RIR:KZ", "W1ZARDZ:IPv4") if k in new))
                | reviewed_nets
            )
            fallback_iv = {family: build_intervals(fallback_nets, family) for family in (4, 6)}
            if builder is not None:
                (derived_rows, derived_sentinels), raw_rows, ris_rows, current_hosts, regional_ranges = compare_go_health(
                    builder, (old, new), raw_inputs,
                    ((args.previous_ris_bundle, old_policy), (args.candidate_ris_bundle, data)),
                    sentinels, guard_asns)
                origin_rows = compare_selected_origins(
                    prev_origins_map, cand_origins_map,
                    regional_asn_ranges=regional_ranges,
                    company_asns=company_asns,
                    global_guard_asns=guard_asns,
                    fallback_admission_iv=fallback_iv,
                )
                semantic = [*derived_rows, *origin_rows, *derived_sentinels, *raw_rows, *ris_rows]
            else:
                derived_rows = compare_semantics(old, new)
                derived_sentinels = compare_sentinels(old, new, sentinels)
                old_raw, new_raw = (full_raw_inventory(*inputs) for inputs in raw_inputs)
                regional_ranges = extract_regional_asn_ranges(
                    {k: v for k, v in new_raw[1].items() if k in RAW_RIR}
                )
                origin_rows = compare_selected_origins(
                    prev_origins_map, cand_origins_map,
                    regional_asn_ranges=regional_ranges,
                    company_asns=company_asns,
                    global_guard_asns=guard_asns,
                    fallback_admission_iv=fallback_iv,
                )
                semantic = [*derived_rows, *origin_rows, *derived_sentinels]
                semantic.extend(compare_raw_inventories(old_raw, new_raw, sentinels=sentinels))
                previous_assignments = broad_ipverse_assignments(old_raw)
                candidate_assignments = broad_ipverse_assignments(new_raw)
                current_hosts = new_raw[0][IP]
                del old_raw, new_raw
                semantic.extend(compare_ris_inventory(
                    ris_inventory(args.previous_ris_bundle, old_policy),
                    ris_inventory(args.candidate_ris_bundle, data),
                    previous_assignments=previous_assignments,
                    candidate_assignments=candidate_assignments,
                    global_guard_asns=guard_asns))
            if args.previous_dat is not None:
                verify_previous_dat(args.previous_dat, args.previous_release_manifest, old_policy)
                guard = guard_asns or frozenset()
                admissible_origin_nets = {
                    net for net, asns in cand_origins_map.items()
                    if not any(asn in guard for asn in asns)
                    and any(asn in company_asns or asn_in_ranges(asn, regional_ranges) for asn in asns)
                }
                admission_nets = fallback_nets | admissible_origin_nets
                mandatory_exclusions_iv = load_mandatory_hard_exclusions(
                    new["Telegram"], new["Loyalsoldier:PRIVATE"]
                )

                def _lazy_extra_admission():
                    from build_v41_overlay import parse_geoip_dat
                    extra = set()
                    hydra_path = args.candidate_upstream_root / "hydra-geoip.dat"
                    if hydra_path.is_file():
                        hydra_cats = parse_geoip_dat(hydra_path)
                        for cat in ("DIRECT", "WHITELIST"):
                            extra.update(hydra_cats.get(cat, ()))
                    extra.update(extract_ipverse_overlay_nets(args.candidate_ipverse, load_verified_overlay_asns()))
                    return extra

                outcome_rows = compare_routing_outcome(
                    args.previous_dat, args.dat,
                    admission_nets=admission_nets,
                    mandatory_exclusions_iv=mandatory_exclusions_iv,
                    sentinels=sentinels,
                    lazy_admission_loader=_lazy_extra_admission,
                )
                semantic.extend(outcome_rows)

        else:
            raise ValueError("unknown pipeline")
        healthy, tag = baseline(old_policy, before[IP], args.previous_tag, args.healthy_archive,
                                semantic, current_hosts)
        integrity_ok = not any(r["required"] and r["needs_review"] for r in rows)
        report = health_report(mode, semantic, args.predecessor_release_sha, healthy, after[IP], tag,
                               args.candidate_tag, integrity=integrity_ok,
                               provenance_sha=provenance_sha, candidate_sha=candidate_sha,
                               reviewed_semantic_drift_sha=args.reviewed_semantic_drift_sha256)
    needs_review = (not report["publication_allowed"] if report else
                    any(row["required"] and row["needs_review"] for row in rows))
    semantic_status = "NOT_CHECKED"
    if semantic:
        has_unknown = any(row.get("semantic_status") == "UNKNOWN" for row in semantic)
        has_warnings = any(row.get("warnings") for row in semantic)
        if needs_review:
            semantic_status = "FAIL"
        elif report and report.get("reviewed_recovery"):
            semantic_status = "REVIEWED_SEMANTIC_DRIFT"
        elif has_warnings:
            semantic_status = "CHECKED_WITH_WARNINGS_AND_UNKNOWN" if has_unknown else "CHECKED_WITH_WARNINGS"
        else:
            semantic_status = "CHECKED_WITH_UNKNOWN" if has_unknown else "CHECKED"
    if report and report["degraded_sources"] and not report.get("reviewed_recovery"):
        semantic_status = "ADVISORY_SEMANTIC_DRIFT"
    summary = {"candidate_sha256": candidate_sha, "required_sources": len(required),
               "advisory_sources": len(advisory),
               "minimum": "50% of previous bytes; structural validation remains mandatory",
               "needs_review": needs_review, "sources": rows,
               "semantic_status": semantic_status,
               "semantic_sources": semantic, "source_health": report}
    if outcome_rows:
        summary["routing_outcome"] = outcome_rows
    if report and not report["publication_allowed"] and report["integrity_status"] == "PASS":
        blocking = [row for row in semantic if row["needs_review"]
                    and source_policy(row["source"], mode)["routing_role"] == "ROUTING_CRITICAL"]
        if blocking and all(row.get("reasons") and not (set(row["reasons"]) & NON_RECOVERABLE_SEMANTIC_REASONS)
                            for row in blocking):
            summary["semantic_review_digest"], _ = semantic_review_digest(
                args.predecessor_release_sha, blocking)
    print(json.dumps(summary), flush=True)
    enforce(rows, args.report_only)
    if not args.report_only:
        if not report["publication_allowed"]:
            if args.reviewed_semantic_drift_sha256 and report["integrity_status"] == "PASS":
                raise SourceHealthError("REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison",
                                        "reviewed semantic drift digest does not match blocking rows")
            enforce_semantics(semantic)
            raise ValueError("failed source health")
        if args.bind_health:
            if "source_health" in data or "predecessor_release_sha" in data:
                raise ValueError("already finalized")
            data.update(source_health=report, predecessor_release_sha=args.predecessor_release_sha)
            args.manifest.write_bytes((json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        elif args.check_health:
            check_binding(data, report)


def cli():
    try:
        main()
    except SourceHealthError as exc:
        print(json.dumps({"source_health": exc.report()}, sort_keys=True), flush=True)
        return 1
    except (OSError, ValueError, KeyError, TypeError, EOFError, OverflowError, tarfile.TarError):
        # Parser exceptions can include raw CIDRs. Log only the bounded code.
        failure = SourceHealthError("MANDATORY_SOURCE_INVALID", "input", "invalid source input")
        print(json.dumps({"source_health": failure.report()}, sort_keys=True), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
