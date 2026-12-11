#!/usr/bin/env python3
"""Gate required source availability, size and interval-level semantic drift."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
from v41_diagnostic_sources import ADVISORY_DAT

ADVISORY = frozenset(ADVISORY_DAT)


class SourceHealthError(ValueError):
    """Typed, bounded failure; never serialize raw input records."""

    def __init__(self, code, source, message):
        super().__init__(message)
        self.code = code
        self.source = source

    def report(self):
        return {"semantic_status": "FAIL", "needs_review": True,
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



def source_inventory(origins, rir, telegram, manifest):
    """Parse materialized decision inputs and the mandatory Telegram exclusion."""
    import ipaddress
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
    selected = set()
    with origins.open(encoding="utf-8") as stream:
        for raw in stream:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            prefix, sep, labels = line.partition("#")
            if not sep or not re.fullmatch(r"AS[1-9][0-9]*(?:,AS[1-9][0-9]*)*", labels.strip()):
                raise ValueError("invalid selected-origin record")
            net = ipaddress.ip_network(prefix.strip(), strict=True)
            if net in selected:
                raise SourceHealthError("DUPLICATE_RECORD", "selected-origins", "duplicate selected-origin record")
            selected.add(net)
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
            added = interval_size(subtract(after, before))
            removed = interval_size(subtract(before, after))
            old_records = sum(net.version == family for net in previous[name])
            new_records = sum(net.version == family for net in candidate[name])
            reasons = []
            if (added or removed) and new_records * 2 < old_records:
                reasons.append("RECORD_COUNT_COLLAPSE")
            if bool(old_count) != bool(new_count):
                reasons.append("ADDRESS_FAMILY_CHANGED")
            if added * 2 > old_count:
                reasons.append("EXCESSIVE_EXPANSION")
            if removed * 10 > old_count:
                reasons.append("EXCESSIVE_LOSS")
            if name in protected and removed:
                reasons.append("PROTECTED_SEGMENT_LOST")
            rows.append({"source": name, "family": family, "previous_addresses": str(old_count),
                         "current_addresses": str(new_count), "added": str(added),
                         "removed": str(removed), "previous_records": old_records,
                         "current_records": new_records, "reasons": reasons, "needs_review": bool(reasons)})
    return rows


def enforce_semantics(rows, report_only=False):
    if any(row["needs_review"] for row in rows) and not report_only:
        raise SourceHealthError("MANDATORY_SEMANTIC_DRIFT", "comparison",
                                "mandatory source semantic drift requires review; publication blocked")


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("previous", "candidate", "manifest", "dat"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--previous-manifest", type=Path)
    parser.add_argument("--previous-release-manifest", type=Path)
    parser.add_argument("--previous-upstream-root", type=Path)
    parser.add_argument("--candidate-upstream-root", type=Path)
    for name in ("origins", "rir", "telegram"):
        parser.add_argument("--previous-" + name, type=Path)
        parser.add_argument("--candidate-" + name, type=Path)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()
    data = json.loads(args.manifest.read_text(encoding="utf-8"))
    candidate_sha = hashlib.sha256(args.dat.read_bytes()).hexdigest()
    if (data.get("output_sha256") != candidate_sha
            or data.get("input_provenance_sha256") != hashlib.sha256(args.candidate.read_bytes()).hexdigest()):
        raise ValueError("candidate DAT and source provenance do not match manifest")
    import os
    mode = os.environ.get("V42_PIPELINE_MODE")
    required = required_sources(mode)
    advisory = advisory_sources(mode)
    rows = compare(read_previous(args.previous, required, args.previous_manifest),
                   read_provenance(args.candidate, required), required, advisory=advisory)
    semantic_paths = [args.previous_origins, args.previous_rir, args.previous_telegram,
                      args.candidate_origins, args.candidate_rir, args.candidate_telegram]
    semantic = []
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
        semantic = compare_semantics(old, new)
    needs_review = (any(row["required"] and row["needs_review"] for row in rows)
                    or any(row["needs_review"] for row in semantic))
    print(json.dumps({"candidate_sha256": candidate_sha, "required_sources": len(required),
                      "advisory_sources": len(advisory),
                      "minimum": "50% of previous bytes; structural validation remains mandatory",
                      "needs_review": needs_review, "sources": rows,
                      "semantic_status": ("FAIL" if needs_review else "CHECKED") if semantic else "NOT_CHECKED",
                      "semantic_sources": semantic}), flush=True)
    enforce(rows, args.report_only)
    enforce_semantics(semantic, args.report_only)


def cli():
    try:
        main()
    except SourceHealthError as exc:
        print(json.dumps({"source_health": exc.report()}, sort_keys=True), flush=True)
        return 1
    except (OSError, ValueError, KeyError, TypeError, EOFError, OverflowError):
        # Parser exceptions can include raw CIDRs. Log only the bounded code.
        failure = SourceHealthError("MANDATORY_SOURCE_INVALID", "input", "invalid source input")
        print(json.dumps({"source_health": failure.report()}, sort_keys=True), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
