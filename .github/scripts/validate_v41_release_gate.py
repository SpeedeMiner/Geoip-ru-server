#!/usr/bin/env python3
"""Fail-closed v41 pre-publication hard/DIRECT policy gate.

Use only this build's inputs and manifest. Explicit IP/subnet records may
not be overridden by any DIRECT origin or service mask. No remote API calls.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import ipaddress
import json
from pathlib import Path

import build_v41_overlay as builder
from v41_reviewed_ipv6_admission import verify_reviewed_ipv6_admission_manifest
from validate_v41_overlay import verify_unreachable_manifest
from v41_direct_admission import ROLE, cdn_networks, verify_cdn_manifest
from v41_corporate_byoip import read_registry as read_byoip

BYOIP_PATH = Path(__file__).resolve().parent.parent / "data/v41-reviewed-corporate-byoip.tsv"
from prepare_blocked_sources_v41 import (
    CONFIRMED_IP, HARD_SOURCE_LABELS, TELEGRAM_PREFIXES,
    read_confirmed_ip_records, read_feed, subnet_auto_approved,
)

REPORT_MARKER = "PRE_PUBLICATION_V41_HARD_POLICY_GATE"
SOURCE_KEYS = {
    "hard": "blocked_exact_and_legacy",
    "core": "corporate_core_prefixes",
    "shared": "shared_infrastructure_prefixes",
    "rir": "regional_rir_inventory",
    "regional_origin_prefixes": "regional_origin_prefixes",
    "regional_admission_exclusions": "regional_admission_exclusions",
    "hydra": "hydra_geoip",
    "reviewed_operator_prefixes": "reviewed_operator_prefixes",
    "kyoresuas_v4": "kyoresuas_standard_ipv4",
    "kyoresuas_v6": "kyoresuas_standard_ipv6",
    "kyoresuas_services": "kyoresuas_services_json",
    "w1zardz": "w1zardz_direct",
    "hxehex_ip": "hxehex_ipwhitelist",
    "escapingworm": "escapingworm_operator_whitelist",
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest(manifest: dict, args) -> None:
    if manifest.get("schema") != 2:
        raise ValueError("unexpected v41 manifest schema")
    if manifest.get("output_sha256") != digest(args.geoip):
        raise ValueError("GeoIP SHA-256 does not match current build manifest")
    recorded = manifest.get("input_sha256")
    if not isinstance(recorded, dict):
        raise ValueError("missing manifest input SHA-256 mapping")
    from v42_sources import SERVICE_KEYS
    for field, key in SOURCE_KEYS.items():
        if getattr(args, "normalized", None) and key in SERVICE_KEYS:
            if key in recorded:
                raise ValueError("retired source in v42 manifest")
            continue
        if recorded.get(key) != digest(getattr(args, field)):
            raise ValueError(f"build input SHA-256 mismatch: {key}")
    if recorded.get("w1zardz_gaming_exclusions") != digest(builder.W1ZARDZ_EXCLUSIONS):
        raise ValueError("build input SHA-256 mismatch: w1zardz_gaming_exclusions")
    if getattr(args, "normalized", None):
        if recorded.get("verified_service_overlay") != digest(args.verified_service_overlay):
            raise ValueError("build input SHA-256 mismatch: verified_service_overlay")


def read_hard_sources(path: Path):
    rows = []
    for number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        prefix, sep, provenance = line.partition("#")
        if not sep or not provenance.strip().startswith("sources="):
            raise ValueError(f"hard source row {number} is missing provenance")
        net = ipaddress.ip_network(prefix.strip(), strict=True)
        tags = frozenset(x.strip() for x in provenance.strip()[len("sources="):].split(","))
        if not tags or not tags <= HARD_SOURCE_LABELS:
            raise ValueError(f"hard source row {number} has non-IP or unknown evidence: {sorted(tags)}")
        rows.append((net, tags))
    if not rows:
        raise ValueError("hard source has no CIDR records")
    return rows


def verify_hard_evidence(hard_rows, subnet_feed: Path, reviewed_registry: Path):
    """Reconstruct exact CIDR-to-source provenance, not just address coverage."""
    subnets, _, _ = read_feed(subnet_feed, "antifilter-subnet.lst")
    confirmed = read_confirmed_ip_records(reviewed_registry)
    expected = {}
    for source, values in (
        ("antifilter-subnet.lst", (x for x in subnets if subnet_auto_approved(ipaddress.ip_network(x)))),
        ("runetfreedom-static-telegram", TELEGRAM_PREFIXES),
        (CONFIRMED_IP, confirmed),
    ):
        for value in values:
            expected.setdefault(ipaddress.ip_network(value), set()).add(source)
    if len(hard_rows) != len(expected) or dict(hard_rows) != expected:
        raise ValueError("Hard sidecar does not match current explicit IP/subnet evidence")


def literal_service_exceptions(regions, sources, *, w1zardz_literal_hosts=None):
    """Verify hard exceptions from original rows, without reusing the overlay masks."""
    result = set()
    for name in ("kyoresuas-standard", "w1zardz-service-direct"):
        candidates = (w1zardz_literal_hosts if name == "w1zardz-service-direct" and w1zardz_literal_hosts is not None
                      else sources.get(name, ()))
        for net in candidates:
            if net.prefixlen != net.max_prefixlen:
                continue
            if name != "w1zardz-service-direct" or any(
                resource.version == net.version and net.network_address in resource
                for resource in regions["RU"]
            ):
                result.add(net)
    return result


def inspect_policy(ru, private, effective, hard_rows, core, shared, service, telegram=(), local_cloud=(), *,
                   byoip=(), admission=(), service_overlay=None):
    """Exact disjoint address sets, not CIDR row counts. Raises on unsafe output."""
    if any(net.prefixlen != net.max_prefixlen for net in service):
        raise ValueError("Hard service exceptions must be literal host prefixes")
    corporate = set(core) | set(byoip)
    hard = {prefix for prefix, _ in hard_rows}
    current_ip = {prefix for prefix, labels in hard_rows if "antifilter-ip.lst" in labels}
    current_subnet = {prefix for prefix, labels in hard_rows if "antifilter-subnet.lst" in labels}
    result = {"status": "PASS", "policy": "PRIVATE > effective blocked > DIRECT",
              "hard_exceptions_are_observations_not_approval": True, "families": {}}
    for version in (4, 6):
        ru_i = builder.intervals(ru, version)
        if not ru_i:
            raise ValueError(f"missing IPv{version} RU category address space")
        if builder.intersect(ru_i, builder.intervals(private, version)):
            raise ValueError(f"IPv{version} DIRECT intersects PRIVATE")
        if builder.intersect(ru_i, builder.intervals(effective, version)):
            raise ValueError(f"IPv{version} DIRECT intersects effective blocked set")
        hard_direct = builder.intersect(ru_i, builder.intervals(hard, version))
        mandatory_hard = {prefix for prefix, labels in hard_rows if labels != {"antifilter-subnet.lst"}} | set(telegram)
        allowed = builder.subtract(builder.intervals(corporate | set(local_cloud), version), builder.intervals(mandatory_hard, version))
        unprotected = builder.subtract(hard_direct, allowed)
        if unprotected:
            ip = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
            raise ValueError(f"IPv{version} unprotected hard-block leak in DIRECT, "
                             f"first address={ip(unprotected[0][0])}")
        mandatory_iv = builder.intervals(mandatory_hard, version)
        losses = {}
        protected_layers = [("CORE_CORPORATE", core), ("BYOIP", byoip), ("LOCAL_CLOUD", local_cloud)]
        if service_overlay is not None:
            protected_layers.append(("VERIFIED_SERVICE_OVERLAY", service_overlay))
        for name, layer in protected_layers:
            expected = builder.subtract(builder.intervals(layer, version), builder.intervals(private, version))
            if name == "VERIFIED_SERVICE_OVERLAY":
                expected = builder.subtract(expected, builder.intervals(effective, version))
                expected = builder.subtract(expected, builder.intervals(admission, version))
            else:
                expected = builder.subtract(expected, mandatory_iv)
                if name == "LOCAL_CLOUD":
                    expected = builder.subtract(expected, builder.intervals(admission, version))
            missing = builder.subtract(expected, ru_i)
            losses[name] = {"eligible_addresses": str(builder.interval_size(expected)),
                            "missing_addresses": str(builder.interval_size(missing)),
                            "missing_cidrs": len(builder.networks_from_intervals(missing, version))}
            if missing:
                label = name if name in ("LOCAL_CLOUD", "VERIFIED_SERVICE_OVERLAY") else "CORE/BYOIP"
                raise ValueError(f"IPv{version} {label} coverage missing after mandatory exceptions: {name} {losses[name]}")
        core_part = builder.intersect(hard_direct, builder.intervals(corporate, version))
        shared_part = builder.subtract(
            builder.intersect(hard_direct, builder.intervals(shared, version)), core_part)
        other_part = builder.subtract(builder.subtract(hard_direct, core_part), shared_part)
        partition = {
            "CORE_CORPORATE": core_part,
            "SHARED_INFRA": shared_part,
            "OTHER": other_part,
        }
        if sum(builder.interval_size(p) for p in partition.values()) != builder.interval_size(hard_direct):
            raise ValueError(f"IPv{version} hard exception class partition mismatch")
        summary = {}
        for name, addresses in partition.items():
            # Exact, stable CIDR representation makes same-count address
            # substitutions visible in the release's existing quality report.
            cidrs = sorted(
                builder.networks_from_intervals(addresses, version),
                key=lambda net: (int(net.network_address), net.prefixlen),
            )
            canonical = "".join(f"{net}\n" for net in cidrs)
            summary[name] = {
                "addresses": builder.interval_size(addresses),
                "current_antifilter_ip": builder.interval_size(
                    builder.intersect(addresses, builder.intervals(current_ip, version))),
                "current_antifilter_subnet": builder.interval_size(
                    builder.intersect(addresses, builder.intervals(current_subnet, version))),
                "service_protected": builder.interval_size(
                    builder.intersect(addresses, builder.intervals(service, version))),
                "review_cidrs": [str(net) for net in cidrs],
                "review_cidrs_sha256": hashlib.sha256(canonical.encode("ascii")).hexdigest(),
            }
        result["families"][f"ipv{version}"] = {
            "hard_direct_overridden_addresses": builder.interval_size(hard_direct),
            "unprotected_hard_direct_addresses": 0,
            "classes": summary,
            "protected_coverage": losses,
        }
    return result


def format_quality_section(result: dict) -> str:
    lines = ["", REPORT_MARKER, "Status: PASS",
             "Inputs: this build's SHA256-verified manifest, GeoIP, and source sidecars",
             "Policy: PRIVATE and effective hard blocks excluded from DIRECT",
             "CORE, reviewed BYOIP and LOCAL_CLOUD may override external subnet masks; confirmed IP and Telegram remain mandatory",
             "LOCAL_CLOUD remains subject to explicit geographic admission exclusions",
             "Exception source membership does not prove a current regulator IP block"]
    for family, summary in result["families"].items():
        lines.append(f"{family}: hard_direct={summary['hard_direct_overridden_addresses']}"
                     ", unprotected=0")
        for name, fields in summary["protected_coverage"].items():
            lines.append(f"  PROTECTED_COVERAGE {name}: eligible={fields['eligible_addresses']}, missing_addresses={fields['missing_addresses']}, missing_cidrs={fields['missing_cidrs']}")
        for name, fields in summary["classes"].items():
            lines.append(f"  {name}: addresses={fields['addresses']}, "
                         f"current_ip_lst={fields['current_antifilter_ip']}, "
                         f"current_subnet_lst={fields['current_antifilter_subnet']}, "
                         f"service_protected={fields['service_protected']}, "
                         f"review_cidr_count={len(fields['review_cidrs'])}, "
                         f"review_cidrs_sha256={fields['review_cidrs_sha256']}")
            # No second audit artifact: this is the exact protected hard
            # address set in the existing published quality report. A summary
            # CIDR can represent adjacent hosts; it is NOT a new block rule.
            lines.extend(f"    OBSERVED_HARD_DIRECT {name} {cidr}"
                         for cidr in fields["review_cidrs"])
    lines.append("Observed CIDRs describe current DIRECT/hard overlaps, not blocks or approvals")
    lines.append("Unresolved source conflicts: audit-only; no automatic changes to DIRECT")
    return "\n".join(lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("geoip", "manifest", "quality", "hard", "effective", "core", "hydra",
                  "shared", "rir", "kyoresuas_v4", "kyoresuas_v6",
                  "kyoresuas_services", "w1zardz", "hxehex_ip", "escapingworm", "regional_origin_prefixes"):
        p.add_argument("--" + field.replace("_", "-"), type=Path, required=True)
    from validate_v41_telegram import PINNED_FEED, read_telegram_feed
    p.add_argument("--telegram-feed", type=Path, default=PINNED_FEED)
    p.add_argument("--current-subnet-feed", type=Path, required=True)
    p.add_argument("--confirmed-ip-records", type=Path, required=True)
    p.add_argument("--regional-admission-exclusions", type=Path, required=True)
    p.add_argument("--reviewed-ipv6-admission-exclusions", type=Path, required=True)
    p.add_argument("--reviewed-operator-prefixes", type=Path, required=True)
    p.add_argument("--temporary-retention", type=Path)
    p.add_argument("--verified-service-overlay", type=Path, default=BYOIP_PATH.parent / "v42-verified-service-overlay.tsv")
    p.add_argument("--global-guard-root", type=Path)
    p.add_argument("--ris-dir", type=Path)
    p.add_argument("--engine", choices=("python", "go"), default="python")
    p.add_argument("--bgp-index-dir", type=Path, default=None)
    inputs = p.add_mutually_exclusive_group()
    inputs.add_argument("--normalized", type=Path)
    inputs.add_argument("--base", type=Path)
    a = p.parse_args()
    if a.engine == "go" and a.bgp_index_dir is None:
        p.error("--bgp-index-dir is required when --engine=go")
    try:
        manifest = json.loads(a.manifest.read_text(encoding="utf-8"))
        check_manifest(manifest, a)
        categories = builder.parse_geoip_dat(a.geoip)
        if set(categories) != {"RU", "PRIVATE"}:
            raise ValueError("Expected GeoIP categories RU and PRIVATE only")
        temporary = builder.verify_temporary_retention_manifest(a.temporary_retention, manifest)
        builder.require_temporary_retention(temporary, builder.intervals(categories["RU"], 4), date.fromisoformat(manifest["review_as_of"]))
        regional_review = builder.parse_regional_admission_exclusions(a.regional_admission_exclusions)
        ipv6_review = verify_reviewed_ipv6_admission_manifest(a.reviewed_ipv6_admission_exclusions, manifest)
        if (manifest.get("regional_admission_exclusions", {}).get("records") != list(regional_review.values())
                or manifest.get("regional_admission_exclusions", {}).get("role") != ROLE
                or manifest.get("reviewed_ipv6_admission_exclusions", {}).get("role") != ROLE):
            raise ValueError("Missing exact foreign admission policy")
        reduced = bool(a.normalized)
        if reduced and a.global_guard_root is not None:
            from validate_v41_source_health import full_raw_inventory
            root = a.global_guard_root
            provenance = root / "geoip_RU_input_provenance.tsv"
            if manifest.get("input_provenance_sha256") != digest(provenance):
                raise ValueError("mandatory source provenance not bound to release gate")
            full_raw_inventory(root, root, root, root / "as-ip-blocks.tar.gz", provenance)
            print(json.dumps({"source_health": {"semantic_status": "STRUCTURE_CHECKED",
                                               "required": True}}, sort_keys=True))
        from v42_hold import verify_hold
        held = verify_hold(a.temporary_retention, manifest, reduced=reduced)
        hydra_raw = builder.parse_hydra_direct_whitelist(a.hydra)
        hydra = ({"hydra-direct": set(), "hydra-whitelist": set()} if reduced else hydra_raw)
        cdn = cdn_networks(verify_cdn_manifest(manifest))
        admission = builder.subtract_networks(
            set(regional_review) | set(ipv6_review), hydra["hydra-direct"], hydra["hydra-whitelist"], cdn)
        effective = builder.parse_cidr_file(a.effective)[0]
        core = builder.parse_cidr_file(a.core, allow_hosts=False)[0]
        byoip = set(read_byoip(BYOIP_PATH))
        if manifest.get("input_sha256", {}).get("reviewed_corporate_byoip") != digest(BYOIP_PATH):
            raise ValueError("corporate BYOIP registry hash mismatch")
        corporate_core = set(core)
        core |= byoip
        admission = builder.subtract_networks(admission, core)
        shared = builder.parse_cidr_file(a.shared, allow_hosts=False)[0]
        regions, _ = builder.parse_rir_tsv(a.rir)

        class CurrentFeeds:
            pass
        feed = CurrentFeeds()
        for field in ("kyoresuas_v4", "kyoresuas_v6", "kyoresuas_services",
                      "w1zardz", "escapingworm"):
            setattr(feed, field, getattr(a, field))
        sources, _, _ = builder.load_service_inputs(feed, reduced=reduced)
        service = literal_service_exceptions(
            regions, sources,
            w1zardz_literal_hosts=builder.original_w1zardz_hosts(a.w1zardz, sources["w1zardz-service-direct"]),
        )
        hard_rows = read_hard_sources(a.hard)
        verify_hard_evidence(hard_rows, a.current_subnet_feed, a.confirmed_ip_records)
        reviewed = builder.parse_reviewed_operator_prefixes(a.reviewed_operator_prefixes)
        regional_origins = builder.parse_cidr_file(a.regional_origin_prefixes, allow_hosts=False)[0]
        shared_admission = shared
        if reduced:
            from v42_shared_infra import verify_inputs as verify_origin_inputs
            evidence = verify_origin_inputs(a.regional_origin_prefixes.parent, manifest)
            regional_origins = evidence["regional"]
            shared_admission = evidence["cloud"]
        verified_overlay = None
        if reduced:
            from v42_service_overlay import read_overlay_registry, verify_overlay_manifest
            as_of = date.fromisoformat(manifest["review_as_of"])
            read_overlay_registry(a.verified_service_overlay, as_of=as_of)
            if a.global_guard_root is not None:
                verified_overlay = verify_overlay_manifest(
                    manifest, a.global_guard_root, a.ris_dir, registry_path=a.verified_service_overlay, as_of=as_of)
            elif "verified_service_overlay" in manifest:
                raise ValueError("verified service overlay manifest requires local BGP input verification")
            else:
                verified_overlay = set()
        unreachable = verify_unreachable_manifest(
            manifest, builder.union_networks(*regions.values()),
            regional_origins, core | shared_admission, set(reviewed) | (verified_overlay or set()))
        admission.update(builder.subtract_networks(unreachable, core))
        builder.assert_regional_admission_disjoint(categories["RU"], admission)
        builder.assert_reviewed_operator_coverage(
            categories["RU"], categories["PRIVATE"], effective, admission, reviewed
        )
        telegram = read_telegram_feed(a.telegram_feed)
        if manifest.get("telegram_official", {}).get("input_sha256") != digest(a.telegram_feed):
            raise ValueError("Official Telegram snapshot hash mismatch")
        from v41_corporate_priority import local_cloud_prefixes
        local_cloud = local_cloud_prefixes(a.regional_origin_prefixes)
        policy_path = BYOIP_PATH.parent / "geoip_RU_company_asn_policy.tsv"
        if manifest.get("input_sha256", {}).get("corporate_asn_policy") != digest(policy_path):
            raise ValueError("corporate ASN policy hash mismatch")
        if manifest.get("input_sha256", {}).get("routing_fixtures") != digest(BYOIP_PATH.parent / "v41-routing-fixtures.tsv"):
            raise ValueError("routing fixtures hash mismatch")
        if a.global_guard_root is not None:
            from v41_global_infrastructure_guard import verify
            if not (a.base or a.normalized) or a.ris_dir is None:
                raise ValueError("global guard gate requires base and retained RIS inputs")
            independent = builder.union_networks(*regions.values(), regional_origins, core, shared_admission,
                                                   local_cloud, *sources.values(), verified_overlay or set(),
                                                   hydra['hydra-whitelist'], set(reviewed), set(temporary), cdn)
            independent.update(ipaddress.ip_network(prefix) for prefix in builder.read_overrides())
            from v42_legacy_compat import check_contract, contract, load_inputs
            additions = independent | hydra["hydra-direct"] | held
            if a.normalized:
                base, _, legacy, _ = load_inputs(a.normalized, additions=additions, exclusions=effective | admission)
                check_contract(manifest, contract(a.normalized, base))
                if any(builder.intervals(base["PRIVATE"], v) != builder.intervals(categories["PRIVATE"], v) for v in (4, 6)):
                    raise ValueError("normalized PRIVATE mismatch")
            else:
                check_contract(manifest, {"base_v37_sha256": digest(a.base)})
                base = builder.parse_geoip_dat(a.base)
                legacy = builder.subtract_networks(base["RU"] | additions, categories["PRIVATE"], effective | admission)
            service_exact, service_resolver = builder.build_service_protection_masks(
                regions, sources, w1zardz_literal_hosts=builder.original_w1zardz_hosts(
                    a.w1zardz, sources["w1zardz-service-direct"]))
            if verified_overlay:
                service_resolver = set(builder.collapse(service_resolver | verified_overlay))
            verify(legacy, independent, categories["RU"], a.global_guard_root, a.ris_dir,
                   manifest["global_infrastructure_guard"],
                   unobserved_record=manifest["unobserved_non_regional_ipv6_guard"],
                   extra_protected=hydra["hydra-direct"] | hydra["hydra-whitelist"] | service_exact | service_resolver,
                   authoritative_core=reduced, engine=a.engine, bgp_index_dir=a.bgp_index_dir)
            print("GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS")
            guard = manifest["unobserved_non_regional_ipv6_guard"]
            print(f"UNOBSERVED_IPV6_GUARD: {guard['status_code']} reason={guard['reason_code'] or 'NONE'}")
            if guard["status_code"] == "SKIPPED":
                print(f"::warning::IPv6 guard skipped: {guard['reason_code']}")
        elif "global_infrastructure_guard" in manifest:
            raise ValueError("global guard inputs missing at release gate")
        result = inspect_policy(categories["RU"], categories["PRIVATE"], effective,
                                hard_rows, corporate_core, shared, service, telegram, local_cloud,
                                byoip=byoip, admission=admission, service_overlay=verified_overlay)

        original = a.quality.read_text(encoding="utf-8")
        if REPORT_MARKER in original:
            raise ValueError("release gate report marker already exists in quality report")
        guard_line = "\nGLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS\n" if a.global_guard_root is not None else ""
        a.quality.write_text(original.rstrip("\n") + "\n"
                             + format_quality_section(result) + guard_line, encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        print(f"Updated release quality report: {a.quality}")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        from validate_v41_source_health import SourceHealthError
        if isinstance(exc, SourceHealthError):
            print(json.dumps({"source_health": exc.report()}, sort_keys=True), flush=True)
        p.exit(1, f"ERROR: v41 pre-publication policy gate: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
