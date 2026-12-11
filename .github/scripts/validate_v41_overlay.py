#!/usr/bin/env python3
"""Independent v41 class-aware protobuf and block-precedence validator."""
from __future__ import annotations

import argparse
import csv
from datetime import date
import hashlib
import json
import ipaddress
from pathlib import Path

import build_v41_overlay as builder
from validate_v41_telegram import PINNED_FEED, read_telegram_feed
from v41_reviewed_ipv6_admission import verify_reviewed_ipv6_admission_manifest
from v41_reviewed_unreachable import DEFAULT_PATH as UNREACHABLE_PATH, read_reviewed
from v41_direct_admission import ROLE, cdn_networks, verify_cdn_manifest
from v41_corporate_byoip import read_registry as read_byoip
from v41_corporate_priority import compute_masks, read_mandatory, local_cloud_prefixes

BYOIP_PATH = Path(__file__).resolve().parent.parent / "data/v41-reviewed-corporate-byoip.tsv"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_hxehex_diagnostic_only(ru, independently_admitted, hxehex):
    """No address from the diagnostic feed may enter RU without another input."""
    for version in (4, 6):
        candidates = builder.intersect(builder.intervals(ru, version),
                                       builder.intervals(hxehex, version))
        if builder.subtract(candidates, builder.intervals(independently_admitted, version)):
            raise ValueError(f"HXEHEX-only admission in IPv{version} DIRECT")


def verify_unreachable_manifest(manifest, regional, origins, companies, reviewed):
    records = read_reviewed()
    if (manifest.get("input_sha256", {}).get("reviewed_unreachable") != sha256(UNREACHABLE_PATH)
            or manifest.get("reviewed_unreachable", {}).get("records") != list(records.values())):
        raise ValueError("Reviewed unreachable evidence provenance mismatch")
    protected = regional | origins | companies | reviewed
    candidates = {ipaddress.ip_network(prefix, strict=True) for prefix in records}
    mask = set()
    for version in (4, 6):
        remaining = builder.subtract(builder.intervals(candidates, version), builder.intervals(protected, version))
        mask.update(builder.networks_from_intervals(remaining, version))
    if manifest["reviewed_unreachable"].get("effective_cidrs") != len(mask):
        raise ValueError("Reviewed unreachable effective mask mismatch")
    for version in (4, 6):
        if builder.intersect(builder.intervals(mask, version), builder.intervals(protected, version)):
            raise ValueError("Reviewed unreachable mask intersects protected core")
    return mask


def verify_ipv6_admission_effect(ru, admitted, private, effective, regional, reviewed):
    """Check final IPv6 address space and measure removal against the no-IPv6-rule baseline."""
    def iv(networks):
        return builder.intervals(networks, 6)
    pre = builder.subtract(iv(admitted), iv(private))
    before = builder.subtract(builder.subtract(pre, iv(effective)), iv(regional))
    after = builder.subtract(before, iv(reviewed))
    if iv(ru) != after:
        raise ValueError("Reviewed IPv6 admission changed DIRECT outside the expected exact output")
    return builder.interval_size(builder.subtract(before, after))


def validate(args: argparse.Namespace) -> dict:
    decoded = builder.parse_geoip_dat(args.geoip)
    if set(decoded) != {"RU", "PRIVATE"}:
        raise ValueError(f"GeoIP must contain exactly RU and PRIVATE, got {sorted(decoded)}")

    blocked_union = builder.parse_cidr_file(args.blocked_union)[0]
    blocked_exact = builder.parse_cidr_file(args.blocked_exact)[0]
    blocked_resolved = builder.parse_cidr_file(args.blocked_resolved)[0]
    company_all = builder.parse_cidr_file(args.company_all, allow_hosts=False)[0]
    company_core = builder.parse_cidr_file(args.company_core, allow_hosts=False)[0]
    byoip = set(read_byoip(BYOIP_PATH))
    corporate = company_core | byoip
    shared = builder.parse_cidr_file(args.company_shared, allow_hosts=False)[0]
    regional_all = builder.parse_cidr_file(args.regional_origin_prefixes, allow_hosts=False)[0]
    regional_only = builder.subtract_networks(regional_all, company_all)
    # Reconstruct v41 DIRECT service masks from the pinned routing feeds.
    # The HXEHEX diagnostic input is hash-checked, not used for admission.
    class Inputs: pass
    feeds = Inputs()
    feeds.kyoresuas_v4 = args.kyoresuas_v4
    feeds.kyoresuas_v6 = args.kyoresuas_v6
    feeds.kyoresuas_services = args.kyoresuas_services
    feeds.w1zardz = args.w1zardz
    feeds.escapingworm = args.escapingworm
    telegram = read_telegram_feed(args.telegram_feed)
    service_sources, source_stats, _ = builder.load_service_inputs(feeds, reduced=bool(getattr(args, "normalized", None)))
    rir_resources, _ = builder.parse_rir_tsv(args.rir)
    regional_resources = builder.union_networks(*rir_resources.values())
    from v42_legacy_compat import load_inputs, contract, check_contract
    directory = getattr(args, "normalized", None)
    reduced = bool(directory)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    company_admission = company_all
    shared_protection = shared
    if reduced:
        from v42_shared_infra import verify_inputs as verify_origin_inputs
        evidence = verify_origin_inputs(args.regional_origin_prefixes.parent, manifest)
        regional_only = evidence["regional"]
        regional_all = regional_only
        company_admission = company_core | evidence["cloud"]
        shared_protection = builder.subtract_networks(evidence["cloud"], company_core)
    if directory:
        base, _, _, _ = load_inputs(directory)
        expected_contract = contract(directory, base)
        if any(builder.intervals(base["PRIVATE"], v) != builder.intervals(decoded["PRIVATE"], v) for v in (4, 6)):
            raise ValueError("normalized PRIVATE mismatch")
    else:
        base = builder.parse_geoip_dat(args.base)
        expected_contract = {"base_v37_sha256": sha256(args.base)}
    check_contract(manifest, expected_contract)
    if set(base) != {"RU", "PRIVATE"}:
        raise ValueError("Expected v37 base categories RU and PRIVATE")
    hydra_raw = builder.parse_hydra_direct_whitelist(args.hydra)
    hydra_sources = ({"hydra-direct": set(), "hydra-whitelist": set()} if reduced else hydra_raw)
    hydra_routes = hydra_sources["hydra-direct"] | hydra_sources["hydra-whitelist"]
    reviewed = set(builder.parse_reviewed_operator_prefixes(args.reviewed_operator_prefixes))
    verified_overlay = set()
    if reduced:
        from v42_service_overlay import DEFAULT_PATH as OVERLAY_DEFAULT_PATH, read_overlay_registry, verify_overlay_manifest
        overlay_path = getattr(args, "verified_service_overlay", None) or OVERLAY_DEFAULT_PATH
        as_of = date.fromisoformat(manifest["review_as_of"])
        overlay_registry = read_overlay_registry(overlay_path, as_of=as_of)
        if manifest.get("input_sha256", {}).get("verified_service_overlay") != sha256(overlay_path):
            raise ValueError("Verified service overlay input SHA-256 mismatch")
        if getattr(args, "global_guard_root", None) is not None:
            verified_overlay = verify_overlay_manifest(
                manifest, args.global_guard_root, args.ris_dir, registry_path=overlay_path, as_of=as_of)
        elif "verified_service_overlay" in manifest:
            raise ValueError("verified service overlay manifest requires local BGP input verification")
        if manifest.get("service_sources", {}).get("verified-service-overlay") != {
            "raw_files": [overlay_path.name],
            "valid_rows": len(overlay_registry),
            "unique_cidrs": len(verified_overlay),
            "input_sha256": sha256(overlay_path),
        }:
            raise ValueError("Verified service overlay source_stats mismatch")
    service_exact, service_resolver = builder.build_service_protection_masks(
        rir_resources, service_sources,
        w1zardz_literal_hosts=builder.original_w1zardz_hosts(args.w1zardz, service_sources["w1zardz-service-direct"]),
    )
    if verified_overlay:
        service_resolver = set(builder.collapse(service_resolver | verified_overlay))
    if company_core & shared or company_core | shared != company_all:
        raise ValueError("Company core/shared masks are not a disjoint exact partition")
    if any(builder.intervals(blocked_union, version) != builder.intervals(blocked_exact | blocked_resolved, version) for version in (4, 6)):
        raise ValueError("Approved blocked address-space union differs from exact + resolver sidecars")

    active_resolved = set() if reduced else blocked_resolved
    effective, _ = builder.class_aware_effective_block_set(
        blocked_exact, active_resolved, company_core, shared_protection, regional_only | regional_resources, service_exact, service_resolver,
        non_exempt=telegram, reviewed_operator_prefixes=reviewed,
    )
    resolved_only = builder.subtract_networks(blocked_resolved, blocked_exact | telegram)
    mandatory = read_mandatory(args.blocked_exact, telegram)
    local_cloud = local_cloud_prefixes(args.regional_origin_prefixes)
    protection = compute_masks(company_core, byoip, decoded["PRIVATE"], mandatory, effective, set(), local_cloud)
    effective = set(builder.collapse(protection["mandatory"] | protection["external_effective"]))
    output_blocked = builder.parse_cidr_file(args.effective_blocked)[0]
    if output_blocked != effective:
        raise ValueError("Published v41 effective block output differs from the class-aware policy calculation")

    regional_admission = builder.parse_regional_admission_exclusions(args.regional_admission_exclusions)
    ipv6_admission = verify_reviewed_ipv6_admission_manifest(args.reviewed_ipv6_admission_exclusions, manifest)
    cdn = cdn_networks(verify_cdn_manifest(manifest))
    unreachable = verify_unreachable_manifest(manifest, regional_resources, regional_all, company_admission | byoip, reviewed | verified_overlay)
    geography = set(regional_admission) | set(ipv6_admission)
    expected_conflicts = compute_masks(company_core, byoip, decoded["PRIVATE"], mandatory, blocked_exact | active_resolved | telegram, geography, local_cloud)["conflicts"]
    if manifest.get("corporate_priority_conflicts") != expected_conflicts:
        raise ValueError("corporate priority conflict provenance mismatch")
    exemptions = hydra_routes | cdn
    foreign = builder.subtract_networks(geography, exemptions, corporate)
    unreachable = builder.subtract_networks(unreachable, corporate)
    admission = foreign | unreachable
    builder.assert_regional_admission_disjoint(decoded["RU"], admission)
    builder.assert_reviewed_operator_coverage(decoded["RU"], decoded["PRIVATE"], effective, admission, reviewed)
    for version in (4, 6):
        ru_iv = builder.intervals(decoded["RU"], version)
        private_iv = builder.intervals(decoded["PRIVATE"], version)
        blocked_iv = builder.intervals(output_blocked, version)
        exact_iv = builder.intervals(effective, version)
        admission_iv = builder.intervals(admission, version)
        core_iv = builder.intervals(corporate, version)
        shared_iv = builder.intervals(shared_protection, version)
        regional_iv = builder.intervals(regional_only | regional_resources, version)
        service_resolver_iv = builder.intervals(service_resolver, version)
        if builder.intersect(ru_iv, private_iv):
            raise ValueError(f"RU intersects PRIVATE in IPv{version}")
        if builder.intersect(ru_iv, blocked_iv):
            raise ValueError(f"RU intersects effective blocked set in IPv{version}")

        core_expected = builder.subtract(core_iv, private_iv)
        core_missing = builder.subtract(builder.subtract(builder.subtract(core_expected, exact_iv), admission_iv), ru_iv)
        if core_missing:
            raise ValueError(f"CORE_CORPORATE prefix coverage lost in IPv{version}")

        shared_expected = builder.subtract(shared_iv, private_iv)
        shared_expected = builder.subtract(shared_expected, exact_iv)
        shared_missing = builder.subtract(builder.subtract(shared_expected, admission_iv), ru_iv)
        if shared_missing:
            raise ValueError(f"SHARED_INFRA resolver-only protection coverage lost in IPv{version}")
        regional_expected = builder.subtract(regional_iv, private_iv)
        regional_expected = builder.subtract(regional_expected, exact_iv)
        if builder.subtract(builder.subtract(regional_expected, admission_iv), ru_iv):
            raise ValueError(f"RIR RU+BY+KZ selected origin resolver-only protection lost in IPv{version}")
        service_expected = builder.subtract(service_resolver_iv, private_iv)
        service_expected = builder.subtract(service_expected, exact_iv)
        if builder.subtract(builder.subtract(service_expected, admission_iv), ru_iv):
            raise ValueError(f"Verified RU service protection lost in IPv{version}")

        # A shared provider may overlap an exact/legacy hard block, but no
        # resolver-only candidate may remain blocked inside a shared prefix.
        blocked_shared = builder.intersect(blocked_iv, shared_iv)
        allowed_shared_hard = builder.intersect(blocked_shared, exact_iv)
        if builder.subtract(blocked_shared, allowed_shared_hard):
            raise ValueError(f"Effective block intersects SHARED_INFRA outside exact/legacy hard blocks in IPv{version}")

    temporary = builder.verify_temporary_retention_manifest(getattr(args, "temporary_retention", None), manifest)
    builder.require_temporary_retention(temporary, builder.intervals(decoded["RU"], 4), date.fromisoformat(manifest["review_as_of"]))
    from v42_hold import verify_hold
    held = verify_hold(getattr(args, "temporary_retention", None), manifest, reduced=reduced)
    hxehex, hxehex_stats, _ = builder.load_hxehex_diagnostics(None if directory else args.hxehex_ip)
    excluded = builder.read_w1zardz_exclusions(builder.W1ZARDZ_EXCLUSIONS)
    independently_admitted = builder.union_networks(
        base["RU"], regional_resources, regional_all, company_admission, reviewed, set(temporary), byoip,
        *service_sources.values(), verified_overlay, hydra_routes, cdn,
    )
    eligible = independently_admitted | held
    assert_hxehex_diagnostic_only(decoded["RU"], eligible, hxehex)
    if builder.intersect(builder.intervals(excluded, 4),
                         builder.intervals(service_sources["w1zardz-service-direct"], 4)):
        raise ValueError("Excluded gaming address still present in W1ZARDZ admission")
    assert_no_w1zardz_only_gaming_routes(decoded["RU"], eligible, excluded)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if (manifest.get("input_sha256", {}).get("w1zardz_direct") != sha256(args.w1zardz)
            or manifest.get("input_sha256", {}).get("w1zardz_gaming_exclusions") != sha256(builder.W1ZARDZ_EXCLUSIONS)
            or manifest.get("service_sources", {}).get("w1zardz-service-direct") != source_stats["w1zardz-service-direct"]):
        raise ValueError("W1ZARDZ source/exclusion provenance mismatch")
    global_mask = set()
    if getattr(args, "global_guard_root", None) is not None:
        from v41_global_infrastructure_guard import verify
        independent = builder.union_networks(regional_resources, regional_all, company_admission, reviewed,
                                               set(temporary), byoip, local_cloud, *service_sources.values(),
                                               verified_overlay, hydra_sources['hydra-whitelist'], cdn)
        independent.update(ipaddress.ip_network(prefix) for prefix in builder.read_overrides())
        legacy = builder.subtract_networks(eligible, decoded["PRIVATE"], output_blocked | admission)
        global_mask = verify(legacy, independent, decoded["RU"], args.global_guard_root, args.ris_dir,
                             manifest["global_infrastructure_guard"],
                             unobserved_record=manifest["unobserved_non_regional_ipv6_guard"],
                             extra_protected=hydra_routes | service_exact | service_resolver,
                             authoritative_core=reduced,
                             engine=getattr(args, "engine", "python"),
                             bgp_index_dir=getattr(args, "bgp_index_dir", None))
    elif "global_infrastructure_guard" in manifest:
        raise ValueError("global guard manifest requires local input verification")
    # The exact verified Global Guard mask is part of DIRECT eligibility.
    expected_hydra = builder.subtract_networks(hydra_routes, decoded["PRIVATE"], output_blocked | admission | global_mask)
    for version in (4, 6):
        if builder.subtract(builder.intervals(expected_hydra, version), builder.intervals(decoded["RU"], version)):
            raise ValueError(f"Hydra DIRECT/WHITELIST IPv{version} eligible coverage missing")
    expected_direct_role = "advisory-only" if reduced else "global-guard-filterable-routing-intent"
    if getattr(args, "global_guard_root", None) is not None and manifest["hydra_routing_intent"].get("direct_role") != expected_direct_role:
        raise ValueError("Hydra DIRECT guard role missing")
    for version in (4, 6):
        expected = builder.subtract(builder.intervals(eligible, version), builder.intervals(decoded["PRIVATE"], version))
        expected = builder.subtract(expected, builder.intervals(output_blocked | admission | global_mask, version))
        if expected != builder.intervals(decoded["RU"], version):
            raise ValueError(f"DIRECT IPv{version} differs from exact reachability policy")
    if (manifest.get("regional_admission_exclusions", {}).get("role") != ROLE
            or manifest.get("reviewed_ipv6_admission_exclusions", {}).get("role") != ROLE):
        raise ValueError("Missing exact foreign admission policy")
    geography_counts = {}
    for version in (4, 6):
        # Account for carved HOLD space too, without granting independent protection.
        available = builder.subtract(builder.intervals(eligible, version), builder.intervals(decoded["PRIVATE"], version))
        available = builder.subtract(available, builder.intervals(output_blocked, version))
        clean = builder.subtract(available, builder.intervals(unreachable, version))
        geography_counts[f"ipv{version}"] = builder.interval_size(
            builder.intersect(clean, builder.intervals(foreign, version)))
        without_geography = builder.subtract(available, builder.intervals(foreign, version))
        removed = builder.interval_size(builder.intersect(without_geography, builder.intervals(unreachable, version)))
        if manifest["reviewed_unreachable"]["removed_after_other_policy"][f"ipv{version}"] != removed:
            raise ValueError(f"Reviewed unreachable IPv{version} removal count mismatch")
    if (manifest["regional_admission_exclusions"].get("removed_after_block_policy")
            != {"ipv4": geography_counts["ipv4"], "ipv6": 0}
            or manifest["reviewed_ipv6_admission_exclusions"].get("removed_after_block_policy")
            != {"ipv6": geography_counts["ipv6"]}):
        raise ValueError("Foreign admission removal counts do not match the actual policy")

    hxehex_info = manifest.get("diagnostic_sources", {}).get("hxehex-mobile-hosts", {})
    if (manifest.get("input_sha256", {}).get("hxehex_ipwhitelist") != (None if directory else sha256(args.hxehex_ip))
            or hxehex_info.get("role") != "diagnostic-only"
            or hxehex_info.get("status") != hxehex_stats["status"]
            or hxehex_info.get("unique_cidrs") != len(hxehex)
            or "hxehex-mobile-hosts" in manifest.get("service_sources", {})):
        raise ValueError("HXEHEX diagnostic source provenance mismatch")
    _, ipsum_stats = builder.parse_ipsum(args.ipsum)
    if (manifest.get("input_sha256", {}).get("antifilter_ipsum") != sha256(args.ipsum)
            or manifest.get("diagnostic_sources", {}).get("antifilter-ipsum") != {
                **ipsum_stats, "role": "diagnostic-only"
            }):
        raise ValueError("Antifilter ipsum diagnostic source provenance mismatch")
    if (manifest.get("input_sha256", {}).get("regional_admission_exclusions") != sha256(args.regional_admission_exclusions)
            or manifest.get("regional_admission_exclusions", {}).get("records") != list(regional_admission.values())):
        raise ValueError("Regional admission exclusion provenance mismatch")
    if manifest.get("input_sha256", {}).get("reviewed_operator_prefixes") != sha256(args.reviewed_operator_prefixes):
        raise ValueError("Reviewed operator prefix input SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("hydra_geoip") != sha256(args.hydra):
        raise ValueError("Hydra input SHA-256 mismatch")
    if manifest.get("hydra_routing_intent", {}).get("input_sha256") != sha256(args.hydra):
        raise ValueError("Hydra provenance SHA-256 mismatch")
    expected_whitelist_role = "advisory-only" if reduced else "routing-intent"
    hydra_report = builder.hydra_reporting(
        hydra_raw, hydra_sources, expected_hydra, decoded["RU"], reduced=reduced,
    )
    if (manifest.get("safety", {}).get("hydra_direct_whitelist_added_without_block_exemption")
            is not hydra_report["added_without_block_exemption"]
            or any(manifest["hydra_routing_intent"].get(key) != value for key, value in hydra_report.items())
            or manifest["hydra_routing_intent"].get("whitelist_role") != expected_whitelist_role
            or manifest.get("service_sources", {}).get("operator-whitelist", {}).get("role")
            != (None if directory else "operator-routing-intent")
            or manifest["hydra_routing_intent"].get("combined_eligible_address_space")
            != builder.addr_counts(expected_hydra)):
        raise ValueError("DIRECT/WHITELIST policy provenance mismatch")
    if manifest.get("output_sha256") != sha256(args.geoip):
        raise ValueError("Manifest output SHA-256 does not match GeoIP protobuf")
    if manifest.get("input_sha256", {}).get("corporate_company_asn_origin_prefixes") != sha256(args.company_all):
        raise ValueError("Manifest all-company prefix SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("corporate_core_prefixes") != sha256(args.company_core):
        raise ValueError("Manifest CORE_CORPORATE prefix SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("shared_infrastructure_prefixes") != sha256(args.company_shared):
        raise ValueError("Manifest SHARED_INFRA prefix SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("blocked_exact_and_legacy") != sha256(args.blocked_exact):
        raise ValueError("Manifest exact/legacy block SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("blocked_resolver_only") != sha256(args.blocked_resolved):
        raise ValueError("Manifest resolver-only block SHA-256 mismatch")
    if manifest.get("input_sha256", {}).get("regional_origin_prefixes") != sha256(args.regional_origin_prefixes):
        raise ValueError("Manifest selected regional origin SHA-256 mismatch")

    if manifest.get("telegram_official") != {"cidrs": len(telegram), "input_sha256": sha256(args.telegram_feed)}:
        raise ValueError("Manifest official Telegram snapshot mismatch")

    if manifest.get("input_sha256", {}).get("reviewed_corporate_byoip") != sha256(BYOIP_PATH):
        raise ValueError("corporate BYOIP registry hash mismatch")
    policy_path = BYOIP_PATH.parent / "geoip_RU_company_asn_policy.tsv"
    if manifest.get("input_sha256", {}).get("corporate_asn_policy") != sha256(policy_path):
        raise ValueError("corporate ASN policy hash mismatch")
    if manifest.get("input_sha256", {}).get("routing_fixtures") != sha256(BYOIP_PATH.parent / "v41-routing-fixtures.tsv"):
        raise ValueError("routing fixtures hash mismatch")
    safety = manifest.get("safety", {})
    required_flags = {
        "private_precedence_applied": True,
        "official_telegram_precedes_all_direct_exceptions": True,
        "confirmed_ip_subnet_precedes_all_direct_exceptions": True,
        "shared_infrastructure_prefixes_exempt_from_resolver_layer_only": False,
        "rkn_exact_ip_and_subnet_blocks_apply_to_shared_infrastructure": False,
        "legacy_v38_reclassification_preserves_approved_union": True,
        "rir_rukzby_selected_origin_resolver_protected": True,
        "all_direct_protection_masks_are_resolver_only": False,
        "private_precedence_over_all_exceptions": True,
        "ipsum_24_auto_carved": False,
    }
    for key, expected in required_flags.items():
        if safety.get(key) is not expected:
            raise ValueError(f"Missing or incorrect v41 policy safety flag: {key}={safety.get(key)!r}")

    ipsum_carved = manifest.get("blocked", {}).get("ipsum_auto_carved")
    if ipsum_carved is not False:
        raise ValueError("v41 must keep ipsum /24 summaries review-only")

    countries = set()
    with args.rir.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            countries.add(row["country"])
    if countries != {"RU", "BY", "KZ"}:
        raise ValueError(f"RIR resource inventory country set mismatch: {countries}")

    quality = args.quality.read_text(encoding="utf-8")
    for marker in (
        "CORE_CORPORATE",
        "SHARED_INFRA",
        "Antifilter ipsum REVIEW-ONLY IPv4 /24 prefixes",
        "Regional registration alone does not imply corporate ownership",
    ):
        if marker not in quality:
            raise ValueError(f"v41 quality report missing policy marker: {marker}")

    report = {
        "geoip_bytes": args.geoip.stat().st_size,
        "geoip_sha256": sha256(args.geoip),
        "ru_cidrs": len(decoded["RU"]),
        "private_cidrs": len(decoded["PRIVATE"]),
        "approved_blocked_prefixes": len(blocked_union),
        "effective_blocked_prefixes": len(output_blocked),
        "exact_hard_prefixes": len(blocked_exact),
        "resolver_only_prefixes": len(resolved_only),
        "company_prefixes": len(company_all),
        "core_company_prefixes": len(company_core),
        "shared_infrastructure_prefixes": len(shared),
        "regional_additional_origin_prefixes": len(regional_only),
        "verified_service_exact_hosts": len(service_exact),
        "verified_service_resolver_prefixes": len(service_resolver),
        "hydra_direct_prefixes": len(hydra_raw["hydra-direct"]),
        "hydra_whitelist_prefixes": len(hydra_raw["hydra-whitelist"]),
        "status": "VALID",
    }
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return report

def assert_no_w1zardz_only_gaming_routes(ru, independently_admitted, excluded):
    overlap = builder.intersect(builder.intervals(ru, 4), builder.intervals(excluded, 4))
    if builder.subtract(overlap, builder.intervals(independently_admitted, 4)):
        raise ValueError("W1ZARDZ-only gaming address still present in IPv4 DIRECT")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "geoip", "hydra", "blocked_union", "blocked_exact", "blocked_resolved",
        "company_all", "company_core", "company_shared", "regional_origin_prefixes",
        "kyoresuas_v4", "kyoresuas_v6", "kyoresuas_services", "w1zardz",
        "hxehex_ip", "escapingworm", "effective_blocked", "ipsum",
        "manifest", "quality", "rir", "regional_admission_exclusions", "reviewed_operator_prefixes",
        "reviewed_ipv6_admission_exclusions",
    ):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--normalized", type=Path)
    inputs.add_argument("--base", type=Path)
    parser.add_argument("--telegram-feed", type=Path, default=PINNED_FEED)
    parser.add_argument("--temporary-retention", type=Path)
    parser.add_argument("--verified-service-overlay", type=Path, default=BYOIP_PATH.parent / "v42-verified-service-overlay.tsv")
    parser.add_argument("--global-guard-root", type=Path)
    parser.add_argument("--ris-dir", type=Path)
    parser.add_argument("--engine", choices=("python", "go"), default="python")
    parser.add_argument("--bgp-index-dir", type=Path, default=None)
    args = parser.parse_args()
    if args.engine == "go" and args.bgp_index_dir is None:
        parser.error("--bgp-index-dir is required when --engine=go")
    try:
        validate(args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
