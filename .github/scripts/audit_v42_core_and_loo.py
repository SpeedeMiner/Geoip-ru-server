#!/usr/bin/env python3
"""Diagnostic-only frozen policy replay. Never writes a client rule set."""
import argparse
import csv
from collections import defaultdict, Counter
from datetime import date
import ipaddress
import json
from pathlib import Path
from types import SimpleNamespace

import build_v41_overlay as b
from audit_v41_direct_provenance import split_evidence
from build_rir_rukzby_prefixes import parse_resource
from prepare_blocked_sources_v41 import read_feed
from v41_corporate_byoip import read_registry
from v41_corporate_priority import compute_masks, read_mandatory, local_cloud_prefixes
from v41_global_infrastructure_guard import mask_from_evidence, REGISTRY
from v41_global_infrastructure_shadow import all_origins, origin_evidence
from v41_riswhois import parse_dump, verify_bundle, MIN_PEERS
from v41_unobserved_ipv6_guard import load_rir, load_ipverse, load_ris, select, RIRS
from v42_geoip_admission import classify, read_prefixes
from v42_legacy_compat import reconstruct, overlap
from v42_normalized_inputs import NormalizedInputs
from validate_v41_routing_matrix import read_fixtures

PRODUCTION_SHA = "6ca942f3dd9d25bf968404ea1a0ed126fd19e0fcb3bcb2ac6b6ef71917d02a4f"
REGIONAL = {"RU", "BY", "KZ"}
LOO = {
    "Hydra DIRECT": {"hydra-direct"},
    "Hydra WHITELIST": {"hydra-whitelist"},
    "W1ZARDZ": {"w1zardz-service-direct"},
    "Kyoresuas Standard": {"kyoresuas-standard"},
    "Escapingworm": {"operator-whitelist"},
    "Grimbird + Davoyan": {"grimbird", "davoyan"},
    "v2fly": {"v2fly"},
    "Loyalsoldier RU/BY": {"loyalsoldier", "loyalsoldier-by"},
    "RIR RU/BY/KZ": {"rir"},
    "Temporary retention": {"retention"},
    "Reviewed operator prefixes": {"reviewed"},
}


def stats(nets):
    canonical = b.collapse(nets)
    return {f"ipv{v}": {"addresses": sum(n.num_addresses for n in canonical if n.version == v),
                       "cidrs": sum(n.version == v for n in canonical)}
            for v in (4, 6)} | {"ipv4_25_32": sum(n.version == 4 and n.prefixlen >= 25 for n in canonical)}


def metrics(nets, private, fixtures):
    result = stats(nets)
    result["dat_bytes"] = len(b.encode_geoip({"PRIVATE": private, "RU": nets}))
    failures = []
    for row in fixtures:
        ip = ipaddress.ip_address(row["address"])
        actual = ("PRIVATE" if any(n.version == ip.version and ip in n for n in private)
                  else "DIRECT" if any(n.version == ip.version and ip in n for n in nets)
                  else "PROXY")
        if actual != row["expected"]:
            failures.append({"service": row["service"], "address": str(ip),
                             "expected": row["expected"], "actual": actual})
    result["golden"] = {"pass": len(fixtures) - len(failures), "total": len(fixtures), "failures": failures}
    return result


def labelled_resolver(path):
    rows = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        value, _, label = line.partition("# sources=")
        if not label:
            raise ValueError("missing resolver provenance")
        net = ipaddress.ip_network(value.strip())
        rows[net] = set(label.split(","))
    return rows


def classify_baskets(resolver, hard, advisory):
    # Disjoint priority: hard, live ip.lst, live ipresolve.lst, historical-only,
    # historical overlapping advisory. Membership uses exact address space.
    historical = b.subtract_networks(
        {n for n, labels in resolver.items() if any(s.startswith("v38-") for s in labels)},
        hard, {n for n, labels in resolver.items() if "antifilter-ip.lst" in labels or
              "antifilter-ipresolve.lst" in labels})
    three = b.subtract_networks(
        {n for n, labels in resolver.items() if "antifilter-ipresolve.lst" in labels},
        hard, {n for n, labels in resolver.items() if "antifilter-ip.lst" in labels})
    five = overlap(historical, advisory)
    four = b.subtract_networks(historical, five)
    return {"basket3": three, "basket4": four, "basket4+5": four | five}


def country_indexes(root):
    groups = defaultdict(set)
    for name in RIRS.values():
        for line in (root / name).read_text(encoding="utf-8-sig").splitlines():
            fields = line.strip().split("|")
            if len(fields) < 7 or fields[2] not in {"ipv4", "ipv6"}:
                continue
            _, country, kind, start, value, _, status = fields[:7]
            if status not in {"allocated", "assigned", "legacy", "reserved", "available"}:
                raise ValueError("unknown RIR status " + status)
            label = country.upper() if len(country) == 2 and country.isalpha() else "RIR_NO_COUNTRY"
            for prefix in parse_resource(country, kind, start, value):
                groups[label].add(ipaddress.ip_network(prefix))
    return groups


def partition(nets, layers):
    result = {"ipv4": {}, "ipv6": {}}
    for v in (4, 6):
        scope = b.intervals(nets, v)
        clipped = {k: b.intersect(scope, b.intervals(rows, v)) for k, rows in layers.items()}
        for lo, hi, labels in split_evidence(scope, clipped):
            label = "+".join(labels) or "OUTSIDE"
            family = result[f"ipv{v}"]
            family[label] = family.get(label, 0) + hi - lo + 1
        if sum(result[f"ipv{v}"].values()) != b.interval_size(scope):
            raise ValueError("attribution does not reconcile")
    return result


def bgp_partition(nets, strong, weak, ipverse):
    result = {}
    for v in (4, 6):
        scope = b.intervals(nets, v)
        groups = {}
        for name, idx in (("RIS_GE_5", strong[v]), ("RIS_1_4", weak[v]), ("IPVERSE_ONLY", ipverse[v])):
            hit = b.intersect(scope, idx)
            groups[name] = b.interval_size(hit)
            scope = b.subtract(scope, idx)
        groups["UNOBSERVED_BOTH"] = b.interval_size(scope)
        result[f"ipv{v}"] = groups
    return result


def origin_partitions(scope, archive, ris_tables):
    # Attribute by longest-prefix evidence across both pinned inventories.
    # Equal-length MOAS is retained as a joint bucket; never guess a single owner.
    evidence = {4: defaultdict(list), 6: defaultdict(list)}
    metadata = {}
    scope_i = {v: b.intervals(scope, v) for v in (4, 6)}

    def add(asn, net):
        v = net.version
        if v == 6 and net.prefixlen < 12:
            return
        parts = b.intersect_one_range(int(net.network_address), int(net.broadcast_address), scope_i[v])
        if parts:
            evidence[v][(net.prefixlen, asn)].extend(parts)

    for asn, nets, meta in all_origins(archive):
        metadata[asn] = meta or {}
        for net in nets:
            add(asn, net)
    for v, table in ris_tables.items():
        for net, origins in table.items():
            for asn, peers in origins.items():
                if peers > 0:
                    add(asn, net)
    partitions = {}
    for v in (4, 6):
        # Use numeric prefix length in label; split_evidence sorts labels only.
        layers = {f"{bits}:{asn}": b.normalize_interval_union(values)
                  for (bits, asn), values in evidence[v].items()}
        groups = defaultdict(list)
        for lo, hi, labels in split_evidence(scope_i[v], layers):
            parsed = [tuple(map(int, key.split(":"))) for key in labels]
            best = max((bits for bits, _ in parsed), default=-1)
            ids = tuple(sorted(asn for bits, asn in parsed if bits == best))
            groups[ids].append((lo, hi))
        partitions[v] = {k: b.normalize_interval_union(rows) for k, rows in groups.items()}
    return partitions, metadata


def top_origins(nets, partitions, metadata, guard_asns, limit):
    result = {}
    for v in (4, 6):
        scope = b.intervals(nets, v)
        counts = []
        for ids, rows in partitions[v].items():
            count = b.interval_size(b.intersect(scope, rows))
            if not count:
                continue
            members = []
            for asn in ids:
                meta = metadata.get(asn, {})
                country = str(meta.get("countryCode") or "UNKNOWN").upper()
                members.append({"asn": asn, "owner": meta.get("description") or meta.get("handle") or "UNKNOWN",
                                "country": country, "global_guard": asn in guard_asns,
                                "classification": "regional-ASN" if country in REGIONAL else
                                "foreign-outside-guard-review" if country != "UNKNOWN" and asn not in guard_asns
                                else "unclassified"})
            counts.append({"origins": members, "addresses": count,
                           "evidence": "MOAS" if len(ids) > 1 else "single-origin" if ids else "no-origin"})
        counts.sort(key=lambda r: -r["addresses"])
        if sum(r["addresses"] for r in counts) != b.interval_size(scope):
            raise ValueError("origin attribution does not reconcile")
        result[f"ipv{v}"] = counts[:limit]
    return result


def run(root, normalized, out):
    root, normalized, out = root.resolve(), normalized.resolve(), out.resolve()
    if out.is_relative_to(root) or root.is_relative_to(out):
        raise ValueError("audit output must be outside frozen replay root")
    out.mkdir(parents=True, exist_ok=False)
    data = root / ".github/data"
    ris_dir = root / "ris"
    production_path = root / "geoip_RU.dat"
    if b.sha256(production_path.read_bytes()) != PRODUCTION_SHA:
        raise ValueError("not frozen production #458")
    production = b.parse_geoip_dat(production_path)
    reader = NormalizedInputs(normalized)
    private = set(reader.private())
    if private != production["PRIVATE"]:
        raise ValueError("PRIVATE mismatch")
    source_groups = defaultdict(set)
    source_roles = {}
    geo_sources = {}
    for (source, category), row in reader.index.items():
        role = classify(source, category, True)
        if role not in {"trusted", "grimbird", "davoyan"}:
            continue
        nets = set(reader.load(source, category))
        source_groups[source].update(nets)
        source_roles[source] = role
        filename = {"loyalsoldier": "loyalsoldier-ru.dat", "loyalsoldier-by": "loyalsoldier-by.dat"}.get(source, source + "-geoip.dat")
        geo_sources[source, category] = (f"base-input:{filename}:{category.upper()}", nets)

    def p(name):
        return root / name

    def read(name):
        return read_prefixes(p(name))

    asn = read("geoip_RU_BY_KZ_asn_bgp_prefixes.txt")
    legacy_rir = read("geoip_RU_rir_registered_prefixes.txt")
    rir, _ = b.parse_rir_tsv(p("geoip_RU_BY_KZ_rir_registered_prefixes.tsv"))
    company = read("geoip_RU_company_asn_bgp_prefixes.txt")
    core = read("geoip_RU_company_asn_core_bgp_prefixes.txt")
    shared = read("geoip_RU_shared_infrastructure_bgp_prefixes.txt")
    regional = b.subtract_networks(read("geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"), company)
    cloud = local_cloud_prefixes(p("geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"))
    byoip = set(read_registry(data / "v41-reviewed-corporate-byoip.tsv"))
    static = {ipaddress.ip_network(k) for k in b.read_overrides()}
    reviewed = set(b.parse_reviewed_operator_prefixes(data / "v41-reviewed-operator-prefixes.tsv"))
    temporary = set(b.read_temporary_retention(data / "v41-temporary-release-retention.tsv"))
    cdn = b.cdn_networks(b.read_cdn())
    unreachable = b.read_unreachable()
    geography = set(b.parse_regional_admission_exclusions(data / "v41-regional-admission-exclusions.tsv"))
    geography |= set(b.read_reviewed_ipv6_admission(data / "v41-reviewed-ipv6-admission-exclusions.tsv"))
    telegram = b.read_telegram_feed(p("telegram-official-cidrs.txt"))
    hard_path = p("geoip_RU_blocked_ip_exact_and_legacy_hard.txt")
    hard = b.parse_blocked_base(hard_path)
    mandatory = read_mandatory(hard_path, telegram)
    resolver_path = p("geoip_RU_blocked_ipresolve_resolver_only.txt")
    resolver = b.parse_blocked_base(resolver_path)
    service_args = SimpleNamespace(kyoresuas_v4=p("kyoresuas-ru-standard-ipv4.txt"),
        kyoresuas_v6=p("kyoresuas-ru-standard-ipv6.txt"), kyoresuas_services=p("kyoresuas-services.json"),
        w1zardz=p("w1zardz-ru-ipv4.txt"), escapingworm=p("escapingworm-operator-cidr.txt"))
    services, _, _ = b.load_service_inputs(service_args)
    w_hosts = b.original_w1zardz_hosts(service_args.w1zardz, services["w1zardz-service-direct"])
    hydra = b.parse_hydra_direct_whitelist(p("hydra-geoip.dat"))
    def feed(name):
        rows, _, _ = read_feed(p(name), name)
        return {ipaddress.ip_network(row) for row in rows}

    refilter = feed("refilter-ipsum.lst")
    advisory = refilter | feed("antifilter-community.lst") | feed("antifilter-ipsum.lst")
    baskets = classify_baskets(labelled_resolver(resolver_path), hard | telegram, advisory)
    with p("geoip_RU_input_provenance.tsv").open() as f:
        provenance = list(csv.DictReader(f, delimiter="\t"))
    review_as_of = date.fromisoformat(json.loads(p("geoip_RU_v41_manifest.json").read_text())["review_as_of"])
    fixtures = read_fixtures(data / "v41-routing-fixtures.tsv", as_of=review_as_of,
                             telegram_feed=p("telegram-official-cidrs.txt"))
    golden = {ipaddress.ip_network(row["address"]) for row in fixtures if row["evidence_type"] != "SNAPSHOT_POLICY"}
    rir_index, foreign_index = load_rir(root, provenance)
    ip6 = load_ipverse(root, provenance)
    ris6, _ = load_ris(ris_dir)
    global_bgp = read("geoip_RU_global_bgp_prefixes.txt")
    ipverse = {v: b.intervals(global_bgp, v) for v in (4, 6)}
    ipverse[6] = ip6
    ris_meta = verify_bundle(ris_dir / "v41-riswhois-inputs.tar.gz")
    if any(ris_meta["sources"][str(v)]["status"] != "available" for v in (4, 6)):
        raise ValueError("both RIS families required for full audit")
    maximum = b.union_networks(asn, company, regional, byoip, static, reviewed, temporary, cdn,
        *rir.values(), *source_groups.values(), *services.values(), *hydra.values())
    max_i = {v: b.intervals(maximum, v) for v in (4, 6)}
    ris_tables = {}
    for v in (4, 6):
        ris_tables[v], _ = parse_dump(ris_dir / f"riswhoisdump.IPv{v}.gz", v,
            retain=lambda n, a: bool(b.intersect_one_range(int(n.network_address), int(n.broadcast_address), max_i[n.version])))
    strong, weak = {}, {}
    for v, table in ris_tables.items():
        strong[v] = b.intervals((n for n, origins in table.items() if (v == 4 or n.prefixlen >= 12)
                                 and any(x >= MIN_PEERS for x in origins.values())), v)
        weak[v] = b.intervals((n for n, origins in table.items() if (v == 4 or n.prefixlen >= 12)
                               and any(0 < x < MIN_PEERS for x in origins.values())), v)
    observed = b.union_networks(*(b.networks_from_intervals(
        b.normalize_interval_union(ipverse[v], strong[v], weak[v]), v) for v in (4, 6)))
    providers, _, ambiguity, _, _ = origin_evidence(p("as-ip-blocks.tar.gz"), REGISTRY, maximum, ris_dir,
                                                    active=True, scoped=True)
    provider = b.union_networks(*providers.values())

    def scenario(disabled=frozenset(), *, core_only=False, observed_rir=False, remove_blocks=frozenset()):
        rr = {k: (set() if "rir" in disabled else overlap(v, observed) if observed_rir else v) for k, v in rir.items()}
        regional_union = b.union_networks(*rr.values())
        groups = {key: set() for key in ("trusted", "grimbird", "davoyan", "digne", "golukon")}
        geo = {}
        if not core_only:
            for source, nets in source_groups.items():
                if source not in disabled:
                    groups[source_roles[source]].update(nets)
            for (source, _), (label, nets) in geo_sources.items():
                if source not in disabled:
                    geo.setdefault(label, set()).update(nets)
        legacy = set() if "rir" in disabled or core_only else legacy_rir
        base = reconstruct(groups, private, asn | static, legacy, set(), single_pass=True)["P05"]
        service = {key: set() if core_only or key in disabled else nets for key, nets in services.items()}
        h = {key: set() if core_only or key in disabled else nets for key, nets in hydra.items()}
        h_union = b.union_networks(*h.values())
        op = set() if "reviewed" in disabled else reviewed
        tmp = set() if core_only or "retention" in disabled else temporary
        cdn_hosts = set() if core_only else cdn
        exact, service_resolver = b.build_service_protection_masks(rr, service,
            w1zardz_literal_hosts=w_hosts if service["w1zardz-service-direct"] else set())
        current_resolver = set() if core_only else b.subtract_networks(resolver, remove_blocks)
        block, _ = b.class_aware_effective_block_set(hard, current_resolver, core, shared,
            regional | regional_union, exact, service_resolver, non_exempt=telegram, reviewed_operator_prefixes=op)
        masks = compute_masks(core, byoip, private, mandatory, block, set(), cloud)
        block = masks["mandatory"] | masks["external_effective"]
        additions = regional_union | b.union_networks(*service.values()) | company | regional | byoip | op | tmp | cdn_hosts
        protected = regional_union | company | regional | op | byoip
        unreach = b.reviewed_unreachable_mask(unreachable, protected)
        admission = b.subtract_networks(geography, h_union, cdn_hosts, core, byoip) | b.subtract_networks(unreach, core, byoip)
        independent = additions | h["hydra-whitelist"] | static | cloud
        final = b.subtract_networks(base | additions | h_union, private, block, admission)
        geo["hydra-direct:hydra-geoip.dat:DIRECT"] = h["hydra-direct"]
        final = b.subtract_networks(final, mask_from_evidence(final, geo, independent, provider, ambiguity))
        final = set(b.collapse(final))
        regional_protection = [] if "rir" in disabled else b.intervals(regional_union, 6) if observed_rir else rir_index
        unobserved, _, _, _, _ = select(final, independent | h_union | exact | service_resolver | golden,
                                        regional_protection, foreign_index, ip6, ris6)
        return set(b.collapse(b.subtract_networks(final, unobserved)))

    full = scenario()
    if b.encode_geoip({"PRIVATE": private, "RU": full}) != production_path.read_bytes():
        difference = {"removed": stats(b.subtract_networks(production["RU"], full)),
                      "added": stats(b.subtract_networks(full, production["RU"]))}
        (out / "baseline-mismatch.json").write_text(json.dumps(difference, indent=2))
        raise ValueError("diagnostic baseline is not byte-identical; no counterfactual claims")
    report = {"role": "diagnostic-only", "snapshot": "geoip-v41-snapshot-47634844021.1",
              "baseline_sha256": PRODUCTION_SHA, "baseline_parity": True, "core": {}, "loo": {}, "baskets": {}}
    report["production"] = metrics(full, private, fixtures)
    countries = country_indexes(root)
    partitions, metadata = origin_partitions(full, p("as-ip-blocks.tar.gz"), ris_tables)
    with REGISTRY.open() as f:
        guard_asns = {int(row["ASN"].removeprefix("AS")) for row in csv.DictReader(f, delimiter="\t")
                      if row["POLICY"] == "DENY_GEOIP_ONLY"}

    def describe(other, limit):
        lost = b.subtract_networks(full, other)
        gained = b.subtract_networks(other, full)
        m = metrics(other, private, fixtures)
        rir_countries = partition(lost, countries)
        foreign = {}
        for family, groups in rir_countries.items():
            total = sum(groups.values())
            count = sum(n for k, n in groups.items() if all(len(c) == 2 and c not in REGIONAL for c in k.split("+")))
            foreign[family] = {"addresses": count, "denominator": total}
        return {"result": m, "lost": stats(lost), "gained": stats(gained),
                "delta_cidrs": {v: m[v]["cidrs"] - report["production"][v]["cidrs"] for v in ("ipv4", "ipv6")},
                "delta_ipv4_25_32": m["ipv4_25_32"] - report["production"]["ipv4_25_32"],
                "delta_dat_bytes": m["dat_bytes"] - report["production"]["dat_bytes"],
                "rir_countries": rir_countries, "foreign_rir": foreign,
                "bgp": bgp_partition(lost, strong, weak, ipverse),
                "top_origins": top_origins(lost, partitions, metadata, guard_asns, limit),
                "gained_refilter": stats(overlap(gained, refilter))}

    for name, observed_only in (("authoritative", False), ("bgp-observed-rir", True)):
        report["core"][name] = describe(scenario(core_only=True, observed_rir=observed_only), 30)
    for name, disabled in LOO.items():
        report["loo"][name] = describe(scenario(disabled), 20 if name in {"Hydra DIRECT", "W1ZARDZ"} else 10)
    for name, mask in baskets.items():
        report["baskets"][name] = describe(scenario(remove_blocks=mask), 10) | {"disabled": stats(mask)}
    (out / "summary.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    columns = ["group", "scenario", "lost_ipv4", "lost_ipv6", "gained_ipv4", "gained_ipv6",
               "delta_ipv4_cidrs", "delta_ipv6_cidrs", "delta_ipv4_25_32", "delta_dat_bytes", "golden"]
    table = []
    for group in ("core", "loo", "baskets"):
        for name, row in report[group].items():
            table.append([group, name, row["lost"]["ipv4"]["addresses"], row["lost"]["ipv6"]["addresses"],
                          row["gained"]["ipv4"]["addresses"], row["gained"]["ipv6"]["addresses"],
                          row["delta_cidrs"]["ipv4"], row["delta_cidrs"]["ipv6"], row["delta_ipv4_25_32"],
                          row["delta_dat_bytes"], f'{row["result"]["golden"]["pass"]}/{row["result"]["golden"]["total"]}'])
    with (out / "scenarios.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t")
        writer.writerow(columns)
        writer.writerows(table)
    text = ["# Frozen #458 Core / LOO diagnostic", "", "Baseline byte parity: PASS.", "",
            "| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    text.extend("| " + " | ".join(map(str, row)) + " |" for row in table)
    text += ["", "Origin attribution uses most-specific combined frozen evidence; MOAS stays joint.",
             "Foreign ASN ownership does not prove hosting or a Russian service; unclassified rows require review.",
             "IPv6 address counts are exact Python integers; CIDR deltas use canonical sets.",
             "No scenario is a publication candidate."]
    (out / "summary.md").write_text("\n".join(text) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("normalized", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run(args.root, args.normalized, args.output)
