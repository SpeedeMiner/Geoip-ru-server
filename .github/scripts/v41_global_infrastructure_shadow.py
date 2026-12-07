"""Read-only address-space audit. Never modify routing or DAT."""
import argparse
import csv
import ipaddress
import json
from pathlib import Path
import tarfile

import build_v41_overlay as b
from audit_v41_direct_provenance import read_layers, split_evidence, global_guard_layers
from v41_corporate_byoip import read_registry
from v41_riswhois import digest, parse_dump, MIN_PEERS, MAPPED


def registry(path):
    rows = {}
    with path.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            asn = int(row["ASN"].removeprefix("AS"))
            if asn in rows or row["POLICY"] not in {"SHADOW_ONLY", "DENY_GEOIP_ONLY"}:
                raise ValueError("invalid or duplicate shadow ASN")
            rows[asn] = row["PROVIDER"]
    if not rows:
        raise ValueError("empty global ASN registry")
    return rows


def all_origins(path):
    with tarfile.open(path, "r|gz") as archive:
        for item in archive:
            if not item.isfile() or not item.name.endswith("/aggregated.json"):
                continue
            if not 0 < item.size <= 10 * 1024 * 1024:
                raise ValueError("invalid ipverse member size")
            with archive.extractfile(item) as stream:
                row = json.load(stream)
            asn = int(row["asn"])
            nets = set()
            for family in (4, 6):
                for text in row["prefixes"][f"ipv{family}"]:
                    n = ipaddress.ip_network(text, strict=True)
                    if n.version != family:
                        raise ValueError("ipverse family mismatch")
                    if n.prefixlen and not (family == 6 and n.subnet_of(MAPPED)):
                        nets.add(n)
            yield asn, nets, row.get("metadata", {})


def classify(final, geo, independent, provider, ambiguity, family):
    scope = b.intersect(b.intervals(final, family), b.intervals(provider, family))
    evidence = {}
    for label, networks in {**geo, **independent, **ambiguity}.items():
        overlap = b.intersect(b.intervals(networks, family), scope)
        if overlap:
            evidence[label] = overlap
    for lo, hi, labels in split_evidence(scope, evidence):
        geo_hit = any(k in geo for k in labels)
        protected = any(k in independent or k in ambiguity for k in labels)
        decision = "PRESERVE" if protected else ("GEOIP_ONLY" if geo_hit else "UNATTRIBUTED_REVIEW")
        yield lo, hi, labels, decision


def conflict_kind(net, globals_by_length):
    """A covering local aggregate is not evidence against a nested global route.

    ipverse has no peer counts; it supplies the pinned aggregated origin
    inventory. RIS evidence is independently subject to the visibility floor.
    """
    lengths = globals_by_length.get(net.version, {})
    for length in sorted(lengths, reverse=True):
        if length <= net.prefixlen and net.supernet(new_prefix=length) in lengths[length]:
            return "exact-moas" if length == net.prefixlen else "more-specific-local-origin"
    return "covering-or-disjoint"


def conflict_parts(net, globals_by_length, scope, more_specific_cache):
    """Protect only portions where this origin is at least as specific.

    A local /40 nested in a global /32 cannot protect a still more specific
    global /48 contained within that /40.
    """
    kind = conflict_kind(net, globals_by_length)
    if kind == "covering-or-disjoint":
        return kind, []
    key = (net.version, net.prefixlen)
    if key not in more_specific_cache:
        more_specific_cache[key] = b.intervals(
            (n for length, group in globals_by_length[net.version].items()
             if length > net.prefixlen for n in group), net.version)
    parts = b.intersect_one_range(int(net.network_address), int(net.broadcast_address), scope)
    return kind, b.subtract(parts, more_specific_cache[key])


def ris_conflicts(table, asns):
    for net, origins in table.items():
        for asn, peers in origins.items():
            if asn not in asns:
                yield net, asn, peers, peers >= MIN_PEERS


def origin_evidence(archive, registry_path, final, ris_dir=None, *, active=False, scoped=False):
    asns = registry(registry_path)
    if active:
        with registry_path.open() as stream:
            asns = {int(row["ASN"].removeprefix("AS")): row["PROVIDER"]
                    for row in csv.DictReader(stream, delimiter="\t")
                    if row["POLICY"] == "DENY_GEOIP_ONLY"}
        if not asns:
            raise ValueError("active global ASN registry empty")
    providers, ownership = {}, {}
    for asn, nets, metadata in all_origins(archive):
        if asn in asns:
            providers.setdefault(asns[asn], set()).update(nets)
            ownership[str(asn)] = metadata
    ris_meta, ris_tables = {}, {}
    if ris_dir is not None:
        ris_meta = json.loads((ris_dir / "riswhois-manifest.json").read_text())
        for family in (4, 6):
            spec = ris_meta["sources"][str(family)]
            if spec["status"] != "available":
                continue
            p = ris_dir / f"riswhoisdump.IPv{family}.gz"
            if digest(p) != spec["sha256"]:
                raise ValueError("RIS digest mismatch")
            if scoped:
                # Every provider route is needed to construct the scope. Other
                # origins can only affect add_conflict inside final ∩ providers.
                eligible = b.intervals(final, family)

                def retain(net, asn):
                    if asn in asns:
                        return True
                    start = int(net.network_address)
                    return bool(b.intersect_one_range(start, start + net.num_addresses - 1, eligible))

                table, _ = parse_dump(p, family, retain=retain)
            else:
                table, _ = parse_dump(p, family)
            ris_tables[family] = table
            for n, origins in table.items():
                for asn, peers in origins.items():
                    if asn in asns and peers >= MIN_PEERS:
                        providers.setdefault(asns[asn], set()).add(n)
    global_union = b.union_networks(*providers.values())
    scope = {v: b.intersect(b.intervals(final, v), b.intervals(global_union, v)) for v in (4, 6)}
    lengths = {4: {}, 6: {}}
    for n in global_union:
        lengths[n.version].setdefault(n.prefixlen, set()).add(n)
    ambiguity = {"exact-moas": set(), "more-specific-local-origin": set()}
    more_specific_cache = {}
    diagnostics = {"weak": [], "covering": [], "ipverse_conflict_peers": "not supplied"}
    def add_conflict(n, asn, source, peers=None):
        parts = b.intersect_one_range(int(n.network_address), int(n.broadcast_address), scope[n.version])
        if not parts:
            return
        kind = conflict_kind(n, lengths)
        if peers is not None and peers < MIN_PEERS:
            diagnostics["weak"].append([str(n), asn, peers, kind])
            return
        kind, protected = conflict_parts(n, lengths, scope[n.version], more_specific_cache)
        if protected != parts:
            diagnostics["covering"].append([str(n), asn, peers, source])
        if protected:
            ambiguity[kind].update(b.networks_from_intervals(protected, n.version))
    for asn, nets, _ in all_origins(archive):
        if asn not in asns:
            for n in nets:
                # A matching explicitly low-visibility RIS observation cannot
                # be promoted by ipverse, which carries no peer counts.
                peers = ris_tables.get(n.version, {}).get(n, {}).get(asn)
                add_conflict(n, asn, "ipverse", peers)
    for table in ris_tables.values():
        for n, asn, peers, _ in ris_conflicts(table, asns):
            add_conflict(n, asn, "RIS", peers)
    for key in ("weak", "covering"):
        diagnostics[key].sort(key=lambda x: (x[0], x[1], str(x[2]), x[3]))
    return providers, ownership, ambiguity, diagnostics, ris_meta


def geographic_sources(root, *, include_advisory=True):
    # Mirror the geographic category admission in geoip-v37-builder.
    # In particular Digne RU-IP and Grimbird RU-* are real GeoIP inputs,
    # while direct/whitelist categories are not geographic evidence.
    from v41_diagnostic_sources import ADVISORY_DAT, advisory_placeholder
    geo = {}
    for filename in ("v2fly-geoip.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
                     "davoyan-geoip.dat", "digne-geoip.dat", "golukon-geoip.dat", "grimbird-geoip.dat"):
        from v42_sources import RETIRED
        if filename in RETIRED and (root / "geoip_RU_v41_manifest.json").is_file():
            if json.loads((root / "geoip_RU_v41_manifest.json").read_bytes()).get("source_profile") in {
                    "v42-pruned", "v42-authoritative-core"}:
                continue
        if not include_advisory and filename in ADVISORY_DAT:
            continue
        if advisory_placeholder(root, filename):
            print(f"::warning::{filename}: advisory geographic evidence unavailable")
            continue
        for category, networks in b.parse_geoip_dat(root / filename).items():
            c = category.lower()
            if any(token in c for token in ("blocked", "blacklist", "deny", "antifilter", "re-filter")):
                continue
            if filename == "v2fly-geoip.dat":
                admitted = c in {"ru", "by", "kz"}
            elif filename == "loyalsoldier-by.dat":
                admitted = c == "by"
            elif filename == "digne-geoip.dat":
                admitted = c in {"ru", "ru-ip"}
            elif filename == "grimbird-geoip.dat":
                admitted = c == "ru" or (c.startswith("ru-") and not any(
                    token in c for token in ("direct", "whitelist", "wl-")))
            else:
                admitted = c == "ru"
            if admitted:
                geo[f"base-input:{filename}:{category}"] = networks
    if not geo:
        raise ValueError("no geographic source evidence")
    return geo


def run(root, data, registry_path, output, ris_dir=None, summary=None, label="current"):
    output.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((root / "geoip_RU_v41_manifest.json").read_text())
    dat = root / "geoip_RU.dat"
    if digest(dat) != manifest["output_sha256"]:
        raise ValueError("DAT differs from bound manifest")
    final = b.parse_geoip_dat(dat)["RU"]
    if label == "current" and (root / "v41-global-pre-guard.dat").is_file():
        final = b.parse_geoip_dat(root / "v41-global-pre-guard.dat")["RU"]
    layers, _ = read_layers(root, dat, data, manifest, ris_dir=ris_dir)
    direct, layers = global_guard_layers(layers)
    layers["reviewed-byoip"] = set(read_registry(data / "v41-reviewed-corporate-byoip.tsv"))
    geo = geographic_sources(root)
    geo["hydra-direct:hydra-geoip.dat:DIRECT"] = direct
    providers, ownership, ambiguity, diagnostics, ris_meta = origin_evidence(
        root / "as-ip-blocks.tar.gz", registry_path, final, ris_dir)
    asns = registry(registry_path)
    archive = root / "as-ip-blocks.tar.gz"
    global_union = b.union_networks(*providers.values())
    report = {"schema": 1, "mode": "SHADOW_AUDIT", "label": label,
              "dat_sha256": digest(dat), "ipverse_sha256": digest(archive),
              "registry_sha256": digest(registry_path), "ownership_metadata": ownership,
              "missing_asns": sorted(set(asns) - {int(a) for a in ownership}),
              "ris_sources": ris_meta.get("sources", {}), "origin_diagnostics": diagnostics, "providers": {}}
    with (output / "v41-global-infrastructure-audit.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t")
        writer.writerow(["provider", "family", "cidr", "addresses", "decision", "evidence"])
        for name, networks in [*sorted(providers.items()), ("ALL_GLOBAL_UNION", global_union)]:
            report["providers"][name] = {}
            for family in (4, 6):
                counts = {"overlap": 0, "GEOIP_ONLY": 0, "PRESERVE": 0, "UNATTRIBUTED_REVIEW": 0}
                cidrs = dict.fromkeys(counts, 0)
                for lo, hi, labels, decision in classify(final, geo, layers, networks, ambiguity, family):
                    count = hi - lo + 1
                    counts["overlap"] += count
                    counts[decision] += count
                    for n in sorted(b.networks_from_intervals([(lo, hi)], family)):
                        cidrs["overlap"] += 1
                        cidrs[decision] += 1
                        writer.writerow([name, family, str(n), n.num_addresses, decision, ",".join(labels)])
                report["providers"][name][str(family)] = {"addresses": {k: str(v) for k, v in counts.items()}, "partition_cidrs": cidrs}
    (output / "v41-global-infrastructure-summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    lines = [f"Global infrastructure shadow ({label}); no routing changes"]
    for name, stats in report["providers"].items():
        lines.append(f"{name}: IPv4 {stats['4']['addresses']}; IPv6 {stats['6']['addresses']}")
    message = "\n".join(lines) + "\n"
    print(message)
    if summary:
        with summary.open("a") as stream:
            stream.write(message)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--registry", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--ris-dir", type=Path)
    p.add_argument("--summary", type=Path)
    p.add_argument("--label", default="current")
    a = p.parse_args()
    run(a.root, a.data, a.registry, a.output, a.ris_dir, a.summary, a.label)


if __name__ == "__main__":
    main()
