"""Read-only address-space audit. Never modify routing or DAT."""
import argparse
import csv
import ipaddress
import json
import socket
import tarfile
from bisect import bisect_left
from pathlib import Path

import build_v41_overlay as b
import v41_riswhois
from audit_v41_direct_provenance import global_guard_layers, read_layers, split_evidence
from v41_corporate_byoip import read_registry
from v41_riswhois import MAPPED, MIN_PEERS, digest, parse_dump

BGP_INDEX_SCHEMA = "v42-bgp-index-v1"

_AF_BY_FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}
_MAX_PREFIX_BY_FAMILY = {4: 32, 6: 128}
_HOSTS_BY_FAMILY = {
    4: tuple((1 << (32 - prefixlen)) - 1 for prefixlen in range(33)),
    6: tuple((1 << (128 - prefixlen)) - 1 for prefixlen in range(129)),
}
_NETWORK_CLASS_BY_FAMILY = {4: ipaddress.IPv4Network, 6: ipaddress.IPv6Network}


def _parse_cidr_range(text, family):
    addr_s, sep, plen_s = text.partition("/")
    if sep:
        if not plen_s.isascii() or not plen_s.isdecimal() or (len(plen_s) > 1 and plen_s[0] == "0"):
            n = ipaddress.ip_network(text, strict=True)
            if n.version != family:
                raise ValueError("ipverse family mismatch")
            return int(n.network_address), n.prefixlen, int(n.broadcast_address)
        plen = int(plen_s)
        if plen > _MAX_PREFIX_BY_FAMILY[family]:
            raise ValueError(f"invalid prefix length: {text}")
    else:
        plen = _MAX_PREFIX_BY_FAMILY[family]
    try:
        addr = int.from_bytes(socket.inet_pton(_AF_BY_FAMILY[family], addr_s), "big")
    except OSError:
        n = ipaddress.ip_network(text, strict=True)
        if n.version != family:
            raise ValueError("ipverse family mismatch") from None
        return int(n.network_address), n.prefixlen, int(n.broadcast_address)
    hosts = _HOSTS_BY_FAMILY[family][plen]
    if addr & hosts:
        raise ValueError(f"{text} has host bits set")
    return addr, plen, addr + hosts


def _intervals_overlap(addr, end, intervals, ends):
    idx = bisect_left(ends, addr)
    return idx < len(ends) and intervals[idx][0] <= end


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
    with tarfile.open(path, "r:gz") as archive:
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


def _resolve_engine(engine, bgp_index_dir):
    if engine is None:
        engine = "go" if bgp_index_dir is not None else "python"
    if engine not in {"python", "go"}:
        raise ValueError(f"unsupported BGP engine: {engine!r}")
    if engine == "go" and bgp_index_dir is None:
        raise ValueError("--bgp-index-dir is required when --engine=go")
    return engine, (Path(bgp_index_dir) if bgp_index_dir is not None else None)


def _read_indexed_asns(path):
    result = set()
    with path.open(encoding="utf-8") as stream:
        for raw in stream:
            value = raw.strip().upper()
            if not value or value.startswith("#"):
                continue
            result.add(int(value.removeprefix("AS")))
    return result


def _finalize_origin_evidence(asns, final_intervals, providers, ownership, ipverse_candidates, ris_tables, ris_meta):
    global_union = b.union_networks(*providers.values())
    scope = {v: b.intersect(final_intervals[v], b.intervals(global_union, v)) for v in (4, 6)}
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

    scope_ends = {v: [hi for _, hi in scope[v]] for v in (4, 6)}
    for family in (4, 6):
        s_intervals = scope[family]
        if not s_intervals:
            continue
        s_ends = scope_ends[family]
        net_cls = _NETWORK_CLASS_BY_FAMILY[family]
        ris_family = ris_tables.get(family, {})
        for addr, plen, end, asn in ipverse_candidates[family]:
            if _intervals_overlap(addr, end, s_intervals, s_ends):
                n = net_cls((addr, plen))
                # A matching explicitly low-visibility RIS observation cannot
                # be promoted by ipverse, which carries no peer counts.
                peers = ris_family.get(n, {}).get(asn)
                add_conflict(n, asn, "ipverse", peers)
    for table in ris_tables.values():
        for n, asn, peers, _ in ris_conflicts(table, asns):
            add_conflict(n, asn, "RIS", peers)
    for key in ("weak", "covering"):
        diagnostics[key].sort(key=lambda x: (x[0], x[1], str(x[2]), x[3]))
    return providers, ownership, ambiguity, diagnostics, ris_meta


def _iter_indexed_ris_rows(path):
    with path.open(encoding="utf-8") as stream:
        if stream.readline().rstrip("\r\n") != "cidr\tasn\tpeers":
            raise ValueError("invalid ris_routes TSV header")
        for raw_line in stream:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            cidr_s, asn_s, peers_s = line.split("\t")
            yield cidr_s, int(asn_s), int(peers_s)


def _read_scoped_ris_table(path, family, scope, ends):
    table = {}
    net_cls = _NETWORK_CLASS_BY_FAMILY[family]
    for cidr_s, asn, peers in _iter_indexed_ris_rows(path):
        addr, plen, end = _parse_cidr_range(cidr_s, family)
        # Keep weak/zero-peer rows too: they can demote ipverse evidence.
        if _intervals_overlap(addr, end, scope, ends):
            n = net_cls((addr, plen))
            table.setdefault(n, {})[asn] = peers
    return table


def _origin_evidence_from_go_index(index_dir, asns, final_intervals, final_ends, ris_dir=None):
    manifest = json.loads((index_dir / "index-manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != BGP_INDEX_SCHEMA:
        raise ValueError(f"unsupported BGP index schema: {manifest.get('schema')!r}")
    shadow_err = manifest["ipverse"].get("shadow_error", "")
    if shadow_err:
        raise ValueError(shadow_err)
    indexed_global_asns = _read_indexed_asns(index_dir / "global_asns.txt")
    if not set(asns).issubset(indexed_global_asns):
        raise ValueError("BGP index global_asns does not cover global ASN registry")

    if manifest.get("has_scope"):
        scope_nets = {4: [], 6: []}
        with (index_dir / "scope_prefixes.txt").open(encoding="utf-8") as stream:
            for raw in stream:
                token = raw.strip()
                if not token or token.startswith("#"):
                    continue
                family = 6 if ":" in token else 4
                addr, plen, _ = _parse_cidr_range(token, family)
                scope_nets[family].append(_NETWORK_CLASS_BY_FAMILY[family]((addr, plen)))
        indexed_scope = {v: b.intervals(scope_nets[v], v) for v in (4, 6)}
        for v in (4, 6):
            if b.subtract(final_intervals[v], indexed_scope[v]):
                raise ValueError("BGP index scope does not cover final prefixes")

    providers, ownership = {}, {}
    ipverse_candidates = {4: [], 6: []}
    with (index_dir / "global_asn_ipverse.jsonl").open(encoding="utf-8") as stream:
        for raw_line in stream:
            line = raw_line.strip()
            if not line:
                continue
            rec = json.loads(line)
            asn = int(rec["asn"])
            if asn in asns:
                nets = providers.setdefault(asns[asn], set())
                for family, key in ((4, "ipv4"), (6, "ipv6")):
                    net_cls = _NETWORK_CLASS_BY_FAMILY[family]
                    for text in rec[key]:
                        addr, plen, _ = _parse_cidr_range(text, family)
                        if plen and not (family == 6 and plen >= 96 and (addr >> 32) == 0xFFFF):
                            nets.add(net_cls((addr, plen)))
                ownership[str(asn)] = rec.get("metadata", {})
            else:
                for family, key in ((4, "ipv4"), (6, "ipv6")):
                    f_intervals = final_intervals[family]
                    if not f_intervals:
                        continue
                    f_ends = final_ends[family]
                    candidates = ipverse_candidates[family]
                    for text in rec[key]:
                        addr, plen, end = _parse_cidr_range(text, family)
                        if not plen or (family == 6 and plen >= 96 and (addr >> 32) == 0xFFFF):
                            continue
                        if _intervals_overlap(addr, end, f_intervals, f_ends):
                            candidates.append((addr, plen, end, asn))

    ris_meta, ris_tables, ris_paths = {}, {}, {}
    if ris_dir is not None:
        ris_meta = json.loads((ris_dir / "riswhois-manifest.json").read_text(encoding="utf-8"))
        for family in (4, 6):
            spec = ris_meta["sources"][str(family)]
            if spec["status"] != "available":
                continue
            p = ris_dir / f"riswhoisdump.IPv{family}.gz"
            if digest(p) != spec["sha256"]:
                raise ValueError("RIS digest mismatch")
            ris_idx = manifest.get("ris", {}).get(str(family), {})
            if not ris_idx.get("present") or ris_idx.get("sha256") != spec["sha256"]:
                raise ValueError("RIS index missing or digest mismatch")
            if (ris_idx["counts"]["rows"] < v41_riswhois.DEFAULT_MIN_ROWS[family]
                    or ris_idx["distinct_prefixes"] == 0):
                raise ValueError("RIS dump unexpectedly small or empty")
            # First pass: all visible provider routes, including those outside
            # final. They are part of the returned provider inventory and define
            # the exact conflict scope (ipverse providers plus RIS providers).
            path = index_dir / f"ris_routes_v{family}.tsv"
            ris_paths[family] = path
            net_cls = _NETWORK_CLASS_BY_FAMILY[family]
            for cidr_s, asn, peers in _iter_indexed_ris_rows(path):
                if asn in asns and peers >= MIN_PEERS:
                    addr, plen, _ = _parse_cidr_range(cidr_s, family)
                    providers.setdefault(asns[asn], set()).add(net_cls((addr, plen)))

    global_union = b.union_networks(*providers.values())
    scope = {v: b.intersect(final_intervals[v], b.intervals(global_union, v)) for v in (4, 6)}
    scope_ends = {v: [hi for _, hi in scope[v]] for v in (4, 6)}
    del global_union

    # Second pass over the compact TSV, not the original RIS dump. Validate
    # every CIDR but allocate network objects and origin dicts only in scope.
    for family, path in ris_paths.items():
        ris_tables[family] = _read_scoped_ris_table(path, family, scope[family], scope_ends[family])

    with (index_dir / "ipverse_conflicts.tsv").open(encoding="utf-8") as stream:
        if stream.readline().rstrip("\r\n") != "family\tcidr\tasn":
            raise ValueError("invalid ipverse_conflicts.tsv header")
        for raw_line in stream:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            fam_s, cidr_s, asn_s = line.split("\t")
            family = int(fam_s)
            f_intervals = final_intervals[family]
            if not f_intervals:
                continue
            addr, plen, end = _parse_cidr_range(cidr_s, family)
            if _intervals_overlap(addr, end, f_intervals, final_ends[family]):
                asn = int(asn_s)
                if _intervals_overlap(addr, end, scope[family], scope_ends[family]):
                    ipverse_candidates[family].append((addr, plen, end, asn))

    return _finalize_origin_evidence(asns, final_intervals, providers, ownership, ipverse_candidates, ris_tables, ris_meta)


def origin_evidence(archive, registry_path, final, ris_dir=None, *, active=False, scoped=False, engine=None, bgp_index_dir=None):
    resolved_engine, index_dir = _resolve_engine(engine, bgp_index_dir)
    asns = registry(registry_path)
    if active:
        with registry_path.open() as stream:
            asns = {int(row["ASN"].removeprefix("AS")): row["PROVIDER"]
                    for row in csv.DictReader(stream, delimiter="\t")
                    if row["POLICY"] == "DENY_GEOIP_ONLY"}
        if not asns:
            raise ValueError("active global ASN registry empty")
    final_intervals = {v: b.intervals(final, v) for v in (4, 6)}
    final_ends = {v: [hi for _, hi in final_intervals[v]] for v in (4, 6)}
    if resolved_engine == "go":
        return _origin_evidence_from_go_index(index_dir, asns, final_intervals, final_ends, ris_dir)

    providers, ownership = {}, {}
    ipverse_candidates = {4: [], 6: []}
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            if not item.isfile() or not item.name.endswith("/aggregated.json"):
                continue
            if not 0 < item.size <= 10 * 1024 * 1024:
                raise ValueError("invalid ipverse member size")
            with tar.extractfile(item) as stream:
                row = json.load(stream)
            asn = int(row["asn"])
            prefixes = row["prefixes"]
            if asn in asns:
                nets = providers.setdefault(asns[asn], set())
                for family in (4, 6):
                    net_cls = _NETWORK_CLASS_BY_FAMILY[family]
                    for text in prefixes[f"ipv{family}"]:
                        addr, plen, _ = _parse_cidr_range(text, family)
                        if plen and not (family == 6 and plen >= 96 and (addr >> 32) == 0xFFFF):
                            nets.add(net_cls((addr, plen)))
                ownership[str(asn)] = row.get("metadata", {})
            else:
                for family in (4, 6):
                    f_intervals = final_intervals[family]
                    if not f_intervals:
                        continue
                    f_ends = final_ends[family]
                    candidates = ipverse_candidates[family]
                    seen = None
                    for text in prefixes[f"ipv{family}"]:
                        addr, plen, end = _parse_cidr_range(text, family)
                        if not plen or (family == 6 and plen >= 96 and (addr >> 32) == 0xFFFF):
                            continue
                        if _intervals_overlap(addr, end, f_intervals, f_ends):
                            key = (addr, plen)
                            if seen is None:
                                seen = {key}
                            elif key in seen:
                                continue
                            else:
                                seen.add(key)
                            candidates.append((addr, plen, end, asn))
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
                eligible = final_intervals[family]

                def retain(net, asn, eligible=eligible):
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
    return _finalize_origin_evidence(asns, final_intervals, providers, ownership, ipverse_candidates, ris_tables, ris_meta)


def geographic_sources(root, *, include_advisory=True):
    # Mirror the geographic category admission in geoip-v37-builder.
    # In particular Digne RU-IP and Grimbird RU-* are real GeoIP inputs,
    # while direct/whitelist categories are not geographic evidence.
    from v41_diagnostic_sources import ADVISORY_DAT, advisory_placeholder
    geo = {}
    for filename in ("v2fly-geoip.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
                     "davoyan-geoip.dat", "digne-geoip.dat", "golukon-geoip.dat", "grimbird-geoip.dat"):
        from v42_sources import RETIRED
        if (
            filename in RETIRED
            and (root / "geoip_RU_v41_manifest.json").is_file()
            and json.loads((root / "geoip_RU_v41_manifest.json").read_bytes()).get("source_profile")
            in {"v42-pruned", "v42-authoritative-core"}
        ):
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


def run(root, data, registry_path, output, ris_dir=None, summary=None, label="current", *, engine=None, bgp_index_dir=None):
    output.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((root / "geoip_RU_v41_manifest.json").read_text())
    dat = root / "geoip_RU.dat"
    dat_sha256 = digest(dat)
    if dat_sha256 != manifest["output_sha256"]:
        raise ValueError("DAT differs from bound manifest")
    archive = root / "as-ip-blocks.tar.gz"
    archive_sha256 = digest(archive)
    engine, index_dir = _resolve_engine(engine, bgp_index_dir)
    if engine == "go":
        index_manifest = json.loads((index_dir / "index-manifest.json").read_text(encoding="utf-8"))
        if index_manifest["ipverse"]["sha256"] != archive_sha256:
            raise ValueError("BGP index ipverse SHA-256 differs from the candidate archive")
    final = b.parse_geoip_dat(dat)["RU"]
    if label == "current" and (root / "v41-global-pre-guard.dat").is_file():
        final = b.parse_geoip_dat(root / "v41-global-pre-guard.dat")["RU"]
    layers, _ = read_layers(root, dat, data, manifest, ris_dir=ris_dir)
    direct, layers = global_guard_layers(layers)
    layers["reviewed-byoip"] = set(read_registry(data / "v41-reviewed-corporate-byoip.tsv"))
    geo = geographic_sources(root)
    geo["hydra-direct:hydra-geoip.dat:DIRECT"] = direct
    providers, ownership, ambiguity, diagnostics, ris_meta = origin_evidence(
        archive, registry_path, final, ris_dir, engine=engine, bgp_index_dir=index_dir)
    asns = registry(registry_path)
    global_union = b.union_networks(*providers.values())
    report = {"schema": 1, "mode": "SHADOW_AUDIT", "label": label,
              "dat_sha256": dat_sha256, "ipverse_sha256": archive_sha256,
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
    p.add_argument("--engine", choices=("python", "go"))
    p.add_argument("--bgp-index-dir", type=Path)
    a = p.parse_args()
    run(a.root, a.data, a.registry, a.output, a.ris_dir, a.summary, a.label, engine=a.engine, bgp_index_dir=a.bgp_index_dir)


if __name__ == "__main__":
    main()
