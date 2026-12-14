"""Reconcile normalized streams with raw input hashes and retained audit tables."""
import csv
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path

from v42_sources import EXTRACT_RETIRED
from v42_geoip_admission import classify, validate_masks
from v42_normalized_inputs import NormalizedInputs

FILES = {
    "hydra": "hydra-geoip.dat",
    "grimbird": "grimbird-geoip.dat",
    "digne": "digne-geoip.dat",
    "davoyan": "davoyan-geoip.dat",
    "kirill": "kirill-geoip.dat",
    "golukon": "golukon-geoip.dat",
    "v2fly": "v2fly-geoip.dat",
    "loyalsoldier": "loyalsoldier-ru.dat",
    "loyalsoldier-by": "loyalsoldier-by.dat",
    "loyalsoldier-private": "loyalsoldier-private.dat",
    "hxehex-whitelist": "hxehex-cidrwhitelist.txt",
    "w1zardz-ru": "w1zardz-ru-ipv4.txt",
    "iana-non-global": "geoip_RU_iana_non_global_prefixes.txt",
    "iana-global-exceptions": "geoip_RU_iana_global_exceptions.txt"
}


def reports(directory):
    reader = NormalizedInputs(directory)
    inputs = json.loads((reader.root / "manifest.json").read_bytes())["inputs"]
    sources = {row["source_id"]: row for row in inputs}
    if sources.keys() != FILES.keys() - EXTRACT_RETIRED:
        raise ValueError("unknown normalized source")
    for name, filename in FILES.items():
        if name in EXTRACT_RETIRED:
            continue
        item = sources[name]
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != item["input_sha256"] or item["invalid"]:
            raise ValueError("invalid raw input or checksum: " + filename)
    required = {("v2fly", c) for c in ("ru", "by", "kz")} | {
        ("loyalsoldier", "ru"), ("loyalsoldier-by", "by"), ("loyalsoldier-private", "private"),
        ("hydra", "direct"), ("hydra", "whitelist")}
    active = set()
    counts = ["source_id\tcategories\tcidrs\tskipped\tinvalid"]
    audit = ["source_id\traw_category_json\tbefore\tafter"]
    for name, item in sorted(sources.items()):
        rows = sorted((cat, row) for (src, cat), row in reader.index.items() if src == name)
        total = 0
        for cat, row in rows:
            before, after = [sum(f["cidrs"] for f in row[stage].values()) for stage in ("before", "after")]
            total += before
            label = json.dumps(cat, ensure_ascii=False).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            audit.append(f"{name}\t{label}\t{before}\t{after}")
        counts.append(f"{name}\t{len(rows)}\t{total}\t{item['skipped']}\t{item['invalid']}")
    for filename, lines in (("source-counts.tsv", counts), ("category-audit.tsv", audit)):
        if (reader.root / filename).read_bytes() != ("\n".join(lines) + "\n").encode():
            raise ValueError("inconsistent normalized audit: " + filename)
    for key, row in reader.index.items():
        nets = reader.load(*key)
        source, category = key
        if not nets:
            continue
        role = classify(*key)
        if role and role != "private":
            validate_masks(row)
        active.add(source)
        required.discard((source, category.strip().lower()))
        for family in ("ipv4", "ipv6"):
            pre, post = row["before"][family], row["after"][family]
            if source != "private" and (pre["cidrs"] < post["cidrs"] or int(pre["addresses"]) < int(post["addresses"])):
                raise ValueError("inconsistent normalized counts")
    if required or active != set(sources) | {"private"}:
        raise ValueError(f"incomplete normalized categories: {required}")
    return {"SOURCE_COUNTS": (reader.root / "source-counts.tsv").read_bytes(),
            "CATEGORY_AUDIT": (reader.root / "category-audit.tsv").read_bytes(),
            "SOURCE_FILE": "".join(f"{s}\t{r['input_sha256']}\n" for s, r in sorted(sources.items())).encode()}



def _stats(nets):
    return {
        f"ipv{version}": {
            "cidrs": sum(n.version == version for n in nets),
            "addresses": str(sum(n.num_addresses for n in nets if n.version == version)),
        }
        for version in (4, 6)
    }


def core_report(directory, raw_dir):
    """Independent shadow reconciliation; never used by the legacy publication gate."""
    from audit_v42_wave15a import historical_builtin_private
    from build_v41_overlay import collapse, subtract_networks
    from v42_normalized_inputs import CORE_FILES, CORE_CATEGORIES
    from validate_v41_source_health import strict_dat_inventory

    reader = NormalizedInputs(directory, raw_dir=raw_dir)
    manifest = json.loads((reader.root / "manifest.json").read_bytes())
    sources = {row["source_id"]: row for row in manifest["inputs"]}
    counts = ["source_id\tcategories\tcidrs\tskipped\tinvalid"]
    audit = ["source_id\traw_category_json\tbefore\tafter"]
    raw_sets = {}
    rows = []
    for source, filename in sorted(CORE_FILES.items()):
        path = Path(raw_dir) / filename
        cat = CORE_CATEGORIES[source]
        item = sources[source]
        skipped = 0
        if source == "loyalsoldier-private":
            categories = strict_dat_inventory(path, {"PRIVATE"})
            if set(categories) != {f"{filename}:PRIVATE"}:
                raise ValueError("unexpected Core PRIVATE category")
            raw = list(categories[f"{filename}:PRIVATE"])
        else:
            raw = []
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    skipped += 1
                    continue
                net = ipaddress.ip_network(line, strict=True)
                if net.prefixlen == 0:
                    raise ValueError("default route in Core IANA input")
                raw.append(net)
        raw_sets[source] = raw
        row = reader.index[source, cat]
        nets = reader.load(source, cat)
        if (list(nets) != collapse(raw) or row["before"] != _stats(raw)
                or item["skipped"] != skipped
                or any(row[f"min_bits_{bits}"] != min(
                    (n.prefixlen for n in raw if n.version == version), default=bits + 1)
                       for version, bits in ((4, 32), (6, 128)))):
            raise ValueError(f"Core raw/normalized reconciliation failed: {source}")
        counts.append(f"{source}\t1\t{len(raw)}\t{skipped}\t0")
        audit.append(f"{source}\t{json.dumps(cat)}\t{len(raw)}\t{len(nets)}")
        rows.append({"source_id": source, "category": cat, "input_sha256": item["input_sha256"],
                     "input_bytes": item["input_bytes"], "normalized_sha256": row["normalized_sha256"],
                     "normalized_bytes": row["normalized_bytes"], "skipped": skipped, "invalid": 0,
                     "before": row["before"], "after": row["after"]})
    for filename, lines in (("source-counts.tsv", counts), ("category-audit.tsv", audit)):
        path = reader.root / filename
        if path.resolve() != path or path.read_bytes() != ("\n".join(lines) + "\n").encode():
            raise ValueError(f"inconsistent Core normalized audit: {filename}")

    # Reuse the independent Wave 15A oracle rather than introduce a second
    # hard-coded built-in PRIVATE inventory. Keep before counts (with overlaps)
    # separate from canonical coverage after the IANA carve-outs.
    built_in = historical_builtin_private(Path(__file__).resolve().parent / "geoip-v37-builder/main.go")
    private_raw = list(built_in) + raw_sets["iana-non-global"] + raw_sets["loyalsoldier-private"]
    expected = subtract_networks(private_raw, raw_sets["iana-global-exceptions"])
    private = reader.index["private", "PRIVATE"]
    if private["before"] != _stats(private_raw) or set(reader.private()) != expected:
        raise ValueError("Core PRIVATE reconciliation failed")
    totals = {
        "sources": len(rows), "categories": len(rows),
        "input_bytes": sum(row["input_bytes"] for row in rows),
        "normalized_bytes": sum(row["normalized_bytes"] for row in rows),
        "skipped": sum(row["skipped"] for row in rows), "invalid": 0,
    }
    # Summed source records are NOT union coverage across different sources.
    for stage in ("before", "after"):
        totals[stage] = {
            family: {
                "cidrs": sum(row[stage][family]["cidrs"] for row in rows),
                "addresses": str(sum(int(row[stage][family]["addresses"]) for row in rows)),
            }
            for family in ("ipv4", "ipv6")
        }
    return {"schema_version": "v42-core-report-v1", "source_profile": "core-v42",
            "sources": rows, "source_record_totals": totals, "private": private}


def discovery_report(raw_dir, provenance):
    """Read only a Discovery inventory; missing data never implies routing evidence."""
    from build_v41_overlay import collapse, parse_cidr_file
    from download_v41_upstream_sources import CAP, validate_text_prefix_feed
    from v42_sources import DISCOVERY_UPSTREAM
    from validate_v41_source_health import RAW_DAT, strict_dat_inventory

    root = Path(raw_dir).resolve()
    rows = {}
    with Path(provenance).open(encoding="utf-8", newline="") as stream:
        table = csv.DictReader(stream, delimiter="\t")
        if table.fieldnames != ["SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"]:
            raise ValueError("unexpected Discovery provenance schema")
        for row in table:
            name = row["LOCAL_FILE"]
            if (None in row or None in row.values() or name not in DISCOVERY_UPSTREAM
                    or name in rows or row["SOURCE"] != f"ROLLING {name}"
                    or not row["FETCH_URL"].startswith("https://")):
                raise ValueError("invalid or duplicate Discovery provenance")
            path = root / name
            status = row["STATUS"]
            if status == "discovery-unavailable":
                if row["BYTES"] != "0" or row["SHA256"] != "-" or path.exists() or path.is_symlink():
                    raise ValueError(f"unavailable Discovery source has bytes: {name}")
                rows[name] = {"availability": "unavailable", "sha256": None, "bytes": None,
                              "url": row["FETCH_URL"], "categories": None}
                continue
            if (status != "downloaded" or not re.fullmatch("[0-9a-f]{64}", row["SHA256"])
                    or not re.fullmatch("[0-9]+", row["BYTES"]) or not 0 < int(row["BYTES"]) <= CAP
                    or path.resolve() != path or not path.is_file() or path.stat().st_size != int(row["BYTES"])):
                raise ValueError(f"invalid Discovery source identity: {name}")
            data = path.read_bytes()
            if len(data) != int(row["BYTES"]) or hashlib.sha256(data).hexdigest() != row["SHA256"]:
                raise ValueError(f"Discovery SHA-256 mismatch: {name}")
            categories = {}
            if name in RAW_DAT:
                for key, nets in strict_dat_inventory(path, RAW_DAT[name]).items():
                    categories[key.split(":", 1)[1]] = _stats(collapse(nets))
            elif name == "w1zardz-ru-ipv4.txt":
                validate_text_prefix_feed(name, data)
                nets, _ = parse_cidr_file(path, allow_hosts=False)
                categories["text"] = _stats(collapse(nets))
            rows[name] = {"availability": "available", "sha256": row["SHA256"], "bytes": len(data),
                          "url": row["FETCH_URL"], "categories": categories}
    if rows.keys() != DISCOVERY_UPSTREAM:
        raise ValueError("incomplete Discovery provenance")
    dat, checksum = rows["v2fly-geoip.dat"], rows["v2fly-geoip.dat.sha256sum"]
    if dat["availability"] != checksum["availability"]:
        raise ValueError("partial Discovery v2fly pair")
    if dat["availability"] == "available":
        sidecar = (root / "v2fly-geoip.dat.sha256sum").read_text(encoding="ascii").split()
        if (len(sidecar) != 2 or sidecar[0] != dat["sha256"] or sidecar[1] not in ("geoip.dat", "*geoip.dat")
                or not dat["url"].endswith("/geoip.dat") or checksum["url"] != dat["url"] + ".sha256sum"):
            raise ValueError("Discovery v2fly pair mismatch")
    return {"schema_version": "v42-discovery-report-v1", "source_profile": "discovery-v42",
            "sources": rows}


def shadow_pre_overlay(historical, core, sidecars, pinned_sha256):
    """Compare only pre-overlay decisions, not downstream guard/client parity."""
    from build_v41_overlay import interval_size, intervals, subtract
    from v42_legacy_compat import contract, reconstruct_policy_inputs

    if historical.schema_version != "v42-normalized-v1" or core.schema_version != "v42-core-v1":
        raise ValueError("unexpected shadow comparison profiles")
    if sidecars.get("single_pass") is not True:
        raise ValueError("shadow comparison requires reduced admission")

    def reconstruct(reader):
        # Mirror the existing reduced loader's decision input selection.
        sets = {("private", "PRIVATE"): reader.private()}
        for key, row in reader.index.items():
            role = classify(*key, advisory=sidecars["advisory"], reduced=True)
            if role and role != "private":
                validate_masks(row)
                if role not in ("candidate", "advisory"):
                    sets[key] = reader.load(*key)
        base, _, _, stages = reconstruct_policy_inputs(sets, sidecars)
        return base, stages

    old, old_stages = reconstruct(historical)
    new, new_stages = reconstruct(core)
    old_hash = contract(historical.root, old)["pre_overlay_sha256"]
    new_hash = contract(core.root, new)["pre_overlay_sha256"]
    delta = {}
    for name, a, b in [(label, old[label], new[label]) for label in ("RU", "PRIVATE")] + [
        (key, old_stages[key], new_stages[key]) for key in ("P01", "P02", "P03", "P04", "P05", "P06")
    ]:
        delta[name] = {}
        for v in (4, 6):
            before, after = intervals(a, v), intervals(b, v)
            added = interval_size(subtract(after, before))
            removed = interval_size(subtract(before, after))
            delta[name][f"ipv{v}"] = {"added": str(added), "removed": str(removed), "net": str(added - removed)}
    zero = all(row["added"] == row["removed"] == "0" for families in delta.values() for row in families.values())
    return {"status": "ZERO_DIFF_PRE_OVERLAY" if zero and old_hash == new_hash == pinned_sha256 else "NO_GO",
            "pinned_pre_overlay_sha256": pinned_sha256, "historical_pre_overlay_sha256": old_hash,
            "shadow_pre_overlay_sha256": new_hash, "delta": delta,
            "scope": "pre-overlay only; P08-P11, protected final coverage and shadow client parity not measured"}


if __name__ == "__main__":
    for key, data in reports(os.environ["NORMALIZED_DIR"]).items():
        Path(os.environ[key]).write_bytes(data)
