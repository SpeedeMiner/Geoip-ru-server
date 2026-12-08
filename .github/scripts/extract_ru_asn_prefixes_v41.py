import collections
import datetime
import ipaddress
import json
import shutil
import sys
import tarfile
from pathlib import Path

from v41_asn_observations import parse_announced_prefixes
from v41_global_guard import DEFAULT_GLOBAL_GUARD_PATH, load_global_guard_asns, validate_not_global_guard_asn
from v41_static_overrides import read_overrides, unobserved
from verify_v41_ipverse_archive import MIN_AGGREGATED_RECORDS

BGP_INDEX_SCHEMA = "v42-bgp-index-v1"
MIN_GLOBAL_PREFIXES = 10000


def read_rir_asns(path, label, minimum=25):
    result = set()
    with open(path, encoding="utf-8") as source:
        for raw in source:
            value = raw.strip().upper()
            if not value or value.startswith("#"):
                continue
            try:
                asn = int(value.removeprefix("AS"))
            except ValueError as exc:
                raise SystemExit(f"Invalid ASN in RIR registry {path}: {raw.rstrip()!r}") from exc
            if not 0 < asn <= 4294967295:
                raise SystemExit(f"ASN outside valid range in {path}: {raw.rstrip()!r}")
            result.add(asn)
    if len(result) < minimum:
        raise SystemExit(f"RIR ASN sanity check failed: only {len(result)} {label} ASNs")
    return result


def read_company_asns(path, *, global_guard_path=DEFAULT_GLOBAL_GUARD_PATH):
    # TSV format: ASN<TAB>COMPANY_GROUP<TAB>LEGAL_ENTITY_OR_NOTE<TAB>EVIDENCE_URL
    guard_asns = load_global_guard_asns(global_guard_path)
    result = {}
    line_count = 0
    with open(path, encoding="utf-8") as source:
        for number, raw in enumerate(source, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fields = [part.strip() for part in raw.rstrip("\r\n").split("\t")]
            if len(fields) != 4 or not all(fields):
                raise SystemExit(
                    f"Malformed company ASN registry line {number}; expected 4 non-empty TSV fields: {raw.rstrip()!r}"
                )
            try:
                asn = int(fields[0].upper().removeprefix("AS"))
            except ValueError as exc:
                raise SystemExit(f"Invalid company ASN on line {number}: {fields[0]!r}") from exc
            if not 0 < asn <= 4294967295:
                raise SystemExit(f"Company ASN outside valid range on line {number}: {asn}")
            try:
                validate_not_global_guard_asn(asn, context="corporate ASN registry", guard_asns=guard_asns)
            except ValueError as exc:
                raise SystemExit(str(exc)) from exc
            row = {"group": fields[1], "entity": fields[2], "evidence": fields[3]}
            if asn in result and result[asn] != row:
                raise SystemExit(f"Conflicting company ownership entries for AS{asn}")
            result[asn] = row
            line_count += 1
    if line_count < 10:
        raise SystemExit(f"Company ASN allowlist unexpectedly small: only {line_count} entries")
    return result


# Shared hosting annotations must not grant REG.RU admission if it stops
# appearing in the underlying regional ASN inventory.
REGIONAL_ONLY_CLASSIFIED_ASNS = {197695}


def is_selected_asn(asn, rir_ru_asns, rir_by_kz_asns, company_asns):
    # Country metadata is not an inclusion filter for selected RU/BY/KZ regional ASNs or affiliates.
    return (asn in rir_ru_asns or asn in rir_by_kz_asns
            or (asn in company_asns and asn not in REGIONAL_ONLY_CLASSIFIED_ASNS))


def add_static_prefix_overrides(prefix_origins, overrides):
    """Add explicit project-approved prefixes without claiming a fresh BGP observation."""
    added = set()
    for raw_prefix, raw_asn in overrides.items():
        network = ipaddress.ip_network(raw_prefix, strict=True)
        asn = int(raw_asn)
        if not 0 < asn <= 4294967295:
            raise SystemExit(f"Invalid ASN for static prefix override {raw_prefix}: {raw_asn}")
        normalized = str(network)
        prefix_origins.setdefault(normalized, set()).add(asn)
        added.add(normalized)
    return added


def select_company_prefix_origins(selected_prefix_origins, company_asns):
    """Count selected company origins, including pins, without changing observations."""
    company_ids = set(company_asns)
    return {
        prefix: company_origins
        for prefix, origins in selected_prefix_origins.items()
        if (company_origins := origins & company_ids)
    }


def sort_key(value):
    network = ipaddress.ip_network(value)
    return network.version, int(network.network_address), network.prefixlen


def self_test_selection():
    rir_ru = {12389}
    rir_by_kz = {25106, 207304}
    companies = {
        208795: {"group": "Yandex", "entity": "Yandex Cloud Kazakhstan LLP", "evidence": "test"},
        212066: {"group": "Yandex", "entity": "Buyuk Reklam Cozumleri LLC (Yandex Turkey)", "evidence": "test"},
    }
    # RU, BY/KZ RIR and a foreign-country company affiliate must all be selected.
    assert is_selected_asn(208795, rir_ru, rir_by_kz, companies)
    assert is_selected_asn(25106, rir_ru, rir_by_kz, companies)
    assert is_selected_asn(207304, rir_ru, rir_by_kz, companies)
    assert is_selected_asn(212066, rir_ru, rir_by_kz, companies)
    sample, invalid, normalized = parse_announced_prefixes({
        "ipv4": ["198.51.100.9/24", "0.0.0.1/0", "bad", "2001:db8::/32"],
        "ipv6": ["2001:db8:100::1/48", "2001:0DB8:200::/48", "2001:db8::/129"],
    })
    assert (invalid, normalized) == (4, 2)
    assert [str(net) for _, net in sample] == [
        "198.51.100.0/24", "2001:db8:100::/48", "2001:db8:200::/48"
    ]
    # A RIR-RU ASN is still selected even if its ASN metadata says a different country.
    assert is_selected_asn(12389, rir_ru, rir_by_kz, companies)
    # A foreign, unlisted ASN is not selected just because it appears in a non-RU country.
    assert not is_selected_asn(64500, rir_ru, rir_by_kz, companies)
    assert not is_selected_asn(197695, set(), set(), {197695: {}})
    assert is_selected_asn(197695, {197695}, set(), {197695: {}})
    pinned = {}
    pinned_prefixes = add_static_prefix_overrides(pinned, {"198.51.100.0/24": 212066, "2001:db8:100::/48": 212066})
    assert pinned_prefixes == {"198.51.100.0/24", "2001:db8:100::/48"}
    assert pinned["198.51.100.0/24"] == {212066}
    assert pinned["2001:db8:100::/48"] == {212066}
    for observed_pins in (set(), {"198.51.100.0/24"}, pinned_prefixes):
        observed = {prefix: {212066} for prefix in observed_pins}
        selected = {"192.0.2.0/24": {12389}} | {prefix: set(origins) for prefix, origins in observed.items()}
        add_static_prefix_overrides(selected, dict.fromkeys(pinned_prefixes, 212066))
        assert select_company_prefix_origins(selected, companies) == pinned
        assert set(observed) == observed_pins


def _resolve_engine(engine, bgp_index_dir):
    if engine is None:
        engine = "go" if bgp_index_dir is not None else "python"
    if engine not in {"python", "go"}:
        raise SystemExit(f"Unsupported BGP engine: {engine!r}; expected 'python' or 'go'")
    if engine == "go" and bgp_index_dir is None:
        raise SystemExit("--bgp-index-dir is required when --engine=go")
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


def run_extraction(
    archive_path,
    registry_path,
    by_kz_registry_path,
    company_registry_path,
    ru_prefixes_path,
    global_prefixes_path,
    manifest_path,
    company_manifest_path,
    stats_path,
    *,
    engine=None,
    bgp_index_dir=None,
    overrides_path=None,
    now_utc=None,
):
    resolved_engine, index_dir = _resolve_engine(engine, bgp_index_dir)
    registered_ru_asns = read_rir_asns(registry_path, "RU")
    registered_by_kz_asns = read_rir_asns(by_kz_registry_path, "BY/KZ")
    company_asns = read_company_asns(company_registry_path)

    archive_json_files = malformed_json = invalid_prefixes = normalized_prefixes = 0
    rir_country_mismatch = collections.Counter()
    regional_country_mismatch = collections.Counter()
    company_ipverse_countries = collections.Counter()
    selected_prefix_origins = collections.defaultdict(set)
    rir_prefix_origins = collections.defaultdict(set)
    regional_prefix_origins = collections.defaultdict(set)
    company_prefix_origins = collections.defaultdict(set)
    global_prefixes = set()
    global_prefixes_count = 0
    active_selected_asns = {}
    raw_selected_v4 = raw_selected_v6 = 0
    raw_rir_v4 = raw_rir_v6 = 0
    raw_company_v4 = raw_company_v6 = 0
    raw_global_v4 = raw_global_v6 = 0

    if resolved_engine == "python":
        try:
            with tarfile.open(archive_path, mode="r:gz") as archive:
                for member in archive:
                    if not member.isfile() or not member.name.endswith("aggregated.json"):
                        continue
                    stream = archive.extractfile(member)
                    if stream is None:
                        malformed_json += 1
                        continue
                    try:
                        item = json.load(stream)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        malformed_json += 1
                        continue
                    archive_json_files += 1
                    try:
                        asn = int(item.get("asn"))
                    except (TypeError, ValueError):
                        continue

                    metadata = item.get("metadata") or {}
                    prefixes = item.get("prefixes") or {}
                    country_code = str(metadata.get("countryCode") or "UNKNOWN").upper()
                    is_rir_ru_asn = asn in registered_ru_asns
                    is_rir_by_kz_asn = asn in registered_by_kz_asns
                    is_company_asn = asn in company_asns
                    selected = is_selected_asn(asn, registered_ru_asns, registered_by_kz_asns, company_asns)

                    parsed, invalid, normalized = parse_announced_prefixes(prefixes)
                    invalid_prefixes += invalid
                    normalized_prefixes += normalized
                    if selected:
                        row = active_selected_asns.setdefault(asn, {
                            "company_group": company_asns.get(asn, {}).get("group", "-"),
                            "company_entity": company_asns.get(asn, {}).get("entity", "-"),
                            "selection_reason": "+".join(
                                reason for reason, present in (
                                    ("RIR_RU", is_rir_ru_asn),
                                    ("RIR_BY_KZ", is_rir_by_kz_asn),
                                    ("COMPANY_ALLOWLIST", is_company_asn),
                                ) if present
                            ),
                            "handle": str(metadata.get("handle") or "-").replace("\t", " ").replace("\n", " "),
                            "description": str(metadata.get("description") or "-").replace("\t", " ").replace("\n", " "),
                            "ipverse_country": country_code,
                            "ipv4": 0,
                            "ipv6": 0,
                        })
                        if is_company_asn:
                            company_ipverse_countries[country_code] += 1
                        if is_rir_ru_asn and country_code != "RU":
                            rir_country_mismatch[country_code] += 1
                        if is_rir_by_kz_asn and country_code not in {"BY", "KZ"}:
                            regional_country_mismatch[country_code] += 1

                    for family, network in parsed:
                        normalized = str(network)
                        global_prefixes.add(normalized)
                        if network.version == 4:
                            raw_global_v4 += 1
                        else:
                            raw_global_v6 += 1
                        if not selected:
                            continue

                        selected_prefix_origins[normalized].add(asn)
                        row = active_selected_asns[asn]
                        row[family] += 1
                        if network.version == 4:
                            raw_selected_v4 += 1
                        else:
                            raw_selected_v6 += 1

                        if is_rir_ru_asn:
                            rir_prefix_origins[normalized].add(asn)
                            if network.version == 4:
                                raw_rir_v4 += 1
                            else:
                                raw_rir_v6 += 1
                        if is_rir_by_kz_asn:
                            regional_prefix_origins[normalized].add(asn)
                        if is_company_asn:
                            company_prefix_origins[normalized].add(asn)
                            if network.version == 4:
                                raw_company_v4 += 1
                            else:
                                raw_company_v6 += 1
        except (tarfile.TarError, OSError) as exc:
            raise SystemExit(f"Invalid ipverse archive: {exc}") from exc
        global_prefixes_count = len(global_prefixes)
    else:
        try:
            manifest_data = json.loads((index_dir / "index-manifest.json").read_text(encoding="utf-8"))
            if manifest_data.get("schema") != BGP_INDEX_SCHEMA:
                raise SystemExit(f"Unsupported BGP index schema: {manifest_data.get('schema')!r}")
            indexed_targets = _read_indexed_asns(index_dir / "target_asns.txt")
            wanted_asns = {
                asn for asn in (registered_ru_asns | registered_by_kz_asns | set(company_asns))
                if is_selected_asn(asn, registered_ru_asns, registered_by_kz_asns, company_asns)
            }
            if not wanted_asns.issubset(indexed_targets):
                raise SystemExit("BGP index target_asns does not cover selected RIR/company ASNs")

            ip_meta = manifest_data["ipverse"]
            if ip_meta.get("non_object_json"):
                raise SystemExit("Invalid ipverse archive: non-object JSON member")
            archive_json_files = int(ip_meta["archive_json_files"])
            malformed_json = int(ip_meta["malformed_json"])
            invalid_prefixes = int(ip_meta["invalid_prefixes"])
            normalized_prefixes = int(ip_meta["normalized_prefixes"])
            raw_global_v4 = int(ip_meta["raw_global_ipv4"])
            raw_global_v6 = int(ip_meta["raw_global_ipv6"])
            global_prefixes_count = int(ip_meta["unique_global_prefixes"])

            with (index_dir / "regional_asn_observations.jsonl").open(encoding="utf-8") as obs_stream:
                for raw_line in obs_stream:
                    line = raw_line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    asn = int(rec["asn"])
                    country_code = rec["country_code"]
                    is_rir_ru_asn = asn in registered_ru_asns
                    is_rir_by_kz_asn = asn in registered_by_kz_asns
                    is_company_asn = asn in company_asns
                    selected = is_selected_asn(asn, registered_ru_asns, registered_by_kz_asns, company_asns)
                    if not selected:
                        continue
                    row = active_selected_asns.setdefault(asn, {
                        "company_group": company_asns.get(asn, {}).get("group", "-"),
                        "company_entity": company_asns.get(asn, {}).get("entity", "-"),
                        "selection_reason": "+".join(
                            reason for reason, present in (
                                ("RIR_RU", is_rir_ru_asn),
                                ("RIR_BY_KZ", is_rir_by_kz_asn),
                                ("COMPANY_ALLOWLIST", is_company_asn),
                            ) if present
                        ),
                        "handle": rec["handle"],
                        "description": rec["description"],
                        "ipverse_country": country_code,
                        "ipv4": 0,
                        "ipv6": 0,
                    })
                    if is_company_asn:
                        company_ipverse_countries[country_code] += 1
                    if is_rir_ru_asn and country_code != "RU":
                        rir_country_mismatch[country_code] += 1
                    if is_rir_by_kz_asn and country_code not in {"BY", "KZ"}:
                        regional_country_mismatch[country_code] += 1

                    raw_v4 = int(rec["raw_ipv4"])
                    raw_v6 = int(rec["raw_ipv6"])
                    row["ipv4"] += raw_v4
                    row["ipv6"] += raw_v6
                    raw_selected_v4 += raw_v4
                    raw_selected_v6 += raw_v6
                    if is_rir_ru_asn:
                        raw_rir_v4 += raw_v4
                        raw_rir_v6 += raw_v6
                    if is_company_asn:
                        raw_company_v4 += raw_v4
                        raw_company_v6 += raw_v6

                    for normalized in rec["ipv4"]:
                        selected_prefix_origins[normalized].add(asn)
                        if is_rir_ru_asn:
                            rir_prefix_origins[normalized].add(asn)
                        if is_rir_by_kz_asn:
                            regional_prefix_origins[normalized].add(asn)
                        if is_company_asn:
                            company_prefix_origins[normalized].add(asn)
                    for normalized in rec["ipv6"]:
                        # Older Python ipaddress versions render mapped IPv6 as hex.
                        if normalized.startswith("::ffff:") and "." in normalized:
                            normalized = str(ipaddress.ip_network(normalized))
                        selected_prefix_origins[normalized].add(asn)
                        if is_rir_ru_asn:
                            rir_prefix_origins[normalized].add(asn)
                        if is_rir_by_kz_asn:
                            regional_prefix_origins[normalized].add(asn)
                        if is_company_asn:
                            company_prefix_origins[normalized].add(asn)
        except (OSError, ValueError, KeyError) as exc:
            raise SystemExit(f"Invalid BGP index in {index_dir}: {exc}") from exc

    active_selected_asns = {
        asn: row for asn, row in active_selected_asns.items() if row["ipv4"] + row["ipv6"] > 0
    }
    static_overrides = read_overrides() if overrides_path is None else read_overrides(Path(overrides_path))
    for prefix, row in static_overrides.items():
        if not is_selected_asn(row["asn_number"], registered_ru_asns, registered_by_kz_asns, company_asns):
            raise SystemExit(f"Static DIRECT override {prefix} uses an unselected ASN: {row['asn']}")
    unobserved_static = list(unobserved(static_overrides, selected_prefix_origins))
    for prefix, row in unobserved_static:
        print(
            f"::warning::Static DIRECT override {prefix} ({row['asn']}) is not covered by an ipverse observation; review after {row['review_after']}.",
            file=sys.stderr,
        )
    now_dt = now_utc if now_utc is not None else datetime.datetime.now(datetime.UTC)
    for prefix, row in static_overrides.items():
        if datetime.date.fromisoformat(row["review_after"]) <= now_dt.date():
            print(f"::warning::Static DIRECT override {prefix} ({row['asn']}) is due for review.", file=sys.stderr)
    # Project-approved DIRECT overrides survive omission by the rolling BGP window.
    static_prefixes = add_static_prefix_overrides(
        selected_prefix_origins,
        {prefix: row["asn_number"] for prefix, row in static_overrides.items()},
    )
    selected_company_prefix_origins = select_company_prefix_origins(selected_prefix_origins, company_asns)
    missing_static = [
        prefix for prefix, row in static_overrides.items()
        if row["asn_number"] not in selected_prefix_origins.get(prefix, set())
    ]
    if missing_static:
        raise SystemExit("Static DIRECT overrides not inserted: " + ", ".join(sorted(missing_static)))
    if archive_json_files < MIN_AGGREGATED_RECORDS:
        raise SystemExit(f"ipverse sanity check failed: only {archive_json_files} aggregated.json files")
    if malformed_json:
        raise SystemExit(f"ipverse archive contains {malformed_json} malformed JSON files; refusing partial data")
    if len(active_selected_asns) < 25 or not selected_prefix_origins:
        raise SystemExit(
            f"Too few selected ASNs with BGP data: ASNs={len(active_selected_asns)}, prefixes={len(selected_prefix_origins)}"
        )
    active_by_kz_count = sum(1 for asn in active_selected_asns if asn in registered_by_kz_asns)
    # ipverse is an observation window, so a small active count is possible
    # even when the full BY/KZ GeoIP categories are present. Keep this as a
    # low failure threshold rather than requiring 20 currently visible ASNs.
    if active_by_kz_count < 5:
        raise SystemExit(f"Too few active BY/KZ RIR ASNs with BGP announcements: {active_by_kz_count}")
    if global_prefixes_count < MIN_GLOBAL_PREFIXES:
        raise SystemExit(f"Global ipverse prefix set unexpectedly small: {global_prefixes_count}")

    with open(ru_prefixes_path, "w", encoding="utf-8") as output:
        output.write(
            "# DIRECT prefixes selected from RIR-RU/BY/KZ or curated company BGP origins, plus explicit static Yandex DIRECT overrides.\n"
        )
        output.write(
            "# ipverse countryCode is audit-only. [STATIC-DIRECT] marks a project-approved prefix pinned independently of the rolling BGP observation window.\n"
        )
        for prefix in sorted(selected_prefix_origins, key=sort_key):
            origins = []
            for asn in sorted(selected_prefix_origins[prefix]):
                labels = []
                if asn in registered_ru_asns:
                    labels.append("RIR-RU")
                if asn in registered_by_kz_asns:
                    labels.append("RIR-BY/KZ")
                if asn in company_asns:
                    labels.append(company_asns[asn]["group"].replace(" ", "_"))
                origin_label = f"AS{asn}[{'+'.join(labels)}]"
                if prefix in static_overrides and asn == static_overrides[prefix]["asn_number"]:
                    origin_label += "[STATIC-DIRECT]"
                origins.append(origin_label)
            output.write(f"{prefix} # {','.join(origins)}\n")

    if resolved_engine == "python":
        with open(global_prefixes_path, "w", encoding="utf-8") as output:
            output.write("# Union of prefixes in ipverse/as-ip-blocks aggregated.json files\n")
            output.write("# Observation window is up to 90 days; absence here is NOT proof of global unroutability.\n")
            for prefix in sorted(global_prefixes, key=sort_key):
                output.write(prefix + "\n")
    else:
        indexed_global_path = index_dir / "global_bgp_prefixes.txt"
        try:
            with indexed_global_path.open(encoding="utf-8") as src, open(global_prefixes_path, "w", encoding="utf-8") as dst:
                if str(ipaddress.ip_network("::ffff:0:0/96")) == "::ffff:0.0.0.0/96":
                    shutil.copyfileobj(src, dst)
                else:
                    # Keep byte parity on older Python without reparsing ordinary CIDRs.
                    for line in src:
                        if line.startswith("::ffff:") and "." in line:
                            line = str(ipaddress.ip_network(line.rstrip("\n"))) + "\n"
                        dst.write(line)
        except OSError as exc:
            raise SystemExit(f"Failed to read indexed global prefixes: {exc}") from exc

    with open(manifest_path, "w", encoding="utf-8") as output:
        output.write(
            "ASN\tCOMPANY_GROUP\tLEGAL_ENTITY\tINCLUSION_BASIS\tHANDLE\tDESCRIPTION\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\n"
        )
        for asn in sorted(active_selected_asns):
            row = active_selected_asns[asn]
            output.write(
                f"AS{asn}\t{row['company_group']}\t{row['company_entity']}\t{row['selection_reason']}\t"
                f"{row['handle']}\t{row['description']}\t{row['ipverse_country']}\t{row['ipv4']}\t{row['ipv6']}\n"
            )

    with open(company_manifest_path, "w", encoding="utf-8") as output:
        output.write(
            "ASN\tCOMPANY_GROUP\tLEGAL_ENTITY_OR_NOTE\tEVIDENCE\tACTIVE_IN_IPVERSE\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\tALSO_RIR_RU\tALSO_RIR_BY_KZ\n"
        )
        for asn in sorted(company_asns):
            company = company_asns[asn]
            row = active_selected_asns.get(asn)
            output.write(
                f"AS{asn}\t{company['group']}\t{company['entity']}\t{company['evidence']}\t"
                f"{'yes' if row else 'no'}\t{row['ipverse_country'] if row else '-'}\t"
                f"{row['ipv4'] if row else 0}\t{row['ipv6'] if row else 0}\t"
                f"{'yes' if asn in registered_ru_asns else 'no'}\t"
                f"{'yes' if asn in registered_by_kz_asns else 'no'}\n"
            )

    stats = [
        f"Generated UTC: {now_dt.isoformat()}",
        f"ipverse aggregated.json files: {archive_json_files}",
        f"RIR delegated-stats registered RU ASNs: {len(registered_ru_asns)}",
        f"RIR delegated-stats registered BY/KZ ASNs: {len(registered_by_kz_asns)}",
        f"Curated Russian-company ASN allowlist entries: {len(company_asns)}",
        f"Curated company ASNs with ipverse BGP data: {sum(1 for asn in active_selected_asns if asn in company_asns)}",
        f"Selected RIR-RU/BY/KZ or company ASNs with ipverse BGP data: {len(active_selected_asns)}",
        f"Active BY/KZ RIR ASNs with ipverse announcements: {active_by_kz_count}",
        f"Unique prefixes originated by RIR-RU ASNs: {len(rir_prefix_origins)}",
        f"Unique prefixes originated by RIR-BY/KZ ASNs: {len(regional_prefix_origins)}",
        f"Unique prefixes originated by curated Russian-company/affiliate ASNs (observed in ipverse): {len(company_prefix_origins)}",
        f"Unique prefixes in DIRECT company-ASN layer (observed + static overrides): {len(selected_company_prefix_origins)}",
        f"Static DIRECT override list: {', '.join(sorted(static_prefixes, key=sort_key))}",
        f"Static DIRECT BGP-covered overrides: {len(static_prefixes) - len(unobserved_static)} of {len(static_prefixes)}",
        f"Static DIRECT selected overrides: {len(static_prefixes)} of {len(static_prefixes)}",
        f"Unique prefixes in DIRECT ASN-origin/pinned layer (RIR-RU/BY/KZ OR company allowlist): {len(selected_prefix_origins)}",
        f"Raw selected IPv4 prefix records (RIR-RU OR company allowlist): {raw_selected_v4}",
        f"Raw selected IPv6 prefix records (RIR-RU OR company allowlist): {raw_selected_v6}",
        f"Raw company-allowlisted IPv4 prefix records: {raw_company_v4}",
        f"Raw company-allowlisted IPv6 prefix records: {raw_company_v6}",
        f"Raw RIR-RU IPv4 prefix records: {raw_rir_v4}",
        f"Raw RIR-RU IPv6 prefix records: {raw_rir_v6}",
        f"Unique global ipverse prefixes: {global_prefixes_count}",
        f"Raw global IPv4 prefix records: {raw_global_v4}",
        f"Raw global IPv6 prefix records: {raw_global_v6}",
        f"Prefixes originated by multiple selected ASNs: {sum(1 for values in selected_prefix_origins.values() if len(values) > 1)}",
        "Company ASN ipverse countryCode distribution (audit only): " + (", ".join(f"{key}={value}" for key, value in sorted(company_ipverse_countries.items())) or "none"),
        "RIR-RU ASN ipverse countryCode mismatches (audit only): " + (", ".join(f"{key}={value}" for key, value in sorted(rir_country_mismatch.items())) or "none"),
        "RIR-BY/KZ ASN ipverse countryCode mismatches (audit only): " + (", ".join(f"{key}={value}" for key, value in sorted(regional_country_mismatch.items())) or "none"),
        f"Invalid/default prefixes skipped: {invalid_prefixes}",
        f"Non-canonical prefix rows normalized: {normalized_prefixes}",
        "Country handling: ipverse countryCode is not used as an inclusion filter for selected RIR-RU, RIR-BY/KZ or company-affiliate origin ASNs.",
        "Scope: announced prefixes present in ipverse aggregated.json observations (up to 90 days), not a real-time or historical-complete RIB.",
        "ASN allowlist semantics: only prefixes originated by the listed ASN are imported; peer/upstream ASNs are not recursively included.",
    ]
    with open(stats_path, "w", encoding="utf-8") as output:
        output.write("\n".join(stats) + "\n")
    print("=== RU/BY/KZ RIR and company-affiliate ASN BGP extraction ===")
    print("\n".join(stats))


def _parse_cli_args(argv):
    engine = None
    bgp_index_dir = None
    positional = []
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--engine":
            if idx + 1 >= len(argv):
                raise SystemExit("--engine requires a value (python|go)")
            engine = argv[idx + 1]
            idx += 2
        elif arg.startswith("--engine="):
            engine = arg.split("=", 1)[1]
            idx += 1
        elif arg == "--bgp-index-dir":
            if idx + 1 >= len(argv):
                raise SystemExit("--bgp-index-dir requires a directory path")
            bgp_index_dir = argv[idx + 1]
            idx += 2
        elif arg.startswith("--bgp-index-dir="):
            bgp_index_dir = arg.split("=", 1)[1]
            idx += 1
        else:
            positional.append(arg)
            idx += 1
    return positional, engine, bgp_index_dir


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 3 and args[0] == "--self-test":
        self_test_selection()
        parsed_company_asns = read_company_asns(args[1])
        parsed_by_kz_asns = read_rir_asns(args[2], "BY/KZ")
        if 208795 not in parsed_company_asns or 13238 not in parsed_company_asns:
            raise SystemExit("Company ASN registry self-test failed: Yandex/RU affiliate entries missing")
        if 207304 not in parsed_company_asns or 212066 not in parsed_company_asns:
            raise SystemExit("Company ASN registry self-test failed: Yandex Kazakhstan/Turkey origin entries missing")
        if not is_selected_asn(208795, set(), parsed_by_kz_asns, parsed_company_asns):
            raise SystemExit("Company ASN registry self-test failed: non-RU Yandex ASN not selected")
        if not is_selected_asn(212066, set(), parsed_by_kz_asns, parsed_company_asns):
            raise SystemExit("Company ASN registry self-test failed: Yandex Turkey origin ASN not selected")
        if not any(asn in parsed_by_kz_asns for asn in (25106,)):
            raise SystemExit("BY/KZ registry self-test failed: Belarus MTS AS25106 not found")
        print("Company and BY/KZ ASN selection self-test passed; countryCode is audit-only.")
        raise SystemExit(0)

    positional, engine, bgp_index_dir = _parse_cli_args(args)
    if len(positional) != 9:
        raise SystemExit(
            "usage: extractor [--engine python|go] [--bgp-index-dir <dir>] <archive> <rir-ru-asns> "
            "<rir-by-kz-asns> <company-asns> <regional-prefixes> <global-prefixes> <asn-manifest> "
            "<company-manifest> <stats>"
        )
    run_extraction(*positional, engine=engine, bgp_index_dir=bgp_index_dir)


if __name__ == "__main__":
    main()
