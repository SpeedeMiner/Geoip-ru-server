"""Byte-for-byte parity tests between Python BGP parsers and Go `bgp-index`."""
from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import ipaddress
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_v41_direct_provenance as provider_audit
import extract_ru_asn_prefixes_v41 as extractor
import v41_global_infrastructure_shadow as shadow
import v41_riswhois
import v41_unobserved_ipv6_guard as ipv6_guard
import verify_v41_ipverse_archive as verify_ipverse

BUILDER_DIR = SCRIPTS_DIR / "geoip-v37-builder"


@pytest.fixture(scope="module")
def go_builder_bin(tmp_path_factory: pytest.TempPathFactory) -> Path:
    bin_dir = tmp_path_factory.mktemp("geoip_builder_bin")
    exe_name = "geoip-v37-builder.exe" if sys.platform == "win32" else "geoip-v37-builder"
    out_bin = bin_dir / exe_name
    subprocess.run(
        ["go", "build", "-o", str(out_bin), "."],
        cwd=BUILDER_DIR,
        check=True,
    )
    return out_bin


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_tar_gz(path: Path, members: list[tuple[str, bytes | None]]) -> tuple[str, int]:
    buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz,
        tarfile.open(mode="w", fileobj=gz) as tf,
    ):
        for name, payload in members:
            info = tarfile.TarInfo(name=name)
            info.mtime = 0
            if payload is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.mode = 0o644
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    raw = buf.getvalue()
    path.write_bytes(raw)
    return _sha256_bytes(raw), len(raw)


def _write_gzip_lines(path: Path, lines: list[str]) -> tuple[str, int]:
    buf = io.BytesIO()
    payload = ("\n".join(lines) + "\n").encode("ascii")
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(payload)
    raw = buf.getvalue()
    path.write_bytes(raw)
    return _sha256_bytes(raw), len(raw)


def _serialize_origin_evidence(result) -> bytes:
    providers, ownership, ambiguity, diagnostics, ris_meta = result
    normalized = {
        "providers": {
            name: sorted(str(n) for n in nets)
            for name, nets in sorted(providers.items())
        },
        "ownership": ownership,
        "ambiguity": {
            kind: sorted(str(n) for n in nets)
            for kind, nets in sorted(ambiguity.items())
        },
        "diagnostics": diagnostics,
        "ris_meta": ris_meta,
    }
    return (json.dumps(normalized, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _serialize_ipv6_guard(mask, record) -> bytes:
    normalized = {
        "mask": [str(n) for n in sorted(mask)],
        "record": record,
    }
    return (json.dumps(normalized, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _build_synthetic_environment(root: Path) -> dict[str, Path | list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Construct a rich synthetic BGP dataset exercising every consumer edge case."""
    data_dir = root / "data"
    ris_dir = root / "ris"
    data_dir.mkdir(parents=True, exist_ok=True)
    ris_dir.mkdir(parents=True, exist_ok=True)

    # 26 RIR-RU ASNs (20 active + 1 empty + 5 inactive; includes 197695 regional-only).
    ru_asns = [12389, 8359, 31133, 197695] + [40000 + i for i in range(1, 23)]
    rir_ru_path = root / "rir_ru_asns.txt"
    rir_ru_path.write_text(
        "# Synthetic RIR-RU ASNs\n" + "\n".join(f"AS{asn}" for asn in ru_asns) + "\n",
        encoding="utf-8",
    )

    # 25 RIR-BY/KZ ASNs (6 active + 1 empty + 18 inactive).
    by_kz_asns = [25106, 6697, 207304, 9198, 35168, 44397, 50000] + [50000 + i for i in range(1, 19)]
    rir_by_kz_path = root / "rir_by_kz_asns.txt"
    rir_by_kz_path.write_text(
        "# Synthetic RIR-BY/KZ ASNs\n" + "\n".join(f"AS{asn}" for asn in by_kz_asns) + "\n",
        encoding="utf-8",
    )

    # 11 Company ASNs (includes multi-basis RIR+company, foreign-affiliate, 197695, and static override ASN 212066).
    company_rows = [
        (13238, "Yandex", "Yandex LLC", "https://example.test/13238"),
        (208795, "Yandex", "Yandex Cloud KZ", "https://example.test/208795"),
        (207304, "Yandex", "Yandex KZ Origin", "https://example.test/207304"),
        (212066, "Yandex", "Yandex TR Origin", "https://example.test/212066"),
        (47764, "VK", "VK Company", "https://example.test/47764"),
        (197695, "RegRu", "REG.RU Hosting", "https://example.test/197695"),
        (60001, "Selectel", "Selectel Cloud", "https://example.test/60001"),
        (60002, "Ozon Tech", "Ozon Holding", "https://example.test/60002"),
        (60003, "Wildberries", "WB Network", "https://example.test/60003"),
        (60004, "SberCloud", "Cloud Tech", "https://example.test/60004"),
        (60005, "EmptyCorp", "No BGP Routes LLC", "https://example.test/60005"),
    ]
    company_path = root / "company_asns.tsv"
    company_path.write_text(
        "# Curated company ASNs\n"
        + "\n".join(f"AS{asn}\t{grp}\t{ent}\t{url}" for asn, grp, ent, url in company_rows)
        + "\n",
        encoding="utf-8",
    )

    overrides_path = data_dir / "v41-static-overrides.tsv"
    overrides_path.write_text(
        "cidr\tasn\treason\tadded_date\treview_after\n"
        "185.32.187.0/24\tAS212066\tPinned corporate route\t2026-01-01\t2027-06-01\n"
        "2a02:6b8:c00::/40\tAS212066\tPinned corporate IPv6\t2026-01-01\t2027-06-01\n",
        encoding="utf-8",
    )

    # Global infrastructure ASN registry (both DENY_GEOIP_ONLY and SHADOW_ONLY + 1 missing ASN).
    global_reg_path = data_dir / "v41-global-infrastructure-asns.tsv"
    global_reg_path.write_text(
        "ASN\tPROVIDER\tPOLICY\n"
        "AS13335\tCloudflare\tDENY_GEOIP_ONLY\n"
        "AS15169\tGoogle\tDENY_GEOIP_ONLY\n"
        "AS16509\tAmazon\tSHADOW_ONLY\n"
        "AS8075\tMicrosoft\tSHADOW_ONLY\n",
        encoding="utf-8",
    )

    # Build strict-clean ipverse archive members covering:
    # - IPv4, compressed & uncompressed RFC 5952 IPv6, tie-breaks, adjacent blocks, IPv4-mapped IPv6
    # - MOAS conflicts (exact, more-specific, covering, nested global-in-local-in-global)
    # - Empty prefix arrays on selected & global ASNs
    # - Country mismatches, tabs/newlines in handle/description
    members: list[tuple[str, bytes | None]] = [
        ("as-ip-blocks/", None),
        ("as-ip-blocks/README.txt", b"synthetic archive\n"),
    ]

    def add_asn_member(asn: int, country: str, handle: str, desc: str, v4: list[str], v6: list[str]) -> None:
        doc = {
            "asn": asn,
            "metadata": {"countryCode": country, "handle": handle, "description": desc},
            "prefixes": {"ipv4": v4, "ipv6": v6},
        }
        members.append((f"as-ip-blocks/as/{asn}/", None))
        members.append((f"as-ip-blocks/as/{asn}/aggregated.json", json.dumps(doc).encode("utf-8")))

    # Selected RIR-RU ASNs (20 active + 1 empty).
    add_asn_member(
        12389,
        "ru",
        "ROSTELECOM\tAS",
        "PJSC\nRostelecom",
        ["5.3.0.0/16", "198.51.100.0/24"],  # 198.51.100.0/24 is exact MOAS with AS13335
        [
            "2001:0DB8:0100:0000:0000:0000:0000:0000/48",  # uncompressed uppercase -> 2001:db8:100::/48 (exact MOAS with AS13335)
            "2001:0db8:0000:0000:0001:0000:0000:0000/96",  # RFC 5952 tie-break
            "::ffff:c000:200/120",  # selected mapped route: both textual forms must agree
        ],
    )
    add_asn_member(
        8359,
        "NL",  # RIR-RU mismatch audit
        "MTS-AS",
        "MTS PJSC",
        ["198.51.100.0/24", "198.51.102.128/25"],  # multi-selected-ASN prefix + more-specific inside AS15169 /24
        ["2001:db9:301:100::/56"],  # nested local /56 inside global /48 inside local /40 inside global /32
    )
    add_asn_member(
        31133,
        "RU",
        "MF-MGSM",
        "MegaFon",
        ["198.51.0.0/16"],  # covering aggregate over 198.51.100.0/24 (must NOT protect)
        ["2001:db8:500::/48", "2001:db8:501::/48", "2001:db8:502::/48"],  # adjacent IPv6 blocks
    )
    add_asn_member(
        197695,
        "RU",
        "REGRU-AS",
        "REG.RU",
        ["89.108.64.0/19"],
        ["2a00:f940::/32"],
    )
    for idx in range(1, 17):
        add_asn_member(
            40000 + idx,
            "RU",
            f"RU-NET-{idx}",
            f"Russian ISP {idx}",
            [f"100.{64 + idx}.0.0/24"],
            [f"2001:db8:a{idx:02x}::/48"],
        )
    # Empty record on selected RIR-RU ASN.
    add_asn_member(40017, "RU", "EMPTY-RU", "No active routes", [], [])

    # Selected RIR-BY/KZ ASNs (6 active + 1 empty).
    add_asn_member(25106, "BY", "MTS-BY", "Mobile TeleSystems BY", ["178.172.128.0/17"], ["2a02:2208::/32"])
    add_asn_member(6697, "BY", "BELTELECOM", "Beltelecom", ["37.212.0.0/14"], ["2a02:bf0::/33"])
    add_asn_member(207304, "KZ", "YANDEX-KZ", "Yandex KZ", ["77.88.10.0/24"], ["2a02:6b8:b00::/40"])
    add_asn_member(9198, "DE", "KAZTELECOM", "Kazakhtelecom", ["2.132.0.0/14"], [])  # BY/KZ mismatch
    add_asn_member(35168, "KZ", "TRANSTELECOM-KZ", "TTC KZ", ["89.218.0.0/16"], [])
    add_asn_member(44397, "BY", "UNATEL-BY", "Unatel", ["185.152.136.0/22"], [])
    add_asn_member(50000, "KZ", "EMPTY-KZ", "Empty KZ ASN", [], [])

    # Curated company ASNs (foreign affiliates + static override ASN + empty company ASN).
    add_asn_member(13238, "RU", "YANDEX", "Yandex", ["77.88.0.0/18"], ["2a02:6b8::/32"])
    add_asn_member(208795, "KZ", "YANDEX-CLOUD-KZ", "Yandex Cloud KZ", ["130.193.32.0/19"], ["2a02:6b8:c01::/48"])
    add_asn_member(212066, "TR", "YANDEX-TR", "Yandex Turkey", ["185.32.187.0/24"], [])  # v4 covered, v6 static unobserved
    add_asn_member(47764, "RU", "VK-AS", "VK", ["95.163.32.0/19"], ["2a00:1148::/32"])
    add_asn_member(60001, "RU", "SELECTEL", "Selectel", ["92.53.96.0/20"], [])
    add_asn_member(60005, "CY", "EMPTY-CORP", "Empty Company ASN", [], [])

    # Global infrastructure ASNs.
    add_asn_member(
        13335,
        "US",
        "CLOUDFLARENET",
        "Cloudflare, Inc.",
        ["198.51.100.0/24", "198.51.101.0/24", "0.0.0.0/0"],
        [
            "2001:0db8:0100:0000::/48",
            "2001:db9::/32",
            "2001:db9:301::/48",  # nested global /48 inside local /40 (2001:db9:300::/40) inside global /32!
            "::ffff:192.0.2.0/120",
        ],
    )
    add_asn_member(
        15169,
        "US",
        "GOOGLE",
        "Google LLC",
        ["198.51.102.0/24"],
        ["2001:db8:400::/48"],
    )
    add_asn_member(
        16509,
        "US",
        "AMAZON-02",
        "Amazon.com, Inc.",
        ["198.51.103.0/24", "198.51.100.128/25"],  # SHADOW_ONLY: provider when active=False, conflict when active=True!
        ["2001:db8:600::/48"],
    )

    # Non-global foreign ASNs (in-scope MOAS conflicts, duplicate in-member prefix, and out-of-scope routes).
    add_asn_member(
        64500,
        "DE",
        "FOREIGN-MOAS",
        "Foreign Carrier",
        ["198.51.101.0/24", "198.51.101.0/24", "203.0.113.0/24"],  # 198.51.101.0/24 has RIS peers=4 -> demoted!
        ["2001:db9:300::/40", "2001:db8:dead::/48"],  # /40 sits between global /32 and global /48
    )
    add_asn_member(
        64509,
        "FR",
        "EMPTY-FOREIGN",
        "Empty Foreign",
        [],
        [],
    )

    archive_path = root / "as-ip-blocks.tar.gz"
    ipverse_sha, ipverse_bytes = _write_tar_gz(archive_path, members)

    # RISwhois IPv4 & IPv6 dumps with boundary peers (0, 1, 4, 5, 6), AS-SETs, comments, /0, AS0, overbroad IPv6 < /12.
    ris_v4_lines = [
        "% RISwhois IPv4 synthetic dump",
        "# blank and comment lines follow",
        "",
        "13335\t198.51.100.0/24\t25",
        "13335\t192.0.2.0/24\t5",           # Provider outside final must remain in inventory.
        "13335\t198.51.104.0/24\t5",         # RIS-only global route at exact boundary MIN_PEERS=5
        "13335\t198.51.105.0/24\t4",         # Global route below boundary (4 < 5) -> NOT added to providers
        "AS64500\t198.51.101.0/24\t4",       # Low-visibility RIS entry matching ipverse_candidate -> demotes ipverse!
        "64501\t198.51.104.128/25\t5",       # Boundary peers=5 more-specific conflict on RIS-only global route
        "64502\t198.51.104.0/24\t1",         # Weak conflict (peers=1)
        "64503\t198.51.104.0/24\t0",         # Zero-peer conflict (peers=0)
        "{64510, 64511}\t198.51.102.0/24\t6",  # AS-SET conflict (peers=6 >= 5)
        "203.0.113.0/24".replace("203.0.113.0/24", "64520\t203.0.113.0/24\t40"),  # Out-of-scope route
        "0\t198.51.100.0/24\t10",            # AS0 excluded
        "64501\t0.0.0.0/0\t99",              # /0 excluded
    ]
    ris_v6_lines = [
        "% RISwhois IPv6 synthetic dump",
        "",
        "13335\t2001:db8:100::/48\t30",
        "15169\t2001:db8:400::/48\t3",
        "15169\t2001:0db8:0400::/48\t6",     # Duplicate (prefix, asn) promoted from 3 to max=6 (strong only!)
        "15169\t2001:db8:dead::/48\t5",      # Provider outside final must remain in inventory.
        "15169\t2001:db8:700::/48\t5",       # RIS-only global IPv6 route at exact boundary peers=5
        "64501\t2001:db8:700:1::/64\t5",     # More-specific RIS conflict at boundary peers=5
        "64502\t2001:db8:700::/48\t4",       # Weak RIS conflict at boundary peers=4
        "64503\t2001:db8:800::/48\t4",       # Weak-only IPv6 route (preserves 2001:db8:800::/48 in IPv6 guard as LOW_VISIBILITY!)
        "64504\t2001:db8:801::/48\t0",       # peers=0 -> NOT in weak or strong -> UNOBSERVED_BOTH in IPv6 guard!
        "64505\t2000::/3\t50",               # Overbroad (< /12) ignored route #1
        "64506\t2000::/3\t60",               # Multi-origin on same overbroad /3 -> still counted once!
        "64507\t::ffff:192.0.2.0/120\t15",   # IPv4-mapped IPv6 excluded
        "64507\t::/0\t15",                   # ::/0 excluded
    ]

    ris4_path = ris_dir / "riswhoisdump.IPv4.gz"
    ris6_path = ris_dir / "riswhoisdump.IPv6.gz"
    ris4_sha, ris4_bytes = _write_gzip_lines(ris4_path, ris_v4_lines)
    ris6_sha, ris6_bytes = _write_gzip_lines(ris6_path, ris_v6_lines)

    ris_manifest = {
        "schema": 1,
        "min_peers_seeing": 5,
        "ipverse_sha256": ipverse_sha,
        "policy_sha256": "0" * 64,
        "sources": {
            "4": {
                "url": v41_riswhois.URLS[4],
                "status": "available",
                "sha256": ris4_sha,
                "bytes": ris4_bytes,
            },
            "6": {
                "url": v41_riswhois.URLS[6],
                "status": "available",
                "sha256": ris6_sha,
                "bytes": ris6_bytes,
            },
        },
    }
    ris_manifest_bytes = (json.dumps(ris_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (ris_dir / "riswhois-manifest.json").write_bytes(ris_manifest_bytes)
    _write_tar_gz(
        ris_dir / "v41-riswhois-inputs.tar.gz",
        [
            ("riswhois-manifest.json", ris_manifest_bytes),
            ("riswhoisdump.IPv4.gz", ris4_path.read_bytes()),
            ("riswhoisdump.IPv6.gz", ris6_path.read_bytes()),
        ],
    )

    # RIR delegated files + provenance + golden routing fixtures for v41_unobserved_ipv6_guard.
    prov_rows = [
        ("ipverse", "as-ip-blocks.tar.gz", "https://example.test/as-ip-blocks.tar.gz", ipverse_sha, str(ipverse_bytes), "downloaded"),
    ]
    rir_ipv6_allocs = {
        "ripencc": [
            ("RU", "2001:db8:900::", "48", "allocated"),   # Regional unobserved -> retained!
            ("DE", "2001:db8:801::", "48", "allocated"),   # Foreign with RIS peers=0 -> removed under group "DE"!
            ("NL", "2001:db8:902::", "48", "allocated"),   # Foreign unobserved -> removed under group "NL"!
            ("US", "2001:db8:800::", "48", "allocated"),   # Foreign with RIS peers=4 -> LOW_VISIBILITY -> kept!
        ],
        "arin": [("US", "2001:db8:903::", "48", "assigned")],      # Protected unobserved -> retained!
        "apnic": [("JP", "2001:db8:904::", "48", "allocated")],    # Golden fixture unobserved -> retained!
        "lacnic": [("BR", "2001:db8:905::", "48", "available")],   # Available status unobserved -> removed under "available"!
        "afrinic": [("ZA", "2001:db8:100::", "48", "allocated")],  # Observed in ipverse+RIS -> kept!
    }
    for reg, filename in ipv6_guard.RIRS.items():
        v6_rows = rir_ipv6_allocs[reg]
        total_records = 2 + len(v6_rows)
        lines = [
            f"2|{reg}|20261207|{total_records}|19830101|20261207|+0000",
            f"{reg}|*|asn|*|1|summary",
            f"{reg}|*|ipv4|*|1|summary",
            f"{reg}|*|ipv6|*|{len(v6_rows)}|summary",
            f"{reg}|RU|asn|12389|1|20000101|allocated",
            f"{reg}|RU|ipv4|5.3.0.0|65536|20000101|allocated",
        ]
        for cc, start, plen, status in v6_rows:
            lines.append(f"{reg}|{cc}|ipv6|{start}|{plen}|20200101|{status}")
        raw_rir = ("\n".join(lines) + "\n").encode("utf-8")
        (root / filename).write_bytes(raw_rir)
        prov_rows.append((reg, filename, f"https://example.test/{filename}", _sha256_bytes(raw_rir), str(len(raw_rir)), "downloaded"))

    prov_path = root / "geoip_RU_input_provenance.tsv"
    prov_lines = ["\t".join(verify_ipverse.HEADER)] + ["\t".join(r) for r in prov_rows]
    prov_path.write_text("\n".join(prov_lines) + "\n", encoding="utf-8")

    fixtures_path = data_dir / "v41-routing-fixtures.tsv"
    fixtures_path.write_text(
        "address\tevidence_type\n"
        "2001:db8:904::1/128\tINDEPENDENT_BGP\n"
        "2001:db8:999::1/128\tSNAPSHOT_POLICY\n",
        encoding="utf-8",
    )

    final_networks = [
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("198.51.101.0/24"),
        ipaddress.ip_network("198.51.102.0/24"),
        ipaddress.ip_network("198.51.103.0/24"),
        ipaddress.ip_network("198.51.104.0/24"),
        ipaddress.ip_network("198.51.105.0/24"),
        ipaddress.ip_network("2001:db8:100::/48"),
        ipaddress.ip_network("2001:db9:300::/40"),
        ipaddress.ip_network("2001:db8:400::/48"),
        ipaddress.ip_network("2001:db8:500::/48"),
        ipaddress.ip_network("2001:db8:501::/48"),
        ipaddress.ip_network("2001:db8:700::/48"),
        ipaddress.ip_network("2001:db8:800::/48"),
        ipaddress.ip_network("2001:db8:801::/48"),
        ipaddress.ip_network("2001:db8:900::/48"),
        ipaddress.ip_network("2001:db8:902::/48"),
        ipaddress.ip_network("2001:db8:903::/48"),
        ipaddress.ip_network("2001:db8:904::/48"),
        ipaddress.ip_network("2001:db8:905::/48"),
        ipaddress.ip_network("2001:db8:906::/48"),  # No RIR record & unobserved -> removed under "no-RIR-record"!
    ]
    scope_path = root / "scope_prefixes.txt"
    scope_path.write_text("\n".join(str(n) for n in final_networks) + "\n", encoding="utf-8")

    return {
        "root": root,
        "data_dir": data_dir,
        "ris_dir": ris_dir,
        "archive": archive_path,
        "ris4": ris4_path,
        "ris6": ris6_path,
        "rir_ru": rir_ru_path,
        "rir_by_kz": rir_by_kz_path,
        "company": company_path,
        "overrides": overrides_path,
        "global_reg": global_reg_path,
        "scope": scope_path,
        "final": final_networks,
    }


@pytest.mark.parametrize("family,scope_cidr,rows,expected", [
    (4, "198.51.100.0/24", [
        ("192.0.2.0/24", 64500, 50),
        ("198.51.0.0/16", 64501, 5),
        ("198.51.100.0/24", 64502, 0),
        ("198.51.100.0/24", 64503, 4),
        ("198.51.100.128/25", 64504, 5),
        ("198.51.101.0/24", 64505, 50),
    ], {
        "198.51.0.0/16": {64501: 5},
        "198.51.100.0/24": {64502: 0, 64503: 4},
        "198.51.100.128/25": {64504: 5},
    }),
    (6, "2001:db8:100::/48", [
        ("2000::/3", 64501, 5),
        ("2001:db8:100::/48", 64502, 0),
        ("2001:db8:100::/48", 64503, 4),
        ("2001:db8:100:1::/64", 64504, 5),
        ("2001:db8:101::/48", 64505, 50),
    ], {
        "2000::/3": {64501: 5},
        "2001:db8:100::/48": {64502: 0, 64503: 4},
        "2001:db8:100:1::/64": {64504: 5},
    }),
])
def test_go_ris_scope_filters_before_network_allocation(
    tmp_path, monkeypatch, family, scope_cidr, rows, expected,
):
    path = tmp_path / "synthetic-ris.txt"
    path.write_text(
        "cidr\tasn\tpeers\n"
        + "".join(f"{cidr}\t{asn}\t{peers}\n" for cidr, asn, peers in rows),
        encoding="utf-8",
    )
    scope_net = ipaddress.ip_network(scope_cidr)
    lo, hi = int(scope_net.network_address), int(scope_net.broadcast_address)
    net_cls = shadow._NETWORK_CLASS_BY_FAMILY[family]
    allocated = []

    def checked_network(value):
        network = net_cls(value)
        assert network.overlaps(scope_net), "out-of-scope network materialized"
        allocated.append(network)
        return network

    monkeypatch.setitem(shadow._NETWORK_CLASS_BY_FAMILY, family, checked_network)
    table = shadow._read_scoped_ris_table(path, family, [(lo, hi)], [hi])
    assert {str(n): origins for n, origins in table.items()} == expected
    assert len(allocated) == sum(len(origins) for origins in expected.values())
    assert shadow._read_scoped_ris_table(path, family, [], []) == {}
    # Invalid CIDRs must still fail validation even when the scope is empty.
    bad_cidr = f"{scope_net.network_address + 1}/{scope_net.prefixlen}"
    path.write_text(f"cidr\tasn\tpeers\n{bad_cidr}\t64500\t5\n", encoding="utf-8")
    with pytest.raises(ValueError):
        shadow._read_scoped_ris_table(path, family, [], [])


def test_full_shadow_parity_go_equals_python(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    go_builder_bin: Path,
) -> None:
    env = _build_synthetic_environment(tmp_path)

    # Lower production volume floors identically for both engines on the synthetic snapshot.
    monkeypatch.setattr(extractor, "MIN_AGGREGATED_RECORDS", 10)
    monkeypatch.setattr(extractor, "MIN_GLOBAL_PREFIXES", 10)
    monkeypatch.setattr(ipv6_guard, "MIN_AGGREGATED_RECORDS", 10)
    monkeypatch.setattr(ipv6_guard, "DATA", env["data_dir"])
    monkeypatch.setattr(verify_ipverse, "MIN_BYTES", 100)
    monkeypatch.setitem(v41_riswhois.DEFAULT_MIN_ROWS, 4, 5)
    monkeypatch.setitem(v41_riswhois.DEFAULT_MIN_ROWS, 6, 5)

    # Build Go BGP index (both scoped and unscoped) in single streaming passes.
    scoped_idx = tmp_path / "bgp_index_scoped"
    subprocess.run(
        [
            str(go_builder_bin),
            "bgp-index",
            "--ipverse-archive", str(env["archive"]),
            "--ris-ipv4", str(env["ris4"]),
            "--ris-ipv6", str(env["ris6"]),
            "--rir-ru-asns", str(env["rir_ru"]),
            "--rir-by-kz-asns", str(env["rir_by_kz"]),
            "--company-asns", str(env["company"]),
            "--global-asns", str(env["global_reg"]),
            "--scope-prefixes", str(env["scope"]),
            "--out-dir", str(scoped_idx),
        ],
        check=True,
    )

    unscoped_idx = tmp_path / "bgp_index_unscoped"
    subprocess.run(
        [
            str(go_builder_bin),
            "bgp-index",
            "--ipverse-archive", str(env["archive"]),
            "--ris-ipv4", str(env["ris4"]),
            "--ris-ipv6", str(env["ris6"]),
            "--rir-ru-asns", str(env["rir_ru"]),
            "--rir-by-kz-asns", str(env["rir_by_kz"]),
            "--company-asns", str(env["company"]),
            "--global-asns", str(env["global_reg"]),
            "--out-dir", str(unscoped_idx),
        ],
        check=True,
    )

    # 1. Byte-for-byte parity for extract_ru_asn_prefixes_v41.py (all 5 output files including global_bgp_prefixes).
    fixed_now = datetime.datetime(2026, 12, 7, 18, 0, 0, tzinfo=datetime.UTC)
    py_ext_dir = tmp_path / "ext_py"
    go_ext_dir = tmp_path / "ext_go"
    py_ext_dir.mkdir()
    go_ext_dir.mkdir()

    out_names = ("ru_prefixes.txt", "global_bgp_prefixes.txt", "asn_manifest.tsv", "company_manifest.tsv", "stats.txt")
    extractor.run_extraction(
        env["archive"],
        env["rir_ru"],
        env["rir_by_kz"],
        env["company"],
        *(py_ext_dir / n for n in out_names),
        engine="python",
        overrides_path=env["overrides"],
        now_utc=fixed_now,
    )
    extractor.run_extraction(
        env["archive"],
        env["rir_ru"],
        env["rir_by_kz"],
        env["company"],
        *(go_ext_dir / n for n in out_names),
        engine="go",
        bgp_index_dir=scoped_idx,
        overrides_path=env["overrides"],
        now_utc=fixed_now,
    )
    for name in out_names:
        py_bytes = (py_ext_dir / name).read_bytes()
        go_bytes = (go_ext_dir / name).read_bytes()
        assert py_bytes == go_bytes, f"byte mismatch in extractor output {name}"
        assert len(py_bytes) > 0

    # 2. Byte-for-byte parity for v41_global_infrastructure_shadow.origin_evidence across active & scoped modes.
    for active in (False, True):
        for scoped in (False, True):
            py_ev = shadow.origin_evidence(
                env["archive"],
                env["global_reg"],
                env["final"],
                env["ris_dir"],
                active=active,
                scoped=scoped,
                engine="python",
            )
            go_ev_scoped = shadow.origin_evidence(
                env["archive"],
                env["global_reg"],
                env["final"],
                env["ris_dir"],
                active=active,
                scoped=scoped,
                engine="go",
                bgp_index_dir=scoped_idx,
            )
            go_ev_unscoped = shadow.origin_evidence(
                env["archive"],
                env["global_reg"],
                env["final"],
                env["ris_dir"],
                active=active,
                scoped=scoped,
                engine="go",
                bgp_index_dir=unscoped_idx,
            )
            py_payload = _serialize_origin_evidence(py_ev)
            assert py_payload == _serialize_origin_evidence(go_ev_scoped), (
                f"origin_evidence mismatch (scoped index) for active={active}, scoped={scoped}"
            )
            assert py_payload == _serialize_origin_evidence(go_ev_unscoped), (
                f"origin_evidence mismatch (unscoped index) for active={active}, scoped={scoped}"
            )

    selected = {"origin:AS64501": set(env["final"])}
    expected_moas = {name: set(nets) for name, nets in selected.items()}
    count = provider_audit.add_exact_moas_evidence(env["root"], expected_moas)
    assert count > 0
    for idx in (scoped_idx, unscoped_idx):
        indexed = {name: set(nets) for name, nets in selected.items()}
        assert provider_audit.add_exact_moas_evidence(env["root"], indexed, bgp_index_dir=idx) == count
        assert indexed == expected_moas
    moas_tsv = scoped_idx / "exact_moas.tsv"
    original_moas = moas_tsv.read_bytes()
    moas_tsv.write_bytes(original_moas[:-1])
    with pytest.raises(ValueError, match="exact MOAS table SHA-256 mismatch"):
        provider_audit.add_exact_moas_evidence(env["root"], selected, bgp_index_dir=scoped_idx)
    moas_tsv.write_bytes(original_moas)

    # Compare the public reports on the pre-guard scope while binding the final DAT.
    # Stub the non-BGP attribution layers, which are shared by both engines.
    root, data = env["root"], env["data_dir"]
    final = set(env["final"])
    moas = ipaddress.ip_network("198.51.100.0/24")
    dat = shadow.b.encode_geoip({"RU": final - {moas}, "PRIVATE": set()})
    (root / "geoip_RU.dat").write_bytes(dat)
    (root / "geoip_RU_v41_manifest.json").write_text(json.dumps({"output_sha256": _sha256_bytes(dat)}))
    pre_guard = root / "v41-global-pre-guard.dat"
    pre_guard.write_bytes(shadow.b.encode_geoip({"RU": final, "PRIVATE": set()}))
    monkeypatch.setattr(shadow, "read_layers", lambda *args, **kwargs: ({"hydra-direct": final}, {}))
    monkeypatch.setattr(shadow, "read_registry", lambda path: {})
    monkeypatch.setattr(shadow, "geographic_sources", lambda root: {"fixture-geography": final})

    report_dirs = [root / name for name in ("shadow-python", "shadow-go", "shadow-go-scoped")]
    for output, engine, index in zip(report_dirs, ("python", "go", "go"), (None, unscoped_idx, scoped_idx), strict=True):
        report = shadow.run(root, data, env["global_reg"], output, env["ris_dir"], engine=engine, bgp_index_dir=index)
        assert report["dat_sha256"] == _sha256_bytes(dat)
        assert report["ipverse_sha256"] == _sha256_bytes(env["archive"].read_bytes())
        assert report["registry_sha256"] == _sha256_bytes(env["global_reg"].read_bytes())
        assert report["origin_diagnostics"]["weak"]
    for name in ("v41-global-infrastructure-summary.json", "v41-global-infrastructure-audit.tsv"):
        expected = (report_dirs[0] / name).read_bytes()
        for output in report_dirs[1:]:
            assert _sha256_bytes((output / name).read_bytes()) == _sha256_bytes(expected), name
    rows = (report_dirs[0] / "v41-global-infrastructure-audit.tsv").read_text().splitlines()[1:]
    assert any(family == "4" and "exact-moas" in evidence and ipaddress.ip_network(cidr).subnet_of(moas)
               for _, family, cidr, _, _, evidence in (row.split("\t") for row in rows))

    pre_guard.write_bytes(shadow.b.encode_geoip({"RU": final | {ipaddress.ip_network("192.0.2.0/24")}}))
    with pytest.raises(ValueError, match="scope does not cover final prefixes"):
        shadow.run(root, data, env["global_reg"], report_dirs[2], env["ris_dir"], engine="go", bgp_index_dir=scoped_idx)
    index_manifest = unscoped_idx / "index-manifest.json"
    stale = json.loads(index_manifest.read_text(encoding="utf-8"))
    stale["ipverse"]["sha256"] = "0" * 64
    index_manifest.write_text(json.dumps(stale), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 differs from the candidate archive"):
        shadow.run(root, data, env["global_reg"], report_dirs[1], env["ris_dir"], engine="go", bgp_index_dir=unscoped_idx)

    # 3. Byte-for-byte parity for v41_unobserved_ipv6_guard.compute.
    protected = {ipaddress.ip_network("2001:db8:903::/48")}
    py_mask, py_rec = ipv6_guard.compute(
        env["final"],
        protected,
        env["root"],
        env["ris_dir"],
        engine="python",
    )
    go_mask, go_rec = ipv6_guard.compute(
        env["final"],
        protected,
        env["root"],
        env["ris_dir"],
        engine="go",
        bgp_index_dir=scoped_idx,
    )
    assert py_rec["status"] == "applied"
    assert py_rec["ignored_overbroad_ris_routes"] == 1
    assert py_rec["removed_cidrs"] > 0
    assert _serialize_ipv6_guard(py_mask, py_rec) == _serialize_ipv6_guard(go_mask, go_rec)

    # A differently configured index must never establish false IPv6 absence.
    manifest_path = scoped_idx / "index-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["min_peers"] = 6
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="thresholds do not match"):
        ipv6_guard.load_ris(env["ris_dir"], engine="go", bgp_index_dir=scoped_idx)


def test_noncanonical_and_malformed_record_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    go_builder_bin: Path,
) -> None:
    """Verify host-bit normalization, invalid CIDR skipping, and strict consumer error isolation."""
    env = _build_synthetic_environment(tmp_path)
    monkeypatch.setattr(extractor, "MIN_AGGREGATED_RECORDS", 1)
    monkeypatch.setattr(extractor, "MIN_GLOBAL_PREFIXES", 1)
    monkeypatch.setattr(ipv6_guard, "MIN_AGGREGATED_RECORDS", 1)
    monkeypatch.setattr(ipv6_guard, "DATA", env["data_dir"])
    monkeypatch.setattr(verify_ipverse, "MIN_BYTES", 50)
    monkeypatch.setitem(v41_riswhois.DEFAULT_MIN_ROWS, 4, 1)
    monkeypatch.setitem(v41_riswhois.DEFAULT_MIN_ROWS, 6, 1)

    # Replace archive with one containing host-bits IPv4/IPv6 + invalid IPv4 CIDR string:
    # - extractor normalizes host bits and counts invalid IPv4 + /0;
    # - ipv6_guard ignores unparsed IPv4 strings and normalizes host-bits IPv6;
    # - shadow.origin_evidence rejects non-canonical/invalid CIDRs with ValueError.
    noisy_members: list[tuple[str, bytes | None]] = []
    noisy_asns = (
        [(12389, "RU", ["198.51.100.9/24", "0.0.0.1/0", "not-a-cidr"], ["2001:0DB8:0100::99/48"])]
        + [(40000 + i, "RU", [f"100.{70 + i}.0.5/24"], [f"2001:db8:b{i:02x}::1/48"]) for i in range(1, 20)]
        + [
            (25106, "BY", ["178.172.128.1/17"], ["2a02:2208::1/32"]),
            (6697, "BY", ["37.212.0.1/14"], []),
            (207304, "KZ", ["77.88.10.1/24"], []),
            (9198, "KZ", ["2.132.0.1/14"], []),
            (35168, "KZ", ["89.218.0.1/16"], []),
            (212066, "TR", ["185.32.187.0/24"], []),
            (13335, "US", ["198.51.100.0/24"], ["2001:db8:100::/48"]),
        ]
    )
    for asn, cc, v4, v6 in noisy_asns:
        payload = json.dumps({
            "asn": asn,
            "metadata": {"countryCode": cc, "handle": f"H{asn}", "description": f"D{asn}"},
            "prefixes": {"ipv4": v4, "ipv6": v6},
        }).encode("utf-8")
        noisy_members.append((f"as-ip-blocks/as/{asn}/aggregated.json", payload))

    noisy_sha, noisy_bytes = _write_tar_gz(env["archive"], noisy_members)

    # Update provenance binding for the new archive digest/bytes.
    prov_path = env["root"] / "geoip_RU_input_provenance.tsv"
    prov_lines = prov_path.read_text(encoding="utf-8").splitlines()
    updated = []
    for line in prov_lines:
        if "\tas-ip-blocks.tar.gz\t" in line:
            parts = line.split("\t")
            parts[3], parts[4] = noisy_sha, str(noisy_bytes)
            line = "\t".join(parts)
        updated.append(line)
    prov_path.write_text("\n".join(updated) + "\n", encoding="utf-8")

    idx_dir = tmp_path / "noisy_idx"
    subprocess.run(
        [
            str(go_builder_bin),
            "bgp-index",
            "--ipverse-archive", str(env["archive"]),
            "--ris-ipv4", str(env["ris4"]),
            "--ris-ipv6", str(env["ris6"]),
            "--rir-ru-asns", str(env["rir_ru"]),
            "--rir-by-kz-asns", str(env["rir_by_kz"]),
            "--company-asns", str(env["company"]),
            "--global-asns", str(env["global_reg"]),
            "--out-dir", str(idx_dir),
        ],
        check=True,
    )

    fixed_now = datetime.datetime(2026, 12, 7, 19, 0, 0, tzinfo=datetime.UTC)
    py_dir, go_dir = tmp_path / "noisy_py", tmp_path / "noisy_go"
    py_dir.mkdir()
    go_dir.mkdir()
    names = ("ru.txt", "global.txt", "asn.tsv", "comp.tsv", "stats.txt")

    extractor.run_extraction(
        env["archive"], env["rir_ru"], env["rir_by_kz"], env["company"],
        *(py_dir / n for n in names),
        engine="python", overrides_path=env["overrides"], now_utc=fixed_now,
    )
    extractor.run_extraction(
        env["archive"], env["rir_ru"], env["rir_by_kz"], env["company"],
        *(go_dir / n for n in names),
        engine="go", bgp_index_dir=idx_dir, overrides_path=env["overrides"], now_utc=fixed_now,
    )
    for n in names:
        assert (py_dir / n).read_bytes() == (go_dir / n).read_bytes(), f"noisy extractor mismatch in {n}"

    # IPv6 guard must succeed identically (unparsed IPv4 strings ignored; IPv6 host-bits normalized).
    py_mask, py_rec = ipv6_guard.compute(env["final"], set(), env["root"], env["ris_dir"], engine="python")
    go_mask, go_rec = ipv6_guard.compute(
        env["final"], set(), env["root"], env["ris_dir"], engine="go", bgp_index_dir=idx_dir
    )
    assert py_rec["status"] == "applied"
    assert _serialize_ipv6_guard(py_mask, py_rec) == _serialize_ipv6_guard(go_mask, go_rec)

    # Shadow origin_evidence must fail closed with ValueError under BOTH engines.
    with pytest.raises(ValueError):
        shadow.origin_evidence(env["archive"], env["global_reg"], env["final"], env["ris_dir"], engine="python")
    with pytest.raises(ValueError):
        shadow.origin_evidence(
            env["archive"], env["global_reg"], env["final"], env["ris_dir"], engine="go", bgp_index_dir=idx_dir
        )


def test_extractor_cli_argument_parsing() -> None:
    pos, eng, idx = extractor._parse_cli_args(["a", "b", "c", "d", "e", "f", "g", "h", "i"])
    assert (len(pos), eng, idx) == (9, None, None)
    assert extractor._resolve_engine(eng, idx) == ("python", None)

    pos, eng, idx = extractor._parse_cli_args(
        ["--engine=go", "--bgp-index-dir", "/tmp/bgp-idx", "a", "b", "c", "d", "e", "f", "g", "h", "i"]
    )
    assert (len(pos), eng, idx) == (9, "go", "/tmp/bgp-idx")
    assert extractor._resolve_engine(eng, idx) == ("go", Path("/tmp/bgp-idx"))

    with pytest.raises(SystemExit):
        extractor._resolve_engine("go", None)



def test_ris_parse_parallel_and_selection(go_builder_bin, tmp_path, monkeypatch):
    paths = {family: tmp_path / f"{family}.gz" for family in (4, 6)}
    _write_gzip_lines(paths[4], [
        "% comment", "AS64500 1.2.3.0/24 4", "64500 1.2.3.0/255.255.255.0 5",
        "{64500,64501} 1.2.3.0/24 6", "as64500 1.2.3.0/24 2",
        "4294967296 1.2.4.0/24 99", "64501 0.0.0.0/0 3",
        "4294967295 1.2.5.0/24 1_000", "64500 1.2.6.0/24 0",
        "64500 1.2.5.0/24 9223372036854775808\r64500 1.2.5.0/24 99999999999999999999",
    ])
    _write_gzip_lines(paths[6], [
        "64500 2001:db8::/32 3", "64500 2001:db8::/32 0", "64501 2001:db8::/32 1",
        "64501 2001:db8::/32 8", "64500 ::ffff:192.0.2.0/120 9", "64500 ::/0 99",
        "64500 2000::/3 9",
    ])
    expected = {f: v41_riswhois._parse_dump_python(p, f, 1) for f, p in paths.items()}
    monkeypatch.setenv("V42_GEOIP_BUILDER", str(go_builder_bin))
    for _ in range(3):
        assert v41_riswhois.parse_dumps(paths, 1) == expected
    selected = {64500}
    assert v41_riswhois.parse_dumps(paths, 1, asns=selected) == {
        f: v41_riswhois._parse_dump_python(p, f, 1, retain=lambda _, a: a in selected)
        for f, p in paths.items()
    }
    assert v41_riswhois.parse_dumps(paths, 1, asns=set(), allow_empty_selection=True) == {
        f: ({}, counts) for f, (_, counts) in expected.items()
    }
    with pytest.raises(ValueError):
        v41_riswhois.parse_dumps(paths, 1, asns=set())
    with pytest.raises(ValueError):
        v41_riswhois.parse_dumps(paths, 100)


@pytest.mark.parametrize("line", [
    "1234 2001:db8::1/64 5", "1234 2001:db8::/32 -1", "1234 1.2.3.0/24 5",
    "1234 2001:db8::/32 1__0", "malformed", None,
])
def test_ris_parse_worker_errors(go_builder_bin, tmp_path, monkeypatch, line):
    v4, v6 = tmp_path / "v4.gz", tmp_path / "v6.gz"
    _write_gzip_lines(v4, ["64500 1.2.3.0/24 5"])
    _write_gzip_lines(v6, [line or "64500 2001:db8::/32 5"])
    if line is None:
        v6.write_bytes(v6.read_bytes()[:-5])
    with pytest.raises((ValueError, EOFError)):
        v41_riswhois._parse_dump_python(v6, 6, 1)
    monkeypatch.setenv("V42_GEOIP_BUILDER", str(go_builder_bin))
    with pytest.raises(ValueError, match="worker failed"):
        v41_riswhois.parse_dumps({4: v4, 6: v6}, 1)


def test_source_health_reports_match_python(go_builder_bin, tmp_path, monkeypatch):
    import os

    import validate_v41_source_health as health

    monkeypatch.delenv("V42_GEOIP_BUILDER", raising=False)
    snapshots, reference = [], []
    derived = {"Telegram": {ipaddress.ip_network("192.0.2.0/24")}}
    sentinels = {ipaddress.ip_address("192.0.2.1"): "PROXY",
                 ipaddress.ip_address("2001:db8::1"): "DIRECT",
                 ipaddress.ip_address("10.0.0.1"): "PRIVATE"}
    tar_padding = os.urandom(5_000_000)
    for i in range(2):
        root = tmp_path / str(i)
        root.mkdir()
        archive = root / "as-ip-blocks.tar.gz"
        with tarfile.open(archive, "w:gz", compresslevel=1) as tar:
            padding = tarfile.TarInfo("padding")
            padding.size = len(tar_padding)
            tar.addfile(padding, io.BytesIO(tar_padding))
            for asn in range(1, 10001):
                prefixes = {"ipv4": [], "ipv6": []}
                if asn == 1:
                    prefixes = {"ipv4": ["192.0.2.0/25" if i else "192.0.2.0/24"],
                                "ipv6": ["2001:db8::/32"]}
                payload = json.dumps({"asn": asn, "metadata": {}, "prefixes": prefixes}).encode()
                info = tarfile.TarInfo(f"snapshot/as/{asn}/aggregated.json")
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        block = root / "antifilter-subnet.lst"
        block.write_text("IP-CIDR,192.0.2.128/25 # fixture\n" if i else "192.0.2.0/24\n",
                         encoding="utf-8")
        rir = root / "delegated-test"
        rir.write_text("2|test|20260101|3|0|20260101|+0000\n"
                       "test|*|asn|*|1|summary\n"
                       "test|*|ipv4|*|1|summary\n"
                       "test|*|ipv6|*|1|summary\n"
                       f"test|XX|asn|{64496+i}|1|20260101|allocated\n"
                       "test|XX|ipv4|192.0.2.0|256|20260101|allocated\n"
                       "test|XX|ipv6|2001:db8::|32|20260101|allocated\n", encoding="utf-8")
        ris = []
        from_ris = {}
        for family, minimum, cidr in ((4, 100000, "192.0.2.0/24"), (6, 10000, "2001:db8::/32")):
            path = root / f"ris{family}.gz"
            with gzip.open(path, "wt", encoding="ascii") as stream:
                stream.write(f"64496 {cidr} 5\n" * minimum)
                stream.write(f"64497 {cidr} 4\n")
                stream.write(f"64497 {cidr} {5 if i else 3}\n")
                if i and family == 6:
                    stream.write("64496 2000::/3 3\n")
            _, counts = v41_riswhois._parse_dump_python(path, family)
            ris.append({"path": str(path), "sha256": v41_riswhois.digest(path),
                        "bytes": path.stat().st_size, "counts": counts})
            from_ris[str(family)] = {"url": v41_riswhois.URLS[family], "status": "available",
                                     "sha256": ris[-1]["sha256"], "bytes": ris[-1]["bytes"], "counts": counts}
        ris_bundle = root / "bundle.tar.gz"
        ris_manifest = root / "manifest.json"
        ris_manifest.write_text(json.dumps({"schema": 1, "min_peers_seeing": 5, "sources": from_ris}))
        with tarfile.open(ris_bundle, "w:gz") as tar:
            tar.add(ris_manifest, "riswhois-manifest.json")
            for family, spec in zip((4, 6), ris, strict=True):
                tar.add(spec["path"], f"riswhoisdump.IPv{family}.gz")

        semantic = root / "prefixes.tsv"
        health.write_semantic_inputs(semantic, derived, {})
        snapshots.append({"prefixes": str(semantic), "ipverse": str(archive), "ris": ris,
                          "rir": [{"name": rir.name, "path": str(rir), "registry": "test"}],
                          "block": [{"name": block.name, "path": str(block)}]})
        nets, asns = health.strict_ipverse_inventory(archive)
        rir_groups, rir_asns = health.strict_rir_inventory(rir, "test")
        raw = (rir_groups |
               {archive.name: nets, block.name: health.strict_block_inventory(block)},
               {archive.name: asns, rir.name: rir_asns})
        reference.append((raw, health.ris_inventory(ris_bundle, {
            "global_infrastructure_guard": {"ris_inputs_sha256": v41_riswhois.digest(ris_bundle),
                                            "ris_sources": from_ris}})))

    sentinel_file = tmp_path / "sentinels.tsv"
    sentinel_file.write_bytes(("address\texpected\n" +
                               "".join(f"{addr}\t{role}\n" for addr, role in sentinels.items())).encode())
    guard_file = tmp_path / "guards.tsv"
    guard_file.write_text("ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\n"
                          "AS64500\tTest\tDENY_GEOIP_ONLY\turl\towner\tevidence\n", encoding="utf-8")
    request = {"snapshots": snapshots, "guard_path": str(guard_file), "sentinel_path": str(sentinel_file),
               "sentinel_sha256": hashlib.sha256(sentinel_file.read_bytes()).hexdigest()}
    for _ in range(2):
        v41_riswhois.run_builder(go_builder_bin, "source-health-inventory", request, tmp_path)
        result = json.loads((tmp_path / "health.json").read_bytes())
        assert "error" not in result
        old_raw, new_raw = (pair[0] for pair in reference)
        expected_ris = health.compare_ris_inventory(reference[0][1], reference[1][1],
                                                   previous_assignments=health.broad_ipverse_assignments(old_raw),
                                                   candidate_assignments=health.broad_ipverse_assignments(new_raw),
                                                   global_guard_asns={64500})
        actual = ((result["derived"], result["derived_sentinels"]),
                  [*result["raw"], *result["raw_sentinels"], *result["records"]], result["ris"])
        assert actual == (
            (health.compare_semantics(derived, derived), health.compare_sentinels(derived, derived, sentinels)),
            health.compare_raw_inventories(old_raw, new_raw, sentinels=sentinels), expected_ris)
    broken = Path(snapshots[1]["ipverse"])
    data = broken.read_bytes()
    broken.write_bytes(data[:-5])
    with pytest.raises(EOFError):
        health.strict_ipverse_inventory(broken)
    v41_riswhois.run_builder(go_builder_bin, "source-health-inventory", request, tmp_path)
    assert json.loads((tmp_path / "health.json").read_bytes())["error"] == {
        "code": "MANDATORY_RAW_SEMANTIC_INVALID", "source": "as-ip-blocks.tar.gz"}


def test_source_health_availability_matches_python(go_builder_bin, tmp_path):
    import validate_v41_source_health as health

    previous, candidate = (tmp_path / filename for filename in ("previous.tsv", "candidate.tsv"))
    required, advisory = {health.IP}, {next(iter(health.ADVISORY))}
    header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"

    def row(name, size, status="downloaded"):
        return f"fixture\t{name}\thttps://example.test\t{'a' * 64}\t{size}\t{status}\n"

    large = 2**65
    previous.write_text(header + row(health.IP, large) + row(next(iter(advisory)), 100), encoding="utf-8")
    for size in (large // 2, large // 2 - 1):
        candidate.write_text(header + row(health.IP, size), encoding="utf-8")
        expected = health.compare(health.read_provenance(previous, required), health.read_provenance(candidate, required),
                                  required, advisory=advisory)
        assert health.go_availability(go_builder_bin, previous, candidate, required, advisory) == expected
    for payload, code in (("", "MANDATORY_SOURCE_MISSING"),
                          (row(health.IP, 100, "unavailable"), "MANDATORY_PROVENANCE_INVALID"),
                          (row(health.IP, 100) * 2, "MANDATORY_PROVENANCE_INVALID"),
                          (row(health.IP, 0), "MANDATORY_PROVENANCE_INVALID")):
        candidate.write_text(header + payload, encoding="utf-8")
        with pytest.raises(health.SourceHealthError) as error:
            health.go_availability(go_builder_bin, previous, candidate, required, advisory)
        assert error.value.code == code


def test_source_health_publication_matches_python(go_builder_bin):
    import validate_v41_source_health as health

    advisory = {"source": health.IP, "family": 4, "needs_review": True, "reasons": ["EXCESSIVE_LOSS"],
                "removed": "20", "previous_addresses": "100"}
    critical = {**advisory, "source": "Telegram"}
    structural = {**critical, "reasons": ["ADDRESS_FAMILY_CHANGED"]}
    pinned = {**structural, "source": "geoip_RU_v38_pinned_antifilter-ip.lst"}
    for rows, integrity in (
        ([{**advisory, "removed": "10", "needs_review": False, "reasons": []}], True),
        ([advisory], True),
        ([advisory, {**advisory, "removed": "29"}], True),
        ([advisory], False),
        ([advisory, critical], True),
        ([advisory, structural], True),
        ([advisory, pinned], True),
        ([{**advisory, "family": 6}], True),
        ([{**advisory, "family": "record", "reasons": ["RECORD_ASSIGNMENT_DRIFT"]}], True),
    ):
        identity = "f" * 40, "a" * 64, "b" * 64, "v41.0", "geoip-v41-snapshot-123.1"
        expected = health.health_report("v42", rows, *identity, integrity=integrity)
        actual = health.go_health_report(go_builder_bin, rows, *identity, integrity=integrity)
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    with pytest.raises(health.SourceHealthError, match="invalid Go publication evidence") as error:
        health.go_health_report(go_builder_bin, [{**advisory, "source": "unknown"}], *identity, integrity=True)
    assert error.value.code == "UNKNOWN_SOURCE_CLASS"


def test_source_health_baseline_matches_python(go_builder_bin, tmp_path):
    import copy

    import validate_v41_source_health as health

    def hosts(start, end):
        return {ipaddress.ip_network((int(ipaddress.ip_address("198.18.0.0")) + number, 32))
                for number in range(start, end)}

    def encode(nets):
        return "\n".join(map(str, sorted(nets))).encode()

    original, previous, rotated = hosts(0, 1200), hosts(0, 1000), hosts(200, 1200)
    raw = encode(original)
    archive = tmp_path / "healthy.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        member = tarfile.TarInfo(health.IP)
        member.size = len(raw)
        bundle.addfile(member, io.BytesIO(raw))
    observed, healthy = (hashlib.sha256(encode(nets)).hexdigest() for nets in (previous, original))
    first = health.compare_semantics({health.IP: original}, {health.IP: previous})
    predecessor = "a" * 40
    prior = health.health_report("v42", first, predecessor, healthy, observed, "v41.2", "v41.3")
    policy = {"source_health": prior, "predecessor_release_sha": predecessor}
    candidate = tmp_path / health.IP
    for before, current in ((previous, previous), (previous, original),
                            (previous | hosts(1200, 1400), original), (rotated, previous), (original, rotated)):
        candidate.write_bytes(encode(current))
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        expected_rows = health.compare_semantics({health.IP: before}, {health.IP: current})
        actual_rows = copy.deepcopy(expected_rows)
        sha, tag = health.baseline(policy, observed, "v41.3", archive, expected_rows, current)
        expected = health.health_report("v42", expected_rows, "b" * 40, sha, digest, tag, "v41.4")
        actual = health.go_health_report(
            go_builder_bin, actual_rows, "b" * 40, observed, digest, "v41.3", "v41.4",
            integrity=True, previous_policy=policy, healthy_archive=archive, candidate_hosts=candidate)
        assert actual_rows == expected_rows
        assert actual == expected

    for invalid_archive, digest in ((None, hashlib.sha256(candidate.read_bytes()).hexdigest()),
                                    (archive, "0" * 64)):
        with pytest.raises(health.SourceHealthError):
            health.go_health_report(
                go_builder_bin, first, "b" * 40, observed, digest, "v41.3", "v41.4",
                integrity=True, previous_policy=policy, healthy_archive=invalid_archive, candidate_hosts=candidate)
    misspelled = copy.deepcopy(policy)
    misspelled["source_health"]["PUBLICATION_ALLOWED"] = misspelled["source_health"].pop("publication_allowed")
    with pytest.raises(health.SourceHealthError):
        health.go_health_report(
            go_builder_bin, first, "b" * 40, observed, hashlib.sha256(candidate.read_bytes()).hexdigest(),
            "v41.3", "v41.4", integrity=True, previous_policy=misspelled, healthy_archive=archive,
            candidate_hosts=candidate)
    prior["advisory_baselines"][health.IP]["last_healthy_sha256"] = "0" * 64
    with pytest.raises(health.SourceHealthError):
        health.go_health_report(
            go_builder_bin, first, "b" * 40, observed, hashlib.sha256(candidate.read_bytes()).hexdigest(),
            "v41.3", "v41.4", integrity=True, previous_policy=policy, healthy_archive=archive, candidate_hosts=candidate)


def test_overlay_block_impact_parity(tmp_path, go_builder_bin):
    from build_v41_overlay import intervals, write_blocked_metrics

    def networks(*prefixes):
        return {ipaddress.ip_network(prefix) for prefix in prefixes}

    def family_ranges(nets):
        return {v: intervals(nets, v) for v in (4, 6)}

    masks = tuple(map(family_ranges, (
        networks("0.0.0.0/0", "::/0"),
        networks("0.0.0.0/32", "192.0.2.0/25", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
        networks("192.0.2.64/26", "2001:db8::/32"),
        networks("192.0.2.128/25", "::ffff:c000:200/120"),
        networks("192.0.2.128/25", "2001:db8::/32", "::ffff:c000:200/120"),
    )))
    sources = (
        ("hard", networks("0.0.0.0/0", "255.255.255.255/32", "::/0", "::/128"), False),
        ("review", networks("192.0.2.0/24", "192.0.2.64/26", "::ffff:c000:200/120", "::/0"), True),
    )
    reference, accelerated = tmp_path / "reference.tsv", tmp_path / "accelerated.tsv"
    write_blocked_metrics(reference, sources, masks)
    write_blocked_metrics(accelerated, sources, masks, go_builder_bin)
    assert accelerated.read_bytes() == reference.read_bytes()
