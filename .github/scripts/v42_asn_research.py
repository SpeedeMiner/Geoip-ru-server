#!/usr/bin/env python3
"""Automated ASN evidence collection, exact DAT coverage, and deterministic classification for GeoIP v42."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import urllib.parse
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from v42_source_independence import (
    GEO, OWNER, REGISTRATION, asn_independence, asn_source_family, make_asn_claim,
)

RULES_VERSION = "v42-auto-research-v3-lineage"
REGIONAL_COUNTRIES = frozenset({"RU", "BY", "KZ"})
COUNTRY_NAME_MAP = {
    "RUSSIAN FEDERATION": "RU",
    "RUSSIA": "RU",
    "BELARUS": "BY",
    "REPUBLIC OF BELARUS": "BY",
    "KAZAKHSTAN": "KZ",
    "REPUBLIC OF KAZAKHSTAN": "KZ",
}
RIPE_ORG_RE = re.compile(r"\b(ORG-[A-Z0-9-]+-RIPE)\b", re.IGNORECASE)
RIPE_MNT_RE = re.compile(r"\b([A-Z0-9-]+-MNT)\b", re.IGNORECASE)

HOSTING_ISP_KEYWORDS = (
    "hosting",
    "vps",
    "vds",
    "colocation",
    "datacenter",
    "data center",
    "dedicated",
    "isp",
    "telecom",
    "telecommunication",
    "broadband",
    "transit",
    "carrier",
    "backbone",
    "retn",
    "retnet",
    "retnnet",
    "globalone",
    "globalonebel",
    "ddos-guard",
    "birzha",
    "server",
)
CLOUD_KEYWORDS = (
    "cloud",
    "cloudstack",
    "yandex.cloud",
    "selectel",
    "vk cloud",
    "o2 cloud",
    "cognitive cloud",
)
VERIFIED_LOCAL_CLOUD_MARKERS = (
    "yandex.cloud",
    "selectel",
    "vk cloud",
    "sbercloud",
    "cloud.ru",
    "mcs.mail.ru",
)
CDN_KEYWORDS = ("cdn", "content delivery", "edge network", "akamai", "cloudflare", "fastly")
CORPORATE_ENTITY_HINTS = (
    "bank",
    "broker",
    "capital",
    "pension",
    "university",
    "polytech",
    "institute",
    "academy",
    "arena",
    "developer",
    "consulting",
    "technologies",
    "media",
    "novosti",
    "tv",
    "cdek",
    "croc",
    "aquaphor",
    "biovitrum",
    "philip morris",
    "exchange",
    "marketplace",
    "bureau",
    "corp",
    "jsc",
    "pjsc",
    "cjsc",
    "llc",
    "ooo",
    "ao ",
    "pao ",
    "ano ",
    "state corporation",
)

LIFECYCLE_STATUSES = frozenset({
    "NEW",
    "RESEARCH_PENDING",
    "RESEARCH_IN_PROGRESS",
    "EVIDENCE_INSUFFICIENT",
    "EVIDENCE_CONFLICTING",
    "SOURCE_UNAVAILABLE",
    "INACTIVE_MONITORING",
    "AUTO_APPROVED",
    "ADMISSION_PLANNED",
    "VALIDATION_PENDING",
    "VALIDATION_FAILED",
    "PR_CREATED",
    "PR_PENDING",
    "CI_PENDING",
    "CI_FAILED",
    "MERGE_PENDING",
    "BLOCKED_AUTHORIZATION",
    "ADMITTED",
    "PUBLICATION_PENDING",
    "PUBLISHED",
    "REJECTED_POLICY",
    "RECHECK_PENDING",
})

RECHECK_BACKOFF_DAYS = (1, 3, 7, 14, 30)


class SourceUnavailableError(RuntimeError):
    """Raised when an upstream research API cannot be reached or rate-limits."""


class AuditBudgetExpired(RuntimeError):
    """The ASN audit has exhausted its time budget."""


def atomic_write(path: Path, text: str) -> None:
    """Atomically write UTF-8 text to path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".tmp-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def source_family(source_name: str) -> str:
    """Map a source identifier to its independent source family."""
    return asn_source_family(source_name)


def _normalize_country(raw: str | None) -> str:
    if not raw:
        return ""
    val = raw.strip().upper()
    if len(val) == 2 and val.isalpha():
        return val
    return COUNTRY_NAME_MAP.get(val, "")


def _domain_country(text: str | None) -> str:
    if not text:
        return ""
    if not isinstance(text, str):
        return ""
    try:
        raw = text.strip()
        parsed = urllib.parse.urlsplit(raw if "://" in raw else "//" + raw)
        if parsed.scheme not in ("", "http", "https") or parsed.username or parsed.password:
            return ""
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host):
        return ""
    return {"ru": "RU", "by": "BY", "kz": "KZ"}.get(host.rsplit(".", 1)[-1], "")


def normalize_group_name(org_name: str, asn: int) -> str:
    """Derive a clean, deterministic independent corporate group name."""
    cleaned = re.sub(r"\s+", " ", (org_name or "").strip())
    if not cleaned:
        return f"AS{asn}"
    # Strip common legal prefixes/suffixes for readability while keeping identity
    for pattern in (
        r"^(?:Limited Liability Company|Joint Stock Company|Closed Joint Stock Company|Public Joint Stock Company|"
        r"State Corporation(?: Bank of Development)?|Non-state pension fund|Autonomous Non-Profit Organization|"
        r"LLC|JSC|CJSC|PJSC|AO|PAO|OOO|ANO)\s+",
        r",?\s+(?:LLC|JSC|CJSC|PJSC|LTD|INC|LLP|CO\.?)\.?$",
    ):
        stripped = re.sub(pattern, "", cleaned, flags=re.IGNORECASE).strip(" \"'.,")
        if len(stripped) >= 3:
            cleaned = stripped
    return cleaned[:64]


class IntervalSet:
    """Exact merged IPv4/IPv6 integer interval set for fast coverage math."""

    def __init__(self, networks: list[ipaddress._BaseNetwork] | None = None) -> None:
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._ends: dict[int, list[int]] = {4: [], 6: []}
        grouped: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for net in networks or []:
            grouped[net.version].append((int(net.network_address), int(net.broadcast_address)))
        for ver in (4, 6):
            for start, end in sorted(grouped[ver]):
                if self._ends[ver] and start <= self._ends[ver][-1] + 1:
                    if end > self._ends[ver][-1]:
                        self._ends[ver][-1] = end
                else:
                    self._starts[ver].append(start)
                    self._ends[ver].append(end)

    @classmethod
    def from_intervals(cls, intervals: dict[int, list[tuple[int, int]]]) -> IntervalSet:
        result = cls()
        for version in (4, 6):
            for start, end in sorted(intervals.get(version, [])):
                if result._ends[version] and start <= result._ends[version][-1] + 1:
                    result._ends[version][-1] = max(result._ends[version][-1], end)
                else:
                    result._starts[version].append(start)
                    result._ends[version].append(end)
        return result

    @classmethod
    def union(cls, *sets: IntervalSet) -> IntervalSet:
        return cls.from_intervals({
            version: [
                (start, end)
                for item in sets
                for start, end in zip(item._starts[version], item._ends[version])
            ]
            for version in (4, 6)
        })

    def total_ips(self, version: int) -> int:
        return sum(end - start + 1 for start, end in zip(self._starts[version], self._ends[version]))

    def overlap_ips(self, version: int, start: int, end: int) -> int:
        starts = self._starts[version]
        ends = self._ends[version]
        if not starts or end < start:
            return 0
        idx = max(0, bisect_right(starts, start) - 1)
        covered = 0
        while idx < len(starts) and starts[idx] <= end:
            if ends[idx] >= start:
                ov_start = max(start, starts[idx])
                ov_end = min(end, ends[idx])
                if ov_end >= ov_start:
                    covered += ov_end - ov_start + 1
            idx += 1
        return covered

    def overlap_with_set(self, other: IntervalSet, version: int) -> int:
        total = 0
        for start, end in zip(other._starts[version], other._ends[version]):
            total += self.overlap_ips(version, start, end)
        return total


def load_dat_coverage_sets(
    *,
    dat_path: Path | None = None,
    ru_prefixes_path: Path | None = None,
    hard_exclusions_path: Path | None = None,
    admission_exclusions_path: Path | None = None,
) -> dict[str, IntervalSet]:
    """Load exact interval sets from geoip_RU.dat (or fallback CIDR list) and exclusions."""
    ru_nets: list[ipaddress._BaseNetwork] = []
    private_nets: list[ipaddress._BaseNetwork] = []
    if dat_path is not None and dat_path.is_file():
        import build_v41_overlay as b

        decoded = b.parse_geoip_dat(dat_path)
        ru_nets.extend(decoded.get("RU", set()))
        private_nets.extend(decoded.get("PRIVATE", set()))
    elif ru_prefixes_path is not None and ru_prefixes_path.is_file():
        for raw in ru_prefixes_path.read_text(encoding="utf-8", errors="replace").splitlines():
            token = raw.partition("#")[0].strip()
            if token:
                try:
                    ru_nets.append(ipaddress.ip_network(token, strict=False))
                except ValueError:
                    continue

    def _read_nets(path: Path | None) -> list[ipaddress._BaseNetwork]:
        if path is None or not path.is_file():
            return []
        out: list[ipaddress._BaseNetwork] = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            token = raw.partition("#")[0].strip()
            if not token:
                continue
            # TSV files have CIDR in first column
            first = token.split("\t")[0].strip()
            try:
                out.append(ipaddress.ip_network(first, strict=False))
            except ValueError:
                continue
        return out

    return {
        "ru": IntervalSet(ru_nets),
        "private": IntervalSet(private_nets),
        "hard": IntervalSet(_read_nets(hard_exclusions_path)),
        "admission": IntervalSet(_read_nets(admission_exclusions_path)),
    }


def compute_exact_dat_coverage(
    v4_prefixes: list[str],
    v6_prefixes: list[str],
    sets: dict[str, IntervalSet],
) -> dict[str, Any]:
    """Compute exact IPv4 and IPv6 DAT coverage using integer interval arithmetic."""
    v4_nets: list[ipaddress._BaseNetwork] = []
    v6_nets: list[ipaddress._BaseNetwork] = []
    for raw in v4_prefixes:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            if net.version == 4:
                v4_nets.append(net)
        except ValueError:
            continue
    for raw in v6_prefixes:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            if net.version == 6:
                v6_nets.append(net)
        except ValueError:
            continue

    cand_v4 = IntervalSet(v4_nets)
    cand_v6 = IntervalSet(v6_nets)
    ru = sets["ru"]
    priv = sets["private"]
    hard = sets["hard"]
    adm = sets["admission"]

    fully_covered: list[str] = []
    partially_covered: list[str] = []
    uncovered: list[str] = []

    for net in v4_nets + v6_nets:
        start, end = int(net.network_address), int(net.broadcast_address)
        size = end - start + 1
        cov = ru.overlap_ips(net.version, start, end)
        if cov == size:
            fully_covered.append(str(net))
        elif cov > 0:
            partially_covered.append(str(net))
        else:
            uncovered.append(str(net))

    ann_v4 = cand_v4.total_ips(4)
    ann_v6 = cand_v6.total_ips(6)
    cov_v4 = ru.overlap_with_set(cand_v4, 4)
    cov_v6 = ru.overlap_with_set(cand_v6, 6)
    uncov_v4 = max(0, ann_v4 - cov_v4)
    uncov_v6 = max(0, ann_v6 - cov_v6)

    priv_v4 = priv.overlap_with_set(cand_v4, 4)
    priv_v6 = priv.overlap_with_set(cand_v6, 6)
    hard_v4 = hard.overlap_with_set(cand_v4, 4)
    hard_v6 = hard.overlap_with_set(cand_v6, 6)
    adm_v4 = adm.overlap_with_set(cand_v4, 4)
    adm_v6 = adm.overlap_with_set(cand_v6, 6)

    # Subtract the union, not the sum of overlaps: exclusions may overlap one
    # another or already-covered RU. Counts remain exact for both families.
    blocked = IntervalSet.union(ru, priv, hard, adm)
    useful_v4 = ann_v4 - blocked.overlap_with_set(cand_v4, 4)
    useful_v6 = ann_v6 - blocked.overlap_with_set(cand_v6, 6)

    return {
        "announced_v4_cidrs": len(set(v4_nets)),
        "announced_v6_cidrs": len(set(v6_nets)),
        "announced_v4_ips": ann_v4,
        "announced_v6_ips": str(ann_v6),
        "fully_covered_prefixes": len(fully_covered),
        "partially_covered_prefixes": len(partially_covered),
        "uncovered_prefixes": len(uncovered),
        "covered_v4_ips": cov_v4,
        "covered_v6_ips": str(cov_v6),
        "uncovered_v4_ips": uncov_v4,
        "uncovered_v6_ips": str(uncov_v6),
        "potentially_admissible_v4_ips": useful_v4,
        "potentially_admissible_v6_ips": str(useful_v6),
        "private_overlap_v4_ips": priv_v4,
        "private_overlap_v6_ips": str(priv_v6),
        "hard_exclusion_overlap_v4_ips": hard_v4,
        "hard_exclusion_overlap_v6_ips": str(hard_v6),
        "admission_exclusion_overlap_v4_ips": adm_v4,
        "admission_exclusion_overlap_v6_ips": str(adm_v6),
        "zero_gain_protected_shift": (ann_v4 + ann_v6 > 0) and (uncov_v4 == 0 and uncov_v6 == 0),
    }


def read_shadow_hard_exclusions(path: Path | None) -> IntervalSet | None:
    """Read an explicit complete hard-mask CIDR file; never assume missing is empty."""
    if path is None:
        return None
    try:
        nets = []
        with path.open(encoding="utf-8") as stream:
            for raw in stream:
                token = raw.partition("#")[0].strip()
                if token:
                    nets.append(ipaddress.ip_network(token, strict=True))
        return IntervalSet(nets) if nets else None
    except (OSError, ValueError):
        return None


def shadow_coverage_sets(
    categories: dict | None, hard: IntervalSet | None,
) -> dict[str, IntervalSet | None]:
    """Use only exact, independently decoded DAT categories, not an RU-only fallback."""
    ru = IntervalSet.from_intervals(categories["RU"]) if categories is not None and "RU" in categories else None
    private = IntervalSet.from_intervals(categories["PRIVATE"]) if categories is not None and "PRIVATE" in categories else None
    return {
        "ru": ru,
        "private": private,
        "hard": hard,
        "blocked": IntervalSet.union(ru, private, hard) if ru is not None and private is not None and hard is not None else None,
    }


def measure_shadow_value(
    prefixes: list[str], sets: dict[str, IntervalSet | None],
) -> dict[str, Any]:
    """Exact address-set value, not evidence of reachability or DIRECT admission.

    Missing inputs remain null. Even positive value only qualifies for manual
    expansion research; the shadow report cannot create an admission PR.
    IPv6 counts are decimal strings to avoid JSON consumer precision loss.
    """
    candidate = IntervalSet([ipaddress.ip_network(raw, strict=True) for raw in prefixes])
    ru, private, hard = (sets.get(key) for key in ("ru", "private", "hard"))
    blocked = sets.get("blocked")
    if blocked is None and ru is not None and private is not None and hard is not None:
        blocked = IntervalSet.union(ru, private, hard)
    total = sum(candidate.total_ips(version) for version in (4, 6))
    covered = sum(ru.overlap_with_set(candidate, version) for version in (4, 6)) if ru is not None else None
    status = (
        "UNKNOWN" if not total or covered is None else
        "FULL" if covered == total else "NONE" if covered == 0 else "PARTIAL"
    )
    result: dict[str, Any] = {
        "coverage_status": status,
        "hard_exclusions_available": hard is not None,
        "private_available": private is not None,
        "mode": "advisory/shadow",
        "automatic_admission": False,
        "manual_review_required": True,
    }
    positive = False
    for version in (4, 6):
        size = candidate.total_ips(version)
        direct = ru.overlap_with_set(candidate, version) if ru is not None and total else None
        useful = (
            0 if direct == size else
            size - blocked.overlap_with_set(candidate, version) if blocked is not None and total else None
        )
        values = {
            "candidate": size,
            "covered": direct,
            "net_new": size - direct if direct is not None else None,
            "useful_net_new": useful,
            "private_overlap": private.overlap_with_set(candidate, version) if private is not None and total else None,
            "hard_exclusion_overlap": hard.overlap_with_set(candidate, version) if hard is not None and total else None,
        }
        for name, value in values.items():
            result[f"{name}_v{version}_ips"] = str(value) if version == 6 and value is not None else value
        positive |= useful is not None and useful > 0
    result["expansion_pr_eligible"] = status in {"PARTIAL", "NONE"} and positive
    result["expansion_gate_reason"] = (
        "positive_value_manual_review_only" if result["expansion_pr_eligible"] else
        "unknown_coverage" if status == "UNKNOWN" else
        "fully_covered" if status == "FULL" else
        "missing_exclusion_data" if blocked is None else "zero_useful_net_new"
    )
    return result


def _parse_rdap_autnum(payload: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": (payload.get("name") or "").strip(),
        "country": _normalize_country(payload.get("country")),
        "org_handle": "",
        "org_name": "",
        "org_country": "",
        "org_countries": [],
        "org_names": [],
        "email_domains": [],
        "mnt_by": [],
    }
    for entity in payload.get("entities") or []:
        handle = (entity.get("handle") or "").strip().upper()
        roles = set(entity.get("roles") or [])
        vcard = entity.get("vcardArray")
        fn = ""
        adr_country = ""
        adr_countries: list[str] = []
        names: list[str] = []
        email_domains: list[str] = []
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if not isinstance(prop, list) or len(prop) < 4:
                    continue
                pname = str(prop[0]).lower()
                if pname == "fn" and isinstance(prop[3], str):
                    fn = prop[3].strip()
                    if fn:
                        names.append(fn)
                elif pname == "adr":
                    params = prop[1] if isinstance(prop[1], dict) else {}
                    label = str(params.get("label") or "")
                    for part in reversed([p.strip() for p in label.replace("\n", ",").split(",") if p.strip()]):
                        c = _normalize_country(part)
                        if c:
                            adr_country = c
                            adr_countries.append(c)
                            break
                elif pname == "email" and isinstance(prop[3], str) and "@" in prop[3]:
                    email_domains.append(prop[3].split("@", 1)[1].strip().lower())
        if handle.startswith("ORG-"):
            out["org_handle"] = handle
            if fn:
                out["org_name"] = fn
                out["org_names"].extend(names)
            if adr_country:
                out["org_country"] = adr_country
                out["org_countries"].extend(adr_countries)
        elif handle.endswith("-MNT"):
            out["mnt_by"].append(handle)
        if "registrant" in roles and not out["org_name"] and fn and not handle.endswith("-MNT"):
            out["org_name"] = fn
            out["org_names"].append(fn)
        if email_domains:
            out["email_domains"].extend(email_domains)
    out["email_domains"] = sorted(set(out["email_domains"]))
    return out


def _parse_ripestat_whois(payload: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "as_name": "",
        "org_handle": "",
        "org_name": "",
        "country": "",
        "countries": [],
        "org_names": [],
        "descr": [],
        "geofeed": "",
        "netname": "",
    }
    for rec in payload.get("records") or []:
        for attr in rec:
            key = (attr.get("key") or "").lower()
            val = (attr.get("value") or "").strip()
            if not val:
                continue
            if key == "as-name" and not out["as_name"]:
                out["as_name"] = val
            elif key == "org" and val.upper().startswith("ORG-") and not out["org_handle"]:
                out["org_handle"] = val.upper()
            elif key == "org-name":
                out["org_name"] = out["org_name"] or val
                out["org_names"].append(val)
            elif key == "country":
                normalized = _normalize_country(val)
                out["country"] = out["country"] or normalized
                if normalized:
                    out["countries"].append(normalized)
            elif key == "descr":
                out["descr"].append(val)
            elif key == "geofeed" and not out["geofeed"]:
                out["geofeed"] = val
            elif key == "netname" and not out["netname"]:
                out["netname"] = val
    return out


def collect_asn_evidence(
    asn: int,
    *,
    client: Any,
    discovery_reasons: list[str] | None = None,
    evidence_sources: list[str] | None = None,
    presumed_group: str = "",
) -> dict[str, Any]:
    """Collect multi-source, source-family-tagged evidence for a candidate ASN."""
    # Previous research/discovery labels are not fresh fetch provenance.
    sources: set[str] = set()
    discovery_sources = sorted({source for source in (evidence_sources or [])
                                if source_family(source) == "DISCOVERY_SIGNAL"})
    ownership_signals: list[tuple[str, str]] = []
    errors: list[str] = []
    mandatory_source_errors: list[str] = []
    country_signals: list[dict[str, str]] = []

    holder = ""
    announced = False
    v4_prefixes: list[str] = []
    v6_prefixes: list[str] = []
    reg_country = ""
    org_handle = ""
    org_name = ""
    as_name = ""
    descr_list: list[str] = []
    email_domains: list[str] = []
    peeringdb_type = ""
    peeringdb_website = ""
    peeringdb_name = ""
    rpki_statuses: list[str] = []
    prefix_countries: list[str] = []
    geofeed_urls: list[str] = []

    # 1. RIPEstat as-overview + announced-prefixes
    try:
        ov = (client.get_json(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}").get("data") or {})
        sources.add("ripestat:as-overview")
        holder = (ov.get("holder") or "").strip()
        announced = bool(ov.get("announced", False))
        for raw in (ov.get("country"), (ov.get("block") or {}).get("country")):
            c = _normalize_country(raw)
            if c:
                country_signals.append({"source": "ripestat:as-overview", "country": c})
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        errors.append(str(exc))
        mandatory_source_errors.append(f"ripestat:as-overview:{exc}")

    try:
        ap = (client.get_json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}").get("data") or {})
        sources.add("ripestat:announced-prefixes")
        prefixes = [item.get("prefix") for item in (ap.get("prefixes") or []) if item.get("prefix")]
        v4_prefixes = sorted({p for p in prefixes if ":" not in p})
        v6_prefixes = sorted({p for p in prefixes if ":" in p})
        if prefixes:
            announced = True
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        errors.append(str(exc))
        mandatory_source_errors.append(f"ripestat:announced-prefixes:{exc}")

    # 2. RIPEstat rir-stats-country (RIR delegated statistics)
    try:
        rir_data = (client.get_json(f"https://stat.ripe.net/data/rir-stats-country/data.json?resource=AS{asn}").get("data") or {})
        sources.add("ripestat:rir-stats-country")
        for loc in rir_data.get("located_resources") or []:
            c = _normalize_country(loc.get("location"))
            if c:
                reg_country = reg_country or c
                country_signals.append({"source": "ripestat:rir-stats-country", "country": c})
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        errors.append(str(exc))
        mandatory_source_errors.append(f"ripestat:rir-stats-country:{exc}")

    # 3. RDAP autnum
    rdap_failed = False
    try:
        rdap_raw = client.get_json(f"https://rdap.db.ripe.net/autnum/{asn}")
        sources.add("rdap:ripe-autnum")
        rdap = _parse_rdap_autnum(rdap_raw)
        as_name = rdap["name"] or as_name
        org_handle = rdap["org_handle"] or org_handle
        org_name = rdap["org_name"] or org_name
        email_domains = rdap["email_domains"]
        if rdap["country"]:
            reg_country = reg_country or rdap["country"]
            country_signals.append({"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": rdap["country"]})
        for country in rdap["org_countries"]:
            country_signals.append({"source": "rdap:ripe-autnum-org", "country": country})
        ownership_signals.extend(("rdap:ripe-autnum-org", name) for name in rdap["org_names"])
        for dom in email_domains:
            dc = _domain_country(dom)
            if dc:
                country_signals.append({"source": f"rdap:email-domain:{dom}", "family": "RIPE_DB_REGISTRATION", "country": dc})
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        rdap_failed = True
        errors.append(str(exc))

    # 4. RIPEstat WHOIS on AS and ORG object (same RIPE_DB_REGISTRATION family, enriches org country/name)
    whois_failed = False
    try:
        w_as = _parse_ripestat_whois(
            client.get_json(f"https://stat.ripe.net/data/whois/data.json?resource=AS{asn}").get("data") or {}
        )
        sources.add("ripestat:whois")
        as_name = as_name or w_as["as_name"]
        org_handle = org_handle or w_as["org_handle"]
        org_name = org_name or w_as["org_name"]
        descr_list.extend(w_as["descr"])
        for country in w_as["countries"]:
            reg_country = reg_country or country
            country_signals.append({"source": "ripestat:whois-as", "country": country})
        ownership_signals.extend(("ripestat:whois-as", name) for name in w_as["org_names"])
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError as exc:
        whois_failed = True
        errors.append(str(exc))

    if rdap_failed and whois_failed:
        mandatory_source_errors.append("ripe_registration_both_unavailable")

    if org_handle:
        try:
            w_org = _parse_ripestat_whois(
                client.get_json(f"https://stat.ripe.net/data/whois/data.json?resource={urllib.parse.quote(org_handle)}").get("data") or {}
            )
            sources.add("ripestat:whois-org")
            org_name = org_name or w_org["org_name"]
            for country in w_org["countries"]:
                reg_country = reg_country or country
                country_signals.append({"source": "ripestat:whois-org", "country": country})
            ownership_signals.extend(("ripestat:whois-org", name) for name in w_org["org_names"])
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError as exc:
            errors.append(str(exc))

    # 5. PeeringDB (optional; 404 is normal if ASN is not in PeeringDB)
    try:
        pdb = client.get_json(f"https://www.peeringdb.com/api/net?asn={asn}")
        rows = [row for row in (pdb.get("data") or []) if isinstance(row, dict)
                and type(row.get("asn")) is int and row["asn"] == asn]
        if rows:
            sources.add("peeringdb:net")
            row = rows[0]
            peeringdb_type = (row.get("info_type") or "").strip()
            peeringdb_website = (row.get("website") or "").strip()
            peeringdb_name = (row.get("name") or "").strip()
            # Require a record bound to the requested ASN before counting it.
            for record in rows:
                name = (record.get("name") or "").strip()
                if name:
                    ownership_signals.append(("peeringdb:net", name))
                dc = _domain_country(record.get("website"))
                if dc:
                    country_signals.append({"source": "peeringdb:website", "country": dc})
    except AuditBudgetExpired:
        raise
    except SourceUnavailableError:
        pass

    # 6. Prefix-level WHOIS & RPKI on up to 2 representative announced prefixes
    sample_prefixes = (v4_prefixes[:2] or v6_prefixes[:2])
    for pref in sample_prefixes:
        q = urllib.parse.urlencode({"resource": pref})
        try:
            pw = _parse_ripestat_whois(client.get_json(f"https://stat.ripe.net/data/whois/data.json?{q}").get("data") or {})
            sources.add("ripestat:prefix-whois")
            for country in pw["countries"]:
                prefix_countries.append(country)
                country_signals.append({"source": f"ripestat:prefix-whois:{pref}", "country": country})
            if pw["geofeed"]:
                geofeed_urls.append(pw["geofeed"])
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError:
            pass

        try:
            rpki_q = urllib.parse.urlencode({"resource": f"AS{asn}", "prefix": pref})
            rpki = client.get_json(f"https://stat.ripe.net/data/rpki-validation/data.json?{rpki_q}").get("data") or {}
            if rpki.get("status"):
                sources.add("ripestat:rpki-validation")
                rpki_statuses.append(str(rpki["status"]).lower())
        except AuditBudgetExpired:
            raise
        except SourceUnavailableError:
            pass

    fetched_at = datetime.now(timezone.utc).isoformat()

    def object_for(source):
        return org_handle if source in ("rdap:ripe-autnum-org", "ripestat:whois-org") else None

    regional_claims = [
        make_asn_claim(sig["source"], asn, fetched_at, sig["country"], GEO,
                       object_id=object_for(sig["source"]))
        for sig in country_signals
    ]
    owner_claims = [
        make_asn_claim(source, asn, fetched_at, name, OWNER, object_id=object_for(source))
        for source, name in ownership_signals
    ]
    independence = asn_independence(sorted(sources), asn, fetched_at, regional_claims, owner_claims,
                                    prefixes=(*v4_prefixes, *v6_prefixes))
    return {
        "asn": asn,
        "holder": holder,
        "as_name": as_name,
        "org_handle": org_handle,
        "org_name": org_name,
        "descr": descr_list[:5],
        "registration_country": reg_country or "UNKNOWN",
        "announced": announced,
        "ipv4_prefixes": v4_prefixes,
        "ipv6_prefixes": v6_prefixes,
        "country_signals": regional_claims,
        "ownership_signals": owner_claims,
        "discovery_sources": discovery_sources,
        "prefix_countries": prefix_countries,
        "geofeed_urls": geofeed_urls,
        "email_domains": email_domains,
        "peeringdb_type": peeringdb_type,
        "peeringdb_website": peeringdb_website,
        "peeringdb_name": peeringdb_name,
        "rpki_statuses": rpki_statuses,
        "sources": sorted(sources),
        "independent_families": independence["independent_families"],
        "source_independence": independence,
        "discovery_reasons": list(discovery_reasons or []),
        "presumed_group": presumed_group,
        "errors": errors,
        "mandatory_source_errors": mandatory_source_errors,
        "fetched_at": fetched_at,
    }


def evaluate_candidate(
    evidence: dict[str, Any],
    *,
    coverage: dict[str, Any],
    company_registry: dict[int, dict[str, str]],
    overlay_registry: dict[int, dict[str, str]],
    global_guard_asns: frozenset[int],
) -> dict[str, Any]:
    """Deterministically evaluate a candidate ASN from collected evidence and exact coverage."""
    asn = int(evidence["asn"])
    reg_country = evidence.get("registration_country") or "UNKNOWN"
    holder = (evidence.get("holder") or "").strip()
    org_name = (evidence.get("org_name") or "").strip()
    as_name = (evidence.get("as_name") or "").strip()
    org_handle = (evidence.get("org_handle") or "").strip()
    best_org = org_name or holder or as_name or f"AS{asn}"

    v4 = evidence.get("ipv4_prefixes") or []
    v6 = evidence.get("ipv6_prefixes") or []
    announced = bool(evidence.get("announced") or v4 or v6)
    announcement_status = "ACTIVE" if (v4 or v6) else ("INACTIVE" if "ripestat:announced-prefixes" in (evidence.get("sources") or []) else "UNKNOWN")

    reasons: list[str] = []
    conflicts: list[str] = []
    missing: list[str] = []

    # 1. Organization relationship & independent group
    org_rel = "INDEPENDENT"
    proposed_group = normalize_group_name(best_org, asn)
    presumed_group = (evidence.get("presumed_group") or "").strip()
    discovery_reasons = evidence.get("discovery_reasons") or []
    via_org = any("inverse-org" in r or "org handle" in r.lower() for r in discovery_reasons)

    if via_org and presumed_group:
        org_rel = "SAME_ORG"
        proposed_group = presumed_group.split(",")[0].strip()
    elif not org_name and not holder:
        org_rel = "UNKNOWN"

    # Count independent lineages per claim, never across claim types.
    independence = asn_independence(
        evidence.get("sources"), asn, evidence.get("fetched_at"),
        evidence.get("country_signals"), evidence.get("ownership_signals"),
        prefixes=(*v4, *v6),
    )
    owner = independence["ownership"]
    regional = independence["regional"]
    if owner["status"] == "CONFLICT":
        ownership_conf = "UNKNOWN"
        conflicts.append("CONFLICT: organization identity lineages disagree")
    elif (org_name and holder and owner["status"] == "CORROBORATED"
          and owner["values"] == [" ".join(org_name.casefold().split())]):
        ownership_conf = "HIGH"
    elif org_name or holder or as_name:
        ownership_conf = "MEDIUM"
        missing.append("independent_organization_identity")
        if not org_name:
            missing.append("confirmed_organization_name")
    else:
        ownership_conf = "UNKNOWN"
        missing.append("confirmed_organization_name")

    all_countries = set(regional["values"])
    reg_only = sorted(all_countries & REGIONAL_COUNTRIES)
    foreign_only = sorted(all_countries - REGIONAL_COUNTRIES)
    if regional["status"] == "CONFLICT":
        regional_aff = "MIXED"
        regional_conf = "LOW"
        conflicts.append(f"CONFLICT: regional affiliation lineages disagree: {sorted(all_countries)}")
    elif len(reg_only) == 1:
        regional_aff = reg_only[0]
        regional_conf = ("HIGH" if regional["status"] == "CORROBORATED" else
                         "MEDIUM" if REGISTRATION in regional["independent_families"] else "LOW")
    elif foreign_only:
        regional_aff = "FOREIGN"
        regional_conf = "HIGH" if regional["status"] == "CORROBORATED" else "MEDIUM"
    else:
        regional_aff = "UNKNOWN"
        regional_conf = "UNKNOWN"
        missing.append("regional_country_signals")

    # 4. Infrastructure type & confidence
    # Generic legal forms (LLC/JSC/OOO/etc.) and absence of hosting keywords NEVER prove CORPORATE.
    # Bare "cloud" keyword NEVER proves LOCAL_CLOUD without independent corroboration.
    # PeeringDB info_type='Content' is NOT third-party hosting by itself.
    indep_families = independence["independent_families"]

    text_blob = " ".join([holder, org_name, as_name, *evidence.get("descr", []), evidence.get("peeringdb_name", "")]).lower()
    pdb_type = (evidence.get("peeringdb_type") or "").strip()

    is_cdn = any(re.search(rf"\b{re.escape(k)}\b", text_blob) for k in CDN_KEYWORDS)
    is_cloud = any(k in text_blob for k in CLOUD_KEYWORDS)
    is_hosting_isp = any(re.search(rf"\b{re.escape(k)}\b", text_blob) for k in HOSTING_ISP_KEYWORDS) or pdb_type in {"Cable/DSL/ISP", "NSP"}
    # Exclude generic legal-form tokens (llc/jsc/ooo/etc.) when checking if an entity has an explicit non-hosting corporate identity
    domain_corp_hints = tuple(k for k in CORPORATE_ENTITY_HINTS if k not in {"corp", "jsc", "pjsc", "cjsc", "llc", "ooo", "ao ", "pao ", "ano "})
    is_domain_corp = any(k in text_blob for k in domain_corp_hints) or pdb_type in {"Enterprise", "Educational/Research", "Non-Profit"}
    has_cloud_corroboration = bool(
        ownership_conf == "HIGH"
        and regional_conf == "HIGH"
        and (
            any(m in text_blob for m in VERIFIED_LOCAL_CLOUD_MARKERS)
            or (
                pdb_type in {"Enterprise", "Content"}
                and bool(evidence.get("peeringdb_name") or evidence.get("peeringdb_website"))
                and "PEERINGDB" in indep_families
                and len(indep_families) >= 3
            )
        )
    )

    if is_cdn and not is_domain_corp:
        infra_type = "CDN"
        infra_conf = "HIGH" if pdb_type or (org_name and holder) else "MEDIUM"
    elif is_hosting_isp and not is_domain_corp:
        infra_type = "ISP" if any(k in text_blob for k in ("isp", "telecom", "telecommunication", "broadband", "birzha", "retn", "retnet", "retnnet", "globalone", "globalonebel", "carrier", "transit", "backbone")) else "HOSTING"
        infra_conf = "HIGH" if pdb_type or (org_name and holder) else "MEDIUM"
    elif is_cloud and not is_domain_corp:
        if has_cloud_corroboration:
            infra_type = "CLOUD"
            infra_conf = "HIGH" if pdb_type or (org_name and org_handle) else "MEDIUM"
        else:
            infra_type = "SHARED_CLOUD_UNVERIFIED"
            infra_conf = "LOW"
            missing.append("independent_local_cloud_corroboration")
    elif is_domain_corp and ownership_conf == "HIGH":
        infra_type = "CORPORATE"
        infra_conf = "HIGH"
    else:
        infra_type = "UNKNOWN"
        infra_conf = "UNKNOWN"
        missing.append("confirmed_infrastructure_purpose")

    # 5. Evidence status
    mandatory_errors = list(evidence.get("mandatory_source_errors") or [])
    for err in evidence.get("errors") or []:
        if any(ep in str(err) for ep in ("as-overview", "announced-prefixes", "rir-stats-country")):
            if str(err) not in mandatory_errors:
                mandatory_errors.append(str(err))

    indep_count = len(indep_families)
    if conflicts:
        evidence_status = "CONFLICTING"
    elif not evidence.get("sources"):
        evidence_status = "SOURCE_UNAVAILABLE"
    elif mandatory_errors:
        evidence_status = "INSUFFICIENT"
        missing.append("mandatory_source_error")
    elif ownership_conf == "HIGH" and regional_conf == "HIGH" and indep_count >= 2:
        evidence_status = "SUFFICIENT"
    else:
        evidence_status = "INSUFFICIENT"
        if indep_count < 2:
            missing.append("fewer_than_two_independent_source_families")
        if regional_conf != "HIGH":
            missing.append("high_confidence_regional_affiliation")

    # 6. Policy class & false_direct_risk & lifecycle_status
    if asn in global_guard_asns:
        rec_class = "GLOBAL_GUARD_REJECT"
        false_risk = "HIGH"
        lifecycle = "REJECTED_POLICY"
        reasons.append(f"AS{asn} is in Global Infrastructure Guard")
    elif asn in company_registry or asn in overlay_registry:
        rec_class = "ALREADY_ADMITTED"
        false_risk = "LOW"
        lifecycle = "ADMITTED"
        reasons.append(f"AS{asn} is already present in production registries")
    elif regional_aff == "FOREIGN":
        rec_class = "FOREIGN_REJECT"
        false_risk = "HIGH"
        lifecycle = "REJECTED_POLICY"
        reasons.append(f"Foreign regional affiliation ({foreign_only})")
    elif infra_type in {"CDN", "HOSTING", "ISP", "MIXED"}:
        rec_class = "SHARED_INFRA"
        false_risk = "HIGH" if regional_aff not in REGIONAL_COUNTRIES else "MEDIUM"
        if evidence_status == "SUFFICIENT" and regional_aff in REGIONAL_COUNTRIES and announcement_status == "ACTIVE":
            lifecycle = "AUTO_APPROVED"
            reasons.append("Confirmed regional shared/ISP/hosting infrastructure (classification-only-v1)")
        elif announcement_status == "INACTIVE":
            lifecycle = "INACTIVE_MONITORING"
            reasons.append("No active BGP announcements; placed in monitoring")
        elif evidence_status == "CONFLICTING":
            lifecycle = "EVIDENCE_CONFLICTING"
        else:
            lifecycle = "EVIDENCE_INSUFFICIENT"
    elif infra_type == "CLOUD":
        if (
            regional_aff in REGIONAL_COUNTRIES
            and evidence_status == "SUFFICIENT"
            and announcement_status == "ACTIVE"
            and infra_conf == "HIGH"
            and not conflicts
        ):
            rec_class = "LOCAL_CLOUD"
            false_risk = "LOW"
            lifecycle = "AUTO_APPROVED"
            reasons.append("Confirmed regional local cloud infrastructure")
        else:
            rec_class = "SHARED_INFRA"
            false_risk = "MEDIUM" if regional_aff in REGIONAL_COUNTRIES else "UNKNOWN"
            lifecycle = "INACTIVE_MONITORING" if announcement_status == "INACTIVE" else (
                "EVIDENCE_CONFLICTING" if evidence_status == "CONFLICTING" else "EVIDENCE_INSUFFICIENT"
            )
    elif infra_type == "SHARED_CLOUD_UNVERIFIED":
        rec_class = "SHARED_INFRA"
        false_risk = "MEDIUM" if regional_aff in REGIONAL_COUNTRIES else "UNKNOWN"
        if announcement_status == "INACTIVE":
            lifecycle = "INACTIVE_MONITORING"
            reasons.append("Unverified cloud ASN has no active BGP announcements; scheduled for monitoring")
        else:
            lifecycle = "EVIDENCE_INSUFFICIENT"
            reasons.append("Cloud keyword alone without independent corroboration cannot admit LOCAL_CLOUD")
    elif infra_type == "CORPORATE":
        rec_class = "CORE_CORPORATE"
        if announcement_status == "INACTIVE":
            false_risk = "LOW" if (ownership_conf == "HIGH" and regional_conf == "HIGH") else "UNKNOWN"
            lifecycle = "INACTIVE_MONITORING"
            reasons.append("Corporate ASN has no active BGP announcements; scheduled for monitoring")
        elif evidence_status == "SUFFICIENT" and regional_aff in REGIONAL_COUNTRIES and ownership_conf == "HIGH" and regional_conf == "HIGH":
            false_risk = "LOW"
            lifecycle = "AUTO_APPROVED"
            reasons.append(f"Confirmed {regional_aff} corporate infrastructure ({best_org})")
        elif evidence_status == "CONFLICTING":
            false_risk = "MEDIUM"
            lifecycle = "EVIDENCE_CONFLICTING"
            reasons.append("Conflicting regional or ownership evidence")
        elif evidence_status == "SOURCE_UNAVAILABLE":
            false_risk = "UNKNOWN"
            lifecycle = "SOURCE_UNAVAILABLE"
            reasons.append("Required research sources unavailable")
        else:
            false_risk = "UNKNOWN"
            lifecycle = "EVIDENCE_INSUFFICIENT"
            reasons.append("Insufficient independent evidence for automatic CORE_CORPORATE admission")
    else:
        rec_class = "UNKNOWN"
        false_risk = "UNKNOWN"
        lifecycle = (
            "SOURCE_UNAVAILABLE"
            if evidence_status == "SOURCE_UNAVAILABLE"
            else ("EVIDENCE_CONFLICTING" if evidence_status == "CONFLICTING" else "EVIDENCE_INSUFFICIENT")
        )
        reasons.append("Unable to classify infrastructure with sufficient confidence")

    if coverage.get("zero_gain_protected_shift"):
        reasons.append("Zero uncovered IP delta in current DAT; admission preserves future routing protection")

    fp_payload = json.dumps({
        "asn": asn,
        "org": best_org,
        "reg_country": reg_country,
        "regional_aff": regional_aff,
        "v4": v4,
        "v6": v6,
        "rec_class": rec_class,
        "lifecycle": lifecycle,
    }, sort_keys=True)
    fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()[:16]

    return {
        "asn": asn,
        "organization": best_org,
        "org_handle": org_handle,
        "proposed_group": proposed_group,
        "organization_relationship": org_rel,
        "registration_country": reg_country,
        "regional_affiliation": regional_aff,
        "ownership_confidence": ownership_conf,
        "regional_confidence": regional_conf,
        "infrastructure_confidence": infra_conf,
        "infrastructure_type": infra_type,
        "false_direct_risk": false_risk,
        "evidence_status": evidence_status,
        "announcement_status": announcement_status,
        "recommended_class": rec_class,
        "lifecycle_status": lifecycle,
        "active_ipv4_prefixes": v4,
        "active_ipv6_prefixes": v6,
        "coverage": coverage,
        "fingerprint": fingerprint,
        "decision_record": {
            "reasons": reasons,
            "sources": evidence.get("sources") or [],
            "independent_families": indep_families,
            "country_signals": evidence.get("country_signals") or [],
            "ownership_signals": evidence.get("ownership_signals") or [],
            "source_independence": independence,
            "mandatory_source_errors": mandatory_errors,
            "fetched_at": evidence.get("fetched_at") or "",
            "verified_facts": {
                "org_name": org_name,
                "holder": holder,
                "as_name": as_name,
                "peeringdb_type": evidence.get("peeringdb_type") or "",
                "rpki_statuses": sorted(set(evidence.get("rpki_statuses") or [])),
                "email_domains": evidence.get("email_domains") or [],
            },
            "conflicts": conflicts,
            "missing_evidence": missing,
            "evidence_checks": {
                "ownership_verified": ownership_conf == "HIGH",
                "regional_verified": regional_conf == "HIGH" and regional_aff in REGIONAL_COUNTRIES,
                "infrastructure_purpose_verified": infra_conf == "HIGH" and infra_type not in {"UNKNOWN", "SHARED_CLOUD_UNVERIFIED"},
                "prefix_usage_verified": bool(v4 or v6) and (
                    any(s == "valid" for s in (evidence.get("rpki_statuses") or []))
                    or any(c in REGIONAL_COUNTRIES for c in (evidence.get("prefix_countries") or []))
                ),
                "no_third_party_hosting_signals": not (is_cdn or is_hosting_isp or is_cloud),
            },
            "rules_version": RULES_VERSION,
        },
    }


def next_recheck_timestamp(attempts: int, now: datetime | None = None) -> str:
    """Compute next recheck ISO timestamp using bounded exponential backoff."""
    base = now or datetime.now(timezone.utc)
    idx = min(max(attempts, 0), len(RECHECK_BACKOFF_DAYS) - 1)
    return (base + timedelta(days=RECHECK_BACKOFF_DAYS[idx])).isoformat()


def load_research_state(path: Path | None) -> dict[str, Any]:
    """Load persistent ASN research state or return an empty initialized state."""
    default = {
        "schema": "v42-asn-research-state-v1",
        "rules_version": RULES_VERSION,
        "state_version": 0,
        "discovery_cursor": 0,
        "research_cursor": 0,
        "discovery_cursor_meta": {},
        "research_cursor_meta": {},
        "known_discovery_units": [],
        "skipped_handles": [],
        "retry_handles": [],
        "handle_states": {},
        "candidates": {},
        "admission_batches": {},
    }
    if path is None or not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("candidates"), dict):
            return default
        data.setdefault("schema", "v42-asn-research-state-v1")
        data.setdefault("rules_version", RULES_VERSION)
        data.setdefault("state_version", 0)
        data.setdefault("discovery_cursor", 0)
        data.setdefault("research_cursor", 0)
        data.setdefault("discovery_cursor_meta", {})
        data.setdefault("research_cursor_meta", {})
        data.setdefault("known_discovery_units", [])
        data.setdefault("skipped_handles", [])
        data.setdefault("retry_handles", [])
        data.setdefault("handle_states", {})
        if not isinstance(data.get("admission_batches"), dict):
            data["admission_batches"] = {}
        return data
    except (OSError, ValueError):
        return default


def save_research_state(path: Path | None, state: dict[str, Any]) -> None:
    """Atomically persist compact, deterministic research state."""
    if path is None:
        return
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def select_research_batch(
    state: dict[str, Any],
    *,
    max_items: int,
    now: datetime | None = None,
) -> list[int]:
    """Select next batch of candidate ASNs fairly without numeric ASN bias or truncation."""
    current = now or datetime.now(timezone.utc)
    now_iso = current.isoformat()
    candidates = state.get("candidates") or {}

    terminal = {"ADMITTED", "PUBLICATION_PENDING", "PUBLISHED", "REJECTED_POLICY"}
    admission_wait_statuses = {
        "PR_PENDING",
        "PR_CREATED",
        "CI_PENDING",
        "CI_FAILED",
        "MERGE_PENDING",
        "ADMISSION_PLANNED",
        "VALIDATION_PENDING",
        "VALIDATION_FAILED",
        "BLOCKED_AUTHORIZATION",
    }
    batches = state.get("admission_batches") or {}
    stale_cutoff = current - timedelta(days=14)
    eligible: list[tuple[int, str, int]] = []
    for key, entry in candidates.items():
        try:
            asn = int(key)
        except ValueError:
            continue
        status = entry.get("lifecycle_status") or "NEW"
        if status in terminal:
            continue
        next_at = entry.get("next_recheck_at") or ""
        if status in admission_wait_statuses:
            batch_id = str(entry.get("admission_batch_id") or "")
            has_active_batch = bool(batch_id and isinstance(batches.get(batch_id), dict))
            ev_raw = ((entry.get("decision_record") or {}).get("fetched_at") or entry.get("last_researched_at") or "")
            ev_stale = True
            if ev_raw:
                try:
                    ev_dt = datetime.fromisoformat(str(ev_raw).replace("Z", "+00:00"))
                    if ev_dt.tzinfo is None:
                        ev_dt = ev_dt.replace(tzinfo=timezone.utc)
                    ev_stale = ev_dt < stale_cutoff
                except ValueError:
                    ev_stale = True
            if has_active_batch and next_at and next_at > now_iso and not ev_stale:
                continue
            eligible.append((1, entry.get("last_researched_at") or "", asn))
        elif status in {"NEW", "RESEARCH_PENDING", "RECHECK_PENDING"}:
            eligible.append((0, entry.get("first_seen_at") or "", asn))
        elif not next_at or next_at <= now_iso:
            eligible.append((1, entry.get("last_researched_at") or "", asn))

    eligible.sort()
    if not eligible:
        return []

    cursor = int(state.get("research_cursor") or 0) % len(eligible)
    rotated = eligible[cursor:] + eligible[:cursor]
    chosen = [asn for _, _, asn in rotated[:max_items]]
    next_idx = (cursor + len(chosen)) % len(eligible)
    state["research_cursor"] = next_idx

    prev_meta = state.get("research_cursor_meta") if isinstance(state.get("research_cursor_meta"), dict) else {}
    cycle_gen = int(prev_meta.get("cycle_generation") or 0)
    if chosen and cursor + len(chosen) >= len(eligible):
        cycle_gen += 1
    next_asn = eligible[next_idx][2] if eligible else None
    state["research_cursor_meta"] = {
        "cycle_generation": cycle_gen,
        "index": next_idx,
        "anchor_id": f"AS{next_asn}" if next_asn is not None else "",
        "processed_count": int(prev_meta.get("processed_count") or 0) + len(chosen),
        "total_units": len(eligible),
        "updated_at": now_iso,
        "state_version": int(state.get("state_version") or 0),
    }
    return chosen
