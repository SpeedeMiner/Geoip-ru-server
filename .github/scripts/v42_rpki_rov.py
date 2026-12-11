#!/usr/bin/env python3
"""Offline RFC 6811 prefix/origin validation over already validated ROA payloads.

This module is advisory only. It neither fetches RPKI objects nor changes routing.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_TTL_SECONDS = 86400
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
# AF -> prefix length -> network address integer -> origin -> largest maxLength.
Index = dict[int, dict[int, dict[int, dict[int, int]]]]


def _contract() -> dict[str, Any]:
    return {
        "purpose": "ORIGIN_AUTHORIZATION_ONLY",
        "proves_geolocation": False,
        "allows_auto_admission": False,
    }


def _asn(value: Any, *, allow_zero: bool = False) -> int:
    if isinstance(value, str) and re.fullmatch(r"(?:AS)?[0-9]{1,10}", value, re.ASCII):
        value = int(value.removeprefix("AS"))
    if type(value) is not int or not (int(not allow_zero) <= value <= 4294967295):
        raise ValueError("invalid ASN")
    return value


def _network(value: Any) -> Network:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]{1,3}", value):
        raise ValueError("expected CIDR prefix")
    return ipaddress.ip_network(value, strict=True)


def _timestamp(value: Any) -> datetime:
    if type(value) is int:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("timestamp requires an explicit timezone")
    return value.astimezone(timezone.utc)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


@dataclass(frozen=True)
class OriginResult:
    prefix: str
    origin_asn: int | str
    status: str
    reason: str
    purpose: str = field(default="ORIGIN_AUTHORIZATION_ONLY", init=False)
    proves_geolocation: bool = field(default=False, init=False)
    allows_auto_admission: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Snapshot:
    as_of: datetime
    ttl_seconds: int
    min_ipv4: int
    min_ipv6: int
    status: str
    reason: str
    generated_at: datetime | None = None
    sha256: str | None = None
    count_ipv4: int = 0
    count_ipv6: int = 0
    _index: Index = field(default_factory=dict, repr=False, compare=False)

    def family_status(self, version: int) -> str:
        if self.status != "READY":
            return self.reason
        count, minimum = (
            (self.count_ipv4, self.min_ipv4) if version == 4 else (self.count_ipv6, self.min_ipv6)
        )
        return "READY" if count >= minimum else "INSUFFICIENT_AF_VRPS"

    def metadata(self) -> dict[str, Any]:
        return {
            **_contract(),
            "status": self.status,
            "reason": self.reason,
            "as_of": self.as_of.isoformat(),
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
            "ttl_seconds": self.ttl_seconds,
            "sha256": self.sha256,
            "ipv4": {
                "unique_vrps": self.count_ipv4,
                "minimum": self.min_ipv4,
                "status": self.family_status(4),
            },
            "ipv6": {
                "unique_vrps": self.count_ipv6,
                "minimum": self.min_ipv6,
                "status": self.family_status(6),
            },
        }

    def validate(self, prefix: str, origin_asn: int | str) -> OriginResult:
        try:
            net = _network(prefix)
        except (ValueError, TypeError):
            return OriginResult(str(prefix), str(origin_asn), "UNKNOWN", "INVALID_QUERY")
        canonical = str(net)
        try:
            asn = _asn(origin_asn)
        except (ValueError, TypeError):
            return OriginResult(canonical, str(origin_asn), "UNKNOWN", "INVALID_QUERY")
        family = self.family_status(net.version)
        if family != "READY":
            return OriginResult(canonical, asn, "UNKNOWN", family)

        # A covering VRP must be on the route's ancestor chain. Lookup at
        # most 33/129 lengths; never scan unrelated VRPs or other origins.
        address = int(net.network_address)
        covered = False
        same_origin = False
        for length, networks in self._index.get(net.version, {}).items():
            if length > net.prefixlen:
                continue
            shift = net.max_prefixlen - length
            ancestor = (address >> shift) << shift
            origins = networks.get(ancestor)
            if origins is None:
                continue
            covered = True
            maximum = origins.get(asn)
            if maximum is not None:
                same_origin = True
                if net.prefixlen <= maximum:
                    return OriginResult(canonical, asn, "VALID", "MATCHED")
        if same_origin:
            return OriginResult(canonical, asn, "INVALID_LENGTH", "MAX_LENGTH_EXCEEDED")
        if covered:
            return OriginResult(canonical, asn, "INVALID_ASN", "NO_MATCHING_ORIGIN")
        return OriginResult(canonical, asn, "NOT_FOUND", "NO_COVERING_VRP")

    def validate_moas(self, prefix: str, origins: list[int | str]) -> dict[str, Any]:
        results = {self.validate(prefix, origin) for origin in origins}
        ordered = sorted(results, key=lambda r: (isinstance(r.origin_asn, str), r.origin_asn))
        statuses = {r.status for r in ordered}
        invalid = {"INVALID_ASN", "INVALID_LENGTH"}
        if not statuses or "UNKNOWN" in statuses:
            aggregate = "UNKNOWN"
        elif statuses == {"VALID"}:
            aggregate = "ALL_VALID"
        elif statuses <= invalid:
            aggregate = "ALL_INVALID"
        elif statuses == {"NOT_FOUND"}:
            aggregate = "NO_ROA"
        elif "VALID" in statuses and statuses & invalid:
            aggregate = "MIXED_VALID_INVALID"
        else:
            aggregate = "UNKNOWN"
        return {
            **_contract(),
            "prefix": ordered[0].prefix if ordered else str(prefix),
            "status": aggregate,
            "origins": [r.to_dict() for r in ordered],
        }


def load_snapshot(
    path: Path | str | None,
    *,
    as_of: datetime | str,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    min_ipv4: int = 1,
    min_ipv6: int = 1,
) -> Snapshot:
    """Load a complete JSON snapshot atomically; never keep partially parsed data.

    Configuration errors are caller errors. Input data errors are UNKNOWN.
    """
    now = _timestamp(as_of)
    for value in (ttl_seconds, min_ipv4, min_ipv6):
        if type(value) is not int or value < 1:
            raise ValueError("TTL and AF minimum counts must be positive integers")
    common = (now, ttl_seconds, min_ipv4, min_ipv6)
    if path is None:
        return Snapshot(*common, "UNKNOWN", "SNAPSHOT_MISSING")
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return Snapshot(*common, "UNKNOWN", "SNAPSHOT_MISSING")
    except OSError:
        return Snapshot(*common, "UNKNOWN", "SNAPSHOT_UNREADABLE")
    digest = hashlib.sha256(raw).hexdigest()
    generated = None
    try:
        data = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(data, dict) or not isinstance(data.get("roas"), list):
            raise ValueError("expected roas array")
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            raise ValueError("missing generation metadata")
        times = [_timestamp(metadata[k]) for k in ("generated", "generatedTime", "buildtime") if k in metadata]
        if not times or len(set(times)) != 1:
            raise ValueError("missing or conflicting generation timestamps")
        generated = times[0]
        if generated > now:
            return Snapshot(*common, "UNKNOWN", "SNAPSHOT_FUTURE", generated, digest)
        if now - generated > timedelta(seconds=ttl_seconds):
            return Snapshot(*common, "UNKNOWN", "SNAPSHOT_STALE", generated, digest)
        index: Index = {4: {}, 6: {}}
        unique: set[tuple[int, int, int, int, int]] = set()
        counts = {4: 0, 6: 0}
        for row in data["roas"]:
            if not isinstance(row, dict):
                raise ValueError("invalid VRP row")
            net = _network(row["prefix"])
            asn = _asn(row["asn"], allow_zero=True)
            maximum = row["maxLength"]
            if type(maximum) is not int or not net.prefixlen <= maximum <= net.max_prefixlen:
                raise ValueError("invalid maxLength")
            if "expires" in row and _timestamp(row["expires"]) <= now:
                return Snapshot(*common, "UNKNOWN", "VRP_EXPIRED", generated, digest)
            address = int(net.network_address)
            key = (net.version, net.prefixlen, address, asn, maximum)
            if key not in unique:
                unique.add(key)
                counts[net.version] += 1
            origins = index[net.version].setdefault(net.prefixlen, {}).setdefault(address, {})
            origins[asn] = max(maximum, origins.get(asn, maximum))
        if not unique:
            return Snapshot(*common, "UNKNOWN", "SNAPSHOT_EMPTY", generated, digest)
        return Snapshot(*common, "READY", "READY", generated, digest, counts[4], counts[6], index)
    except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
        return Snapshot(*common, "UNKNOWN", "SNAPSHOT_MALFORMED", generated, digest)


def report_routes(snapshot: Snapshot, routes: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge identical prefixes without dropping any supplied MOAS origins."""
    groups: dict[str, list[int | str]] = {}
    for route in routes:
        if not isinstance(route, dict) or not isinstance(route.get("prefix"), str):
            raise ValueError("route requires prefix")
        origins = route.get("origins")
        if not isinstance(origins, list):
            raise ValueError("route requires origins array")
        prefix = route["prefix"]
        try:
            prefix = str(_network(prefix))
        except ValueError:
            pass
        groups.setdefault(prefix, []).extend(origins)
    return {
        **_contract(),
        "schema": "v42-rpki-rov-advisory-v1",
        "snapshot": snapshot.metadata(),
        "routes": [snapshot.validate_moas(prefix, groups[prefix]) for prefix in sorted(groups)],
    }


def discovery_routes(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Read candidate pairs from a saved audit report, never modify that report.

    A candidate ASN is the observed origin supplied by discovery, not a claim
    that it is the only origin. Combine observations across all candidates.
    """
    if not isinstance(report, dict) or not isinstance(report.get("discovery"), dict):
        raise ValueError("expected ASN audit report with discovery object")
    candidates = report["discovery"].get("candidates")
    if not isinstance(candidates, list):
        raise ValueError("expected discovery candidates array")
    routes: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ValueError("invalid discovery candidate")
        asn = _asn(candidate["asn"])
        for key, version in (("active_ipv4_prefixes", 4), ("active_ipv6_prefixes", 6)):
            prefixes = candidate.get(key)
            if not isinstance(prefixes, list):
                raise ValueError(f"expected {key} array")
            for prefix in prefixes:
                net = _network(prefix)
                if net.version != version:
                    raise ValueError(f"wrong address family in {key}")
                routes.append({"prefix": str(net), "origins": [asn]})
    return routes


def format_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _md(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ").replace("<", "&lt;").replace(">", "&gt;")


def format_markdown(report: dict[str, Any]) -> str:
    snapshot = report["snapshot"]
    lines = [
        "# RPKI/ROV advisory",
        "",
        "purpose: ORIGIN_AUTHORIZATION_ONLY",
        "proves_geolocation: false",
        "allows_auto_admission: false",
        "",
        f"- as_of: {snapshot['as_of']}",
        f"- generated_at: {snapshot['generated_at']}",
        f"- SHA-256: {snapshot['sha256']}",
        f"- Snapshot: {snapshot['status']} / {snapshot['reason']}",
        f"- IPv4: {snapshot['ipv4']['status']} ({snapshot['ipv4']['unique_vrps']} unique VRPs)",
        f"- IPv6: {snapshot['ipv6']['status']} ({snapshot['ipv6']['unique_vrps']} unique VRPs)",
        "",
        "| Prefix | Aggregate | Origin | Status | Reason |",
        "|---|---|---|---|---|",
    ]
    for group in report["routes"]:
        prefix = _md(group["prefix"])
        status = group["status"]
        for origin in group["origins"] or [{"origin_asn": "-", "status": "UNKNOWN", "reason": "NO_ORIGIN"}]:
            lines.append(f"| {prefix} | {status} | {_md(origin['origin_asn'])} | {origin['status']} | {origin['reason']} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vrp", type=Path, help="Local JSON VRP snapshot (optional)")
    parser.add_argument("--as-of", required=True, help="Explicit UTC evaluation time")
    parser.add_argument("--ttl-seconds", type=int, default=DEFAULT_TTL_SECONDS)
    parser.add_argument("--min-ipv4", type=int, default=1)
    parser.add_argument("--min-ipv6", type=int, default=1)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--routes", type=Path, help="JSON array of {prefix, origins}")
    inputs.add_argument("--research-report", type=Path, help="Saved v42 ASN audit JSON; read-only advisory sidecar")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        snapshot = load_snapshot(
            args.vrp, as_of=args.as_of, ttl_seconds=args.ttl_seconds,
            min_ipv4=args.min_ipv4, min_ipv6=args.min_ipv6,
        )
        path = args.routes or args.research_report
        payload = json.loads(path.read_bytes(), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        routes = discovery_routes(payload) if args.research_report else payload
        if not isinstance(routes, list):
            raise ValueError("routes must be a JSON array")
        report = report_routes(snapshot, routes)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        parser.error(str(exc))
    print(format_json(report) if args.format == "json" else format_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
