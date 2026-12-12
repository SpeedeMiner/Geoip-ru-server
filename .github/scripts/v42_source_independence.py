"""Conservative dependency classes for normalized, already validated evidence.

Public reported ASNs are diagnostic identities, never access attestations.
No network I/O or implicit clock. Callers must bind observations to one target.
"""
from datetime import datetime
from ipaddress import ip_address, ip_network
import re
from itertools import combinations

PUBLIC_LINEAGE = {
    "GLOBALPING": "GLOBALPING",
    "VPN_GATE_VOLUNTEER": "VPN_GATE_VOLUNTEER",
    "OONI_API": "OONI_PROBE",
    "RIPE_ATLAS": "RIPE_ATLAS",
}
SUBSCRIBER_CLASSES = {"RESIDENTIAL_ISP", "MOBILE_ISP"}


def egress_subnet(value):
    if not isinstance(value, str):
        return None
    try:
        ip = ip_address(value)
        if not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
            return None
        return str(ip_network((ip, 24 if ip.version == 4 else 48), strict=False))
    except ValueError:
        return None


def network_components(rows, asn_field):
    """Transitive equivalence by ASN, egress subnet, or known network identity."""
    parent = list(range(len(rows)))
    seen = {}
    collapsed = []

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, row in enumerate(rows):
        keys = (
            ("SAME_ACCESS_ASN" if asn_field == "access_asn" else "SAME_REPORTED_ASN",
             row.get(asn_field)),
            ("SAME_EGRESS_SUBNET", egress_subnet(row.get("exit_ip"))),
            ("SHARED_UPSTREAM_NETWORK", row.get("network_identity")),
        )
        for reason, value in keys:
            if not value:
                continue
            key = (reason, value)
            if key in seen:
                a, b = root(i), root(seen[key])
                parent[max(a, b)] = min(a, b)
                collapsed.append({"observation_index": i, "collapsed_reason": reason})
            else:
                seen[key] = i
    return [root(i) for i in range(len(rows))], collapsed


def separated_count(intervals, gap):
    """Maximum number of non-overlapping windows separated by the full gap.

    Earliest-finish selection avoids artificial UTC bucket-boundary independence.
    """
    end = None
    count = 0
    for start, stop in sorted(intervals, key=lambda pair: (pair[1], pair[0])):
        if end is None or start - end >= gap:
            end = stop
            count += 1
    return count


def lineage(row):
    family = PUBLIC_LINEAGE.get(row.get("source"))
    return family if family and row.get("upstream_source") == family else None


def summarize(rows, *, bounds, gap, match, positive_control, conflict=False):
    """Separate strict subscriber quorum from weaker public diagnostics.

    Inputs are adapter-validated normalized rows. A reported ASN, DNS record
    family, VPN egress or provider name cannot supply missing access provenance.
    """
    ru = [row for row in rows if row["country"] == "RU"]
    reported, collapsed = network_components(ru, "reported_asn")
    families = set()
    trusted = []
    for i, row in enumerate(ru):
        family = lineage(row)
        if family:
            if family in families:
                collapsed.append({"observation_index": i,
                                  "collapsed_reason": "SHARED_UPSTREAM_LINEAGE"})
            families.add(family)
        number = row.get("access_asn")
        if (not family or type(number) is not int or number <= 0
                or not row.get("target_id") or type(row.get("af")) is not int
                or row["af"] not in (4, 6) or not egress_subnet(row.get("exit_ip"))
                or not all(bounds(row))):
            collapsed.append({"observation_index": i, "collapsed_reason": "MISSING_PROVENANCE"})
            continue
        if row.get("network_classification") not in SUBSCRIBER_CLASSES:
            collapsed.append({"observation_index": i,
                              "collapsed_reason": "NON_RESIDENTIAL_VANTAGE"})
            continue
        trusted.append((i, row))

    qualified = [row for _, row in trusted]
    classes, duplicates = network_components(qualified, "access_asn")
    for item in duplicates:
        collapsed.append({**item, "observation_index": trusted[item["observation_index"]][0]})
    intervals = [bounds(row) for row in qualified]
    # Record duplicate windows without relying on an epoch boundary.
    last_end = None
    for i, row in sorted(trusted, key=lambda item: bounds(item[1])[::-1]):
        start, stop = bounds(row)
        if last_end is not None and start - last_end < gap:
            collapsed.append({"observation_index": i, "collapsed_reason": "SAME_TIME_WINDOW"})
        else:
            last_end = stop

    # A strict positive witness requires two independent subscriber classes,
    # distinct lineages, identical verdict and AF, and a matched foreign control.
    # Existing public adapters never supply trusted access provenance.
    candidates = []
    for (i, a), (j, b) in combinations(enumerate(qualified), 2):
        if (classes[i] == classes[j] or lineage(a) == lineage(b)
                or a["result"] != b["result"] or a["af"] != b["af"]):
            continue
        start = min(bounds(a)[0], bounds(b)[0])
        end = max(bounds(a)[1], bounds(b)[1])
        if end - start > match:
            continue
        for f in rows:
            if (f["country"] == "RU" or not positive_control(f)
                    or f.get("af") != a["af"] or not lineage(f)
                    or type(f.get("access_asn")) is not int or f["access_asn"] <= 0
                    or not egress_subnet(f.get("exit_ip")) or not all(bounds(f))):
                continue
            # Include all qualified RU observations to detect transitive aliases.
            all_classes, _ = network_components([*qualified, f], "access_asn")
            if all_classes[-1] in (all_classes[i], all_classes[j]):
                continue
            lo = min(start, bounds(f)[0])
            hi = max(end, bounds(f)[1])
            if hi - lo <= match:
                candidates.append((tuple(sorted((classes[i], classes[j]))), lo, hi))
                break
    by_pair = {}
    for pair, start, stop in candidates:
        by_pair.setdefault(pair, []).append((start, stop))
    repeated = max((separated_count(items, gap) for items in by_pair.values()), default=0)
    conflict = conflict or len({row["result"] for row in ru}) > 1
    return {
        "effective_independent_count": {
            "access_asns": len(set(classes)),
            "source_families": len({lineage(row) for row in qualified}),
            "time_windows": separated_count(intervals, gap),
            "controlled_quorum_windows": repeated,
            "reported_network_classes": len(set(reported)),
            "reported_source_families": len(families),
            "reported_time_windows": separated_count([bounds(row) for row in ru], gap),
        },
        "subscriber_quorum_status": ("CONFLICT" if conflict else
                                     "CORROBORATED_ADVISORY" if repeated >= 2 else "UNKNOWN"),
        "collapsed_observations": sorted(collapsed, key=lambda x: (
            x["observation_index"], x["collapsed_reason"])),
    }



# API endpoints are not issuers. Conservatively collapse shared/uncertain
# registration lineage and overlapping BGP collectors, separately per claim.
REGISTRATION = "RIR_REGISTRATION"
ROUTING = "BGP_ROUTING"
OPERATOR = "PEERINGDB"
GEO = "REGIONAL_AFFILIATION"
OWNER = "ORGANIZATION_IDENTITY"
# source: (issuer, dataset, lineage, fetched endpoint, supported claim types)
ASN_SOURCES = {
    "ripestat:as-overview": ("RIR", "AS_OVERVIEW", REGISTRATION, "ripestat:as-overview", (GEO,)),
    "ripestat:rir-stats-country": ("RIR", "DELEGATED", REGISTRATION, "ripestat:rir-stats-country", (GEO,)),
    "ripestat:whois": ("RIR", "WHOIS", REGISTRATION, "ripestat:whois", (GEO, OWNER)),
    "ripestat:whois-as": ("RIR", "WHOIS", REGISTRATION, "ripestat:whois", (GEO, OWNER)),
    "ripestat:whois-org": ("RIR", "WHOIS", REGISTRATION, "ripestat:whois-org", (GEO, OWNER)),
    "ripestat:prefix-whois": ("RIR", "WHOIS", REGISTRATION, "ripestat:prefix-whois", (GEO,)),
    "rdap:ripe-autnum": ("RIPE_NCC", "RDAP", REGISTRATION, "rdap:ripe-autnum", (GEO, OWNER)),
    "rdap:ripe-autnum-org": ("RIPE_NCC", "RDAP", REGISTRATION, "rdap:ripe-autnum", (GEO, OWNER)),
    "rdap:email-domain": ("RIPE_NCC", "RDAP", REGISTRATION, "rdap:ripe-autnum", (GEO,)),
    "ripe-db:organisation": ("RIPE_NCC", "WHOIS", REGISTRATION, "ripe-db:organisation", (GEO, OWNER)),
    "rir:delegated": ("RIR", "DELEGATED", REGISTRATION, "rir:delegated", (GEO,)),
    "nro:delegated": ("RIR", "DELEGATED_MIRROR", REGISTRATION, "nro:delegated", (GEO,)),
    "ripestat:announced-prefixes": ("RIPE_RIS", "ANNOUNCED_PREFIXES", ROUTING, "ripestat:announced-prefixes", ()),
    "ripestat:routing-status": ("RIPE_RIS", "ROUTING_STATUS", ROUTING, "ripestat:routing-status", ()),
    "ripestat:prefix-overview": ("RIPE_RIS", "PREFIX_OVERVIEW", ROUTING, "ripestat:prefix-overview", ()),
    "ripe-ris:prefixes": ("RIPE_RIS", "RIB", ROUTING, "ripe-ris:prefixes", ()),
    "routeviews:prefixes": ("ROUTEVIEWS", "RIB", ROUTING, "routeviews:prefixes", ()),
    "ipverse:asn-prefixes": ("IPVERSE", "DERIVED_BGP", ROUTING, "ipverse:asn-prefixes", ()),
    "ripestat:rpki-validation": ("RPKI", "ROV", "RPKI", "ripestat:rpki-validation", ()),
    "peeringdb:net": ("PEERINGDB", "NET", OPERATOR, "peeringdb:net", (OWNER,)),
    "peeringdb:website": ("PEERINGDB", "NET", OPERATOR, "peeringdb:net", (GEO,)),
}
DISCOVERY_PREFIXES = ("ripe-db:inverse-org", "ripe-db:inverse-mnt-by", "ipverse:asn-info")


def asn_source_spec(source):
    if not isinstance(source, str):
        return None
    if source in ASN_SOURCES:
        return ASN_SOURCES[source]
    for prefix in ("ripestat:prefix-whois", "rdap:email-domain"):
        if source.startswith(prefix + ":"):
            suffix = source[len(prefix) + 1:]
            if prefix == "ripestat:prefix-whois":
                try:
                    if str(ip_network(suffix)) != suffix:
                        return None
                except ValueError:
                    return None
            elif not re.fullmatch(r"[a-z0-9.-]{1,253}", suffix):
                return None
            return ASN_SOURCES[prefix]
    return None


def asn_source_family(source):
    spec = asn_source_spec(source)
    if spec:
        return spec[2]
    if isinstance(source, str) and any(
            source == prefix or source.startswith(prefix + ":") for prefix in DISCOVERY_PREFIXES):
        return "DISCOVERY_SIGNAL"
    return "OTHER"


def asn_stamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return stamp if stamp.tzinfo is not None and stamp.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def asn_subject(number):
    return f"AS{number}" if type(number) is int and 0 < number < 2**32 else None


def make_asn_claim(source, number, observed_at, value, claim_type, *, object_id=None):
    """Bind a collected value to the queried object and source taxonomy.

    observed_at is collection time, not the upstream update time.
    """
    spec = asn_source_spec(source)
    subject = asn_subject(number)
    if not spec or not subject or not asn_stamp(observed_at) or claim_type not in spec[4]:
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    if source.startswith(("ripestat:prefix-whois:", "rdap:email-domain:")):
        object_id = source.split(":", 2)[2]
    elif source in ("ripestat:prefix-whois", "rdap:email-domain"):
        return None
    else:
        object_id = object_id or subject
    if not isinstance(object_id, str) or not 0 < len(object_id) <= 253:
        return None
    if claim_type == GEO:
        value = value.upper()
        if not re.fullmatch(r"[A-Z]{2}", value) or value in ("XX", "ZZ"):
            return None
    else:
        value = " ".join(value.casefold().split())
    return {
        "source": source, "issuer": spec[0], "dataset": spec[1],
        "upstream_lineage": spec[2], "source_family": spec[2],
        "target": subject, "object_id": object_id, "observed_at": observed_at,
        "claim_type": claim_type, "value": value,
    }


def asn_claim_summary(records, sources, number, observed_at, claim_type, *, prefixes=()):
    """Recompute same-claim support, rejecting unknown/forged provenance."""
    groups = {}
    collapsed = []
    valid = []
    if records is None:
        records = []
    elif not isinstance(records, list):
        records = [None]
    known = {s for s in sources if isinstance(s, str)} if isinstance(sources, list) else set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            collapsed.append({"index": index, "collapsed_reason": "MISSING_PROVENANCE"})
            continue
        source = record.get("source")
        spec = asn_source_spec(source)
        obj = record.get("object_id")
        expected = make_asn_claim(source, number, observed_at, record.get("value"),
                                  claim_type, object_id=obj)
        subject = asn_subject(number)
        if isinstance(source, str) and source.startswith("ripestat:prefix-whois:"):
            object_ok = obj == source.split(":", 2)[2] and obj in prefixes
        elif isinstance(source, str) and source.startswith("rdap:email-domain:"):
            object_ok = obj == source.split(":", 2)[2]
        elif source in ("ripestat:whois-org", "rdap:ripe-autnum-org", "ripe-db:organisation"):
            object_ok = obj == subject or (isinstance(obj, str) and
                                          re.fullmatch(r"ORG-[A-Z0-9-]+", obj) is not None)
        else:
            object_ok = obj == subject
        if (not expected or not spec or spec[3] not in known or not object_ok
                or any(record.get(key) != value for key, value in expected.items())):
            collapsed.append({"index": index, "collapsed_reason": "MISSING_PROVENANCE"})
            continue
        family = spec[2]
        if family in groups:
            collapsed.append({"index": index, "collapsed_reason": "SHARED_UPSTREAM_LINEAGE"})
        groups.setdefault(family, set()).add(expected["value"])
        valid.append(expected)
    conflicting = sorted(family for family, values in groups.items() if len(values) > 1)
    families = sorted(set(groups) - set(conflicting))
    values = sorted({value for group in groups.values() for value in group})
    status = ("CONFLICT" if conflicting or len(values) > 1 else
              "CORROBORATED" if len(families) >= 2 else "UNKNOWN")
    return {
        "raw_source_count": len(records), "effective_independent_count": len(families),
        "independent_families": families, "values": values, "status": status,
        "conflicting_lineages": conflicting, "collapsed_sources": collapsed,
        "valid_claims": valid,
    }


def asn_independence(sources, number, observed_at, country_signals, ownership_signals, *, prefixes=()):
    """Inventory counts cannot substitute for claim-specific quorum."""
    if sources is None:
        sources = []
    elif not isinstance(sources, list):
        sources = [None]
    families = set()
    collapsed = []
    for index, source in enumerate(sources):
        family = asn_source_family(source)
        if not asn_subject(number) or not asn_stamp(observed_at) or family == "OTHER":
            reason = "MISSING_PROVENANCE"
        elif family == "DISCOVERY_SIGNAL":
            reason = "DISCOVERY_ONLY"
        elif family in families:
            reason = "SHARED_UPSTREAM_LINEAGE"
        else:
            reason = None
        if reason:
            collapsed.append({"index": index, "collapsed_reason": reason})
        else:
            families.add(family)
    regional = asn_claim_summary(country_signals, sources, number, observed_at, GEO, prefixes=prefixes)
    ownership = asn_claim_summary(ownership_signals, sources, number, observed_at, OWNER)
    return {
        "raw_source_count": len(sources), "effective_independent_count": len(families),
        "independent_families": sorted(families), "collapsed_sources": collapsed,
        "regional": regional, "ownership": ownership,
    }
