"""Conservative dependency classes for normalized, already validated evidence.

Public reported ASNs are diagnostic identities, never access attestations.
No network I/O or implicit clock. Callers must bind observations to one target.
"""
from ipaddress import ip_address, ip_network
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
