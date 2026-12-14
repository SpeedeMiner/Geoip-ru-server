"""Retired and advisory v42 feeds. Historical snapshots and rollback keep the full catalog."""
RETIRED = frozenset([
    "davoyan-geoip.dat",
    "digne-geoip.dat",
    "escapingworm-operator-cidr.txt",
    "golukon-geoip.dat",
    "grimbird-geoip.dat",
    "hxehex-cidrwhitelist.txt",
    "hxehex-ipwhitelist.txt",
    "kirill-geoip.dat",
    "kyoresuas-ru-standard-ipv4.txt",
    "kyoresuas-ru-standard-ipv6.txt",
    "kyoresuas-services.json"
])
EXTRACT_RETIRED = frozenset({"grimbird", "davoyan", "kirill", "digne", "golukon", "hxehex-whitelist"})
SERVICE_KEYS = frozenset({"kyoresuas_standard_ipv4", "kyoresuas_standard_ipv6",
                          "kyoresuas_services_json", "escapingworm_operator_whitelist", "hxehex_ipwhitelist"})
V42_ADVISORY = frozenset({
    "hydra-geoip.dat",
    "w1zardz-ru-ipv4.txt",
    "v2fly-geoip.dat",
    "v2fly-geoip.dat.sha256sum",
    "loyalsoldier-ru.dat",
    "loyalsoldier-by.dat",
    "antifilter-ip.lst",
    "antifilter-ipresolve.lst",
    "geoip_RU_v38_approved_blocked_baseline.txt",
    "geoip_RU_v38_pinned_antifilter-ip.lst",
    "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "geoip_RU_v38_pinned_antifilter-subnet.lst",
})


# These are the rolling upstream subset only: RIR, BGP, IANA and policy inputs
# have their own inventories. Do not infer admission or HOLD from availability.
CORE_UPSTREAM = frozenset({"loyalsoldier-private.dat"})
DISCOVERY_UPSTREAM = frozenset({
    "hydra-geoip.dat", "w1zardz-ru-ipv4.txt",
    "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
    "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
})
UPSTREAM_ROLES = {
    name: {
        "routing": "private" if name in CORE_UPSTREAM else "none",
        "availability": "required" if name in CORE_UPSTREAM else "diagnostic",
        "integrity": "verify-present",
        "history": "snapshot-bound",
    }
    for name in CORE_UPSTREAM | DISCOVERY_UPSTREAM | RETIRED
}

# The projection changes file membership, not the publisher, selector or path.
# In particular, never replace the historical Loyalsoldier PRIVATE identity.
_SHADOW_ORIGINS = {
    "loyalsoldier-private.dat": ("Loyalsoldier/geoip", "branch", "release", "dat/private.dat"),
    "loyalsoldier-ru.dat": ("Loyalsoldier/geoip", "branch", "release", "dat/ru.dat"),
    "loyalsoldier-by.dat": ("Loyalsoldier/geoip", "branch", "release", "dat/by.dat"),
    "v2fly-geoip.dat": ("v2fly/geoip", "release", "latest", "geoip.dat"),
    "v2fly-geoip.dat.sha256sum": ("v2fly/geoip", "release", "latest", "geoip.dat.sha256sum"),
    "hydra-geoip.dat": ("hydraponique/roscomvpn-geoip", "release", "latest", "geoip.dat"),
    "w1zardz-ru-ipv4.txt": ("w1zardz/amnezia-vpn-russia-split-tunneling", "branch", "master",
                           "dist/ru-direct-ipv4.txt"),
}
_V2FLY_PAIR = frozenset({"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"})


def _select_shadow(groups, required):
    seen = set()
    selected = []
    for group in groups:
        files = group["files"]
        names = set(files)
        if seen & names or names - UPSTREAM_ROLES.keys():
            raise ValueError("duplicate or unknown upstream source")
        seen.update(names)
        projected = {name: path for name, path in files.items() if name in required}
        if not projected:
            continue
        for name, path in projected.items():
            repo, selector, value, expected_path = _SHADOW_ORIGINS[name]
            if (set(group) != {"repository", selector, "files"}
                    or group["repository"] != repo or group[selector] != value or path != expected_path):
                raise ValueError(f"unexpected upstream identity: {name}")
        if projected.keys() & _V2FLY_PAIR and not _V2FLY_PAIR <= projected.keys():
            raise ValueError("v2fly DAT and checksum must resolve together")
        selected.append(dict(group, files=projected))
    if required - seen:
        raise ValueError(f"missing required catalog sources: {sorted(required - seen)}")
    return selected


def select(groups, profile):
    if profile == "core-v42":
        return _select_shadow(groups, CORE_UPSTREAM)
    if profile == "discovery-v42":
        return _select_shadow(groups, DISCOVERY_UPSTREAM)
    if profile == "legacy":
        return groups
    if profile not in ("v42", "reference"):
        raise ValueError("invalid upstream profile")
    return [dict(group, files=files) for group in groups
            if (files := {k: v for k, v in group["files"].items() if (k in RETIRED) == (profile == "reference")})]
