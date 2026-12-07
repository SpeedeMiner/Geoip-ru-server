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


def select(groups, profile):
    if profile == "legacy":
        return groups
    if profile not in ("v42", "reference"):
        raise ValueError("invalid upstream profile")
    return [dict(group, files=files) for group in groups
            if (files := {k: v for k, v in group["files"].items() if (k in RETIRED) == (profile == "reference")})]
