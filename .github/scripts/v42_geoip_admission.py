"""Source roles and raw-mask validation for v37 compatibility."""
import ipaddress
import re
from pathlib import Path

DENY = ("blocked", "blacklist", "deny", "antifilter", "re-filter")
TELEGRAM = frozenset("""
91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22
95.161.64.0/20 149.154.160.0/20 185.76.151.0/24 2001:67c:4e8::/48
2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32
""".split())


def classify(source, category, advisory=True, *, reduced=False):
    if reduced:
        from v42_sources import EXTRACT_RETIRED
        s, c = source.strip().lower(), category.strip().lower()
        if s in EXTRACT_RETIRED or any(word in c for word in DENY):
            return None
        if c == "private":
            return "private" if s == "loyalsoldier-private" else None
        if (s == "v2fly" and c in {"ru", "by", "kz"}) or (s, c) in {
                ("loyalsoldier", "ru"), ("loyalsoldier-by", "by"),
                ("hydra", "direct"), ("hydra", "whitelist"), ("w1zardz-ru", "text")}:
            return "advisory"
        return None
    s, c = source.strip().lower(), category.strip().lower()
    if any(word in c for word in DENY):
        return None
    if c == "private":
        return "private" if s == "loyalsoldier-private" else None
    if s == "v2fly" and c in {"ru", "by", "kz"}:
        return "trusted"
    if (s, c) in {("loyalsoldier", "ru"), ("loyalsoldier-by", "by")}:
        return "trusted"
    if s == "grimbird" and (c == "ru" or c.startswith("ru-")):
        return "candidate" if any(t in c for t in ("direct", "whitelist", "wl-")) else s
    if s == "davoyan" and c == "ru":
        return s
    if (s == "digne" and c in {"ru", "ru-ip"}) or (s == "golukon" and c == "ru"):
        return "advisory" if advisory else s
    if c in {"hydra": {"direct", "whitelist"}, "davoyan": {"wl-ru"},
             "kirill": {"whitelist"}, "digne": {"direct-ip", "whitelist"}}.get(s, ()):
        return "candidate"
    return None


def validate_masks(row):
    # Adjacent valid /8 records may have collapsed into a /7.
    if row["min_bits_32"] < 8 or row["min_bits_128"] < 24:
        raise ValueError("overly broad raw GeoIP prefix")


def admitted(reader, advisory=True):
    groups = {k: set() for k in ("trusted", "grimbird", "davoyan", "digne", "golukon")}
    for key, row in reader.index.items():
        role = classify(*key, advisory=advisory)
        if role and role != "private":
            validate_masks(row)
            if role in groups:
                groups[role].update(reader.load(*key))
    return groups


def approved(net):
    return net.prefixlen >= (16 if net.version == 4 else 112) or str(net) in TELEGRAM


def read_prefixes(path, *, blocked=False):
    rows = []
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        value = line.partition("#")[0].strip()
        if not value:
            continue
        value = re.sub(r"^(?:IP-CIDR6?|CIDR),\s*", "", value, flags=re.I)
        token = re.split(r"[,;\s]+", value)[0].strip("[](){}\"'")
        net = ipaddress.ip_network(token)
        if not net.prefixlen or (blocked and not approved(net)):
            raise ValueError(f"unsafe prefix {net}")
        rows.append(net)
    if not rows or (blocked and len(rows) < 1000):
        raise ValueError(f"insufficient records in {path}")
    return set(rows)
