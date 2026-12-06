"""Explicit provenance contract for unavailable v41 review-only inputs."""
from pathlib import Path
import re

STATUS = "diagnostic-unavailable"
HXEHEX_REPO = "hxehex/russia-mobile-internet-whitelist"
HXEHEX_FILES = {"hxehex-cidrwhitelist.txt": "cidrwhitelist.txt",
                "hxehex-ipwhitelist.txt": "ipwhitelist.txt"}
# Exact known catalog groups and canonical metadata URLs for replayable
# unavailable markers. These sources are advisory in v41, not v39.
ADVISORY_DAT = {
    "digne-geoip.dat": ("DigneZzZ/routing", "branch", "main", "v2ray/geoip.dat"),
    "golukon-geoip.dat": ("golukon/russia-only-geoip", "branch", "release", "geoip.dat"),
    "kirill-geoip.dat": ("kirilllavrov/RU-domain-list-for-whitelist", "release", "latest", "geoip.dat"),
}


def advisory_url(name):
    repo, selector, value, _ = ADVISORY_DAT[name]
    suffix = f"branches/{value}" if selector == "branch" else "releases/latest"
    return f"https://api.github.com/repos/{repo}/{suffix}"


def advisory_group(group):
    return any(group == {"repository": repo, selector: value, "files": {name: path}}
               for name, (repo, selector, value, path) in ADVISORY_DAT.items())


IPSUM = "antifilter-ipsum.lst"
IPSUM_LABEL = "ANTIFILTER IPSUM IPV4 /24 SUMMARY"
IPSUM_URL = "https://antifilter.download/list/ipsum.lst"


def placeholder(url):
    return f"# Optional source unavailable during this build: {url}\n".encode("ascii")


def unavailable_metadata(name, source, url, digest, size):
    if name == IPSUM:
        allowed = source == IPSUM_LABEL and url == IPSUM_URL
    elif name in ADVISORY_DAT:
        allowed = source == f"ROLLING {name}" and url == advisory_url(name)
    elif name in HXEHEX_FILES and url:
        repo = re.escape(HXEHEX_REPO)
        path = re.escape(HXEHEX_FILES[name])
        allowed = source == f"ROLLING {name}" and (
            re.fullmatch(rf"https://api\.github\.com/repos/{repo}/(?:branches/main|git/trees/[0-9a-f]{{40}})", url)
            or re.fullmatch(rf"https://raw\.githubusercontent\.com/{repo}/[0-9a-f]{{40}}/{path}", url))
    else:
        allowed = False
    if not allowed or digest != "-" or size != "0":
        raise ValueError(f"unexpected unavailable diagnostic input: {name}")
    return placeholder(url)


def verify_unavailable_file(name, source, url, digest, size):
    expected = unavailable_metadata(name, source, url, digest, size)
    with Path(name).open("rb") as stream:
        if stream.read(len(expected) + 1) != expected:
            raise ValueError(f"diagnostic placeholder mismatch: {name}")

def advisory_placeholder(root, name):
    """Only skip the exact, provenance-bound unavailable marker."""
    if name not in ADVISORY_DAT:
        return False
    path = root / name
    marker = placeholder(advisory_url(name))
    with path.open("rb") as stream:
        if stream.read(len(marker) + 1) != marker:
            return False
    import csv
    with (root / "geoip_RU_input_provenance.tsv").open() as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t") if row["LOCAL_FILE"] == name]
    if len(rows) != 1 or rows[0]["STATUS"] != STATUS:
        raise ValueError("unbound advisory marker: " + name)
    row = rows[0]
    if unavailable_metadata(name, row["SOURCE"], row["FETCH_URL"], row["SHA256"], row["BYTES"]) != marker:
        raise ValueError("advisory marker mismatch: " + name)
    return True
