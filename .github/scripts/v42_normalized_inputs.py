"""Read the v42 normalized contract. Counts before normalization include duplicates."""

import gzip
import hashlib
import ipaddress
import json
import re
from pathlib import Path


def _check(condition):
    if not condition:
        raise ValueError("invalid v42 normalized manifest or data")


def _digest(value):
    _check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))


class NormalizedInputs:
    def __init__(self, directory):
        self.root = Path(directory).resolve()
        self.index = {}
        manifest = json.loads((self.root / "manifest.json").read_bytes())
        try:
            _check(manifest["schema_version"] == "v42-normalized-v1")
            sources = set()
            for item in manifest["inputs"]:
                source = item["source_id"]
                _check(re.fullmatch("[a-z0-9-]+", source))
                _check(source not in sources and source != "private")
                sources.add(source)
                _digest(item["input_sha256"])
                _check(item["status"] == "ok")
                for field in ("invalid", "skipped"):
                    _check(type(item[field]) is int and item[field] >= 0)
            _check(sources)
            for item in manifest["sets"]:
                source, cat = item["source_id"], item["raw_category"]
                _check(isinstance(cat, str))
                key = source, cat
                _check(key not in self.index)
                if key == ("private", "PRIVATE"):
                    expected = "private.cidr.gz"
                else:
                    _check(source in sources)
                    expected = f"{source}/c-{hashlib.sha256(cat.encode()).hexdigest()}.cidr.gz"
                _check(item["path"] == expected)
                _digest(item["normalized_sha256"])
                for stage in ("before", "after"):
                    for family in ("ipv4", "ipv6"):
                        stats = item[stage][family]
                        _check(type(stats["cidrs"]) is int and stats["cidrs"] >= 0)
                        _check(re.fullmatch("[0-9]+", stats["addresses"]))
                self.index[key] = item
            _check(("private", "PRIVATE") in self.index)
            _check({s for s, _ in self.index} == sources | {"private"})
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed normalized manifest") from exc

    def load(self, source_id, raw_category):
        item = self.index[source_id, raw_category]
        path = (self.root / item["path"]).resolve()
        _check(path.is_relative_to(self.root))
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != item["normalized_sha256"]:
            raise ValueError(f"SHA-256 mismatch for {path}")
        nets = tuple(ipaddress.ip_network(s) for s in gzip.decompress(data).decode("ascii").splitlines())
        for version in (4, 6):
            group = [n for n in nets if n.version == version]
            stats = item["after"][f"ipv{version}"]
            _check(len(group) == stats["cidrs"])
            _check(sum(n.num_addresses for n in group) == int(stats["addresses"]))
        return nets

    def private(self):
        return self.load("private", "PRIVATE")
