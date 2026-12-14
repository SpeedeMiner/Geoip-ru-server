import hashlib
import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from download_v41_upstream_sources import API, TEXT_PREFIX_FEEDS, fetch, resolve, validate_text_prefix_feed


class RollingSourcesTests(unittest.TestCase):
    def test_branch_is_resolved_once_for_all_related_files(self):
        repo = "Example/Publisher"
        commit, tree = "a" * 40, "b" * 40
        responses = {
            f"{API}{repo}/branches/release": {"commit": {"sha": commit, "commit": {"tree": {"sha": tree}}}},
            f"{API}{repo}/git/trees/{tree}": {"sha": tree, "tree": [
                {"path": name, "type": "blob", "mode": "100644", "size": 1, "sha": "c" * 40}
                for name in ("one", "two")]},
        }
        calls = []
        def get(url):
            calls.append(url)
            return responses[url]
        results = list(resolve({"repository": repo, "branch": "release",
                                "files": {"one": "one", "two": "two"}}, get))
        self.assertEqual(calls, list(responses))
        self.assertTrue(all(f"/{commit}/" in item[1] for item in results))

    def test_release_must_have_platform_digest_and_exact_origin(self):
        repo = "Example/Publisher"
        group = {"repository": repo, "release": "latest", "files": {"source.dat": "geoip.dat"}}
        url = f"https://github.com/{repo}/releases/download/v1/geoip.dat"
        asset = {"name": "geoip.dat", "state": "uploaded", "size": 1, "browser_download_url": url}
        meta = {"tag_name": "v1", "draft": False, "prerelease": False, "assets": [asset]}
        with self.assertRaisesRegex(ValueError, "no verifiable"):
            list(resolve(group, lambda _: meta))
        asset["digest"] = "sha256:" + "1" * 64
        self.assertEqual(list(resolve(group, lambda _: meta))[0], ("source.dat", url, 1, None, "1" * 64))
        asset["browser_download_url"] = "https://example.test/geoip.dat"
        with self.assertRaisesRegex(ValueError, "no verifiable"):
            list(resolve(group, lambda _: meta))

    def test_wrong_git_blob_rejects_without_publishing_file_or_provenance(self):
        repo = "Example/Publisher"
        commit, tree = "a" * 40, "b" * 40
        blob = hashlib.sha1(b"blob 1\0x").hexdigest()
        with TemporaryDirectory() as folder:
            root = Path(folder)
            catalog, provenance = root / "catalog.json", root / "inputs.tsv"
            catalog.write_text(json.dumps([{"repository": repo, "branch": "release",
                                            "files": {"source.dat": "geoip.dat"}}]))
            responses = {
                f"{API}{repo}/branches/release": {"commit": {"sha": commit, "commit": {"tree": {"sha": tree}}}},
                f"{API}{repo}/git/trees/{tree}": {"sha": tree, "tree": [
                    {"path": "geoip.dat", "type": "blob", "mode": "100644", "size": 1, "sha": blob}]},
            }
            def transfer(url, output, cap, *, metadata=False):
                output.write_bytes(json.dumps(responses[url]).encode() if metadata else b"y")
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                fetch(catalog, provenance, root, transfer=transfer)
            self.assertFalse(provenance.exists())
            self.assertFalse((root / "source.dat").exists())

    def test_required_text_lists_count_distinct_cidrs_per_expected_family(self):
        for name, (family, floor) in TEXT_PREFIX_FEEDS.items():
            sample = ipaddress.ip_address("2001:db8::" if family == 6 else "198.18.0.0")
            rows = [f"{sample + offset}/{sample.max_prefixlen}" for offset in range(floor)]
            with self.subTest(name=name):
                valid = ("# fixture\n" + "\n".join(rows) + " # allowed comment\n").encode("utf-8-sig")
                self.assertEqual(validate_text_prefix_feed(name, valid), (0, floor) if family == 6 else (floor, 0))
                padded = ("\n".join(rows[:-1] + ([rows[0]] * 10)) + "\n").encode()
                with self.assertRaisesRegex(ValueError, f"only {floor - 1} distinct"):
                    validate_text_prefix_feed(name, padded)

    def test_required_text_lists_reject_ambiguous_and_invalid_tokens(self):
        examples = (
            b"not a route", b'{"error":"truncated"}', b"192.0.2.1", b"192.0.2.1/24",
            b"0.0.0.0/0", b"::/0", b"fe80::%eth0/64", b"192.0.2.0/255.255.255.0",
            b"192.0.2.0/24 198.51.100.0/24", b"IP-CIDR,192.0.2.0/24", bytes([255]),
        )
        for entry in examples:
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, "expected"):
                validate_text_prefix_feed("escapingworm-operator-cidr.txt", b"198.51.100.0/24\n" + entry)
        with self.assertRaisesRegex(ValueError, "expected an aligned non-default IPv4 CIDR"):
            validate_text_prefix_feed("kyoresuas-ru-standard-ipv4.txt", b"2001:db8::/48")
        with self.assertRaisesRegex(ValueError, "expected an aligned non-default IPv6 CIDR"):
            validate_text_prefix_feed("kyoresuas-ru-standard-ipv6.txt", b"198.51.100.0/24")

    def test_matching_git_hash_does_not_adopt_invalid_required_text_or_staged_files(self):
        repo = "Example/Publisher"
        commit, tree = "a" * 40, "b" * 40
        required = "w1zardz-ru-ipv4.txt"
        blobs = {"one.dat": b"nonempty valid identity", required: b'{"error":"upstream broken"}'}
        with TemporaryDirectory() as folder:
            root = Path(folder)
            catalog, provenance = root / "catalog.json", root / "inputs.tsv"
            catalog.write_text(json.dumps([{"repository": repo, "branch": "release",
                                            "files": {name: name for name in blobs}}]))
            provenance.write_bytes(b"prior provenance\n")
            (root / "one.dat").write_bytes(b"prior bytes")
            responses = {
                f"{API}{repo}/branches/release": {"commit": {"sha": commit, "commit": {"tree": {"sha": tree}}}},
                f"{API}{repo}/git/trees/{tree}": {"sha": tree, "tree": [
                    {"path": name, "type": "blob", "mode": "100644", "size": len(data),
                     "sha": hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()}
                    for name, data in blobs.items()]},
            }

            def transfer(url, output, cap, *, metadata=False):
                output.write_bytes(json.dumps(responses[url]).encode() if metadata else blobs[url.rsplit("/", 1)[1]])

            with self.assertRaisesRegex(ValueError, "expected an aligned non-default IPv4 CIDR"):
                fetch(catalog, provenance, root, transfer=transfer)
            self.assertEqual(provenance.read_bytes(), b"prior provenance\n")
            self.assertEqual((root / "one.dat").read_bytes(), b"prior bytes")
            self.assertFalse((root / required).exists())


class ShadowUpstreamProfilesTests(unittest.TestCase):
    def setUp(self):
        self.groups = json.loads(
            (Path(__file__).resolve().parents[1] / "data" / "v41-upstream-sources.json").read_text(encoding="utf-8")
        )

    @staticmethod
    def names(groups):
        return {name for group in groups for name in group["files"]}

    def test_exact_projections_and_legacy_compatibility(self):
        from v42_sources import RETIRED, select

        before = json.dumps(self.groups)
        core = select(self.groups, "core-v42")
        discovery = select(self.groups, "discovery-v42")
        self.assertEqual(core, [{"repository": "Loyalsoldier/geoip", "branch": "release",
                                "files": {"loyalsoldier-private.dat": "dat/private.dat"}}])
        self.assertEqual(self.names(discovery), {
            "hydra-geoip.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
            "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "w1zardz-ru-ipv4.txt",
        })
        self.assertEqual(self.names(select(self.groups, "reference")), RETIRED)
        self.assertEqual(self.names(select(self.groups, "v42")), self.names(core) | self.names(discovery))
        self.assertEqual(select(self.groups, "legacy"), self.groups)
        self.assertEqual(self.names(self.groups), self.names(core) | self.names(discovery) | RETIRED)
        self.assertEqual(json.dumps(self.groups), before)
        pair = next(group for group in discovery if group["repository"] == "v2fly/geoip")
        self.assertEqual(pair, {"repository": "v2fly/geoip", "release": "latest",
                               "files": {"v2fly-geoip.dat": "geoip.dat",
                                         "v2fly-geoip.dat.sha256sum": "geoip.dat.sha256sum"}})

    def test_routing_availability_integrity_and_history_are_separate(self):
        from v42_sources import UPSTREAM_ROLES, select

        for name in self.names(select(self.groups, "legacy")):
            with self.subTest(name=name):
                role = UPSTREAM_ROLES[name]
                private = name == "loyalsoldier-private.dat"
                self.assertEqual(role, {"routing": "private" if private else "none",
                                        "availability": "required" if private else "diagnostic",
                                        "integrity": "verify-present", "history": "snapshot-bound"})

    def test_core_works_with_only_private_and_rejects_missing_or_changed_identity(self):
        from v42_sources import select

        core = select(self.groups, "core-v42")
        self.assertEqual(select(core, "core-v42"), core)
        with self.assertRaisesRegex(ValueError, "missing required"):
            select(select(self.groups, "discovery-v42"), "core-v42")
        for change in ({"branch": "main"}, {"repository": "Other/geoip"},
                       {"files": {"loyalsoldier-private.dat": "dat/ru.dat"}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "identity"):
                select([dict(core[0], **change)], "core-v42")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            select(core + core, "core-v42")
        with self.assertRaisesRegex(ValueError, "unknown"):
            select(core + [{"files": {"unknown.dat": "unknown.dat"}}], "core-v42")

    def test_discovery_requires_exact_catalog_and_atomic_pair(self):
        from v42_sources import select

        discovery = select(self.groups, "discovery-v42")
        self.assertEqual(select(discovery, "discovery-v42"), discovery)
        pair = next(group for group in discovery if group["repository"] == "v2fly/geoip")
        others = [group for group in discovery if group is not pair]
        for name in pair["files"]:
            single = dict(pair, files={name: pair["files"][name]})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "resolve together"):
                select(others + [single], "discovery-v42")
        with self.assertRaisesRegex(ValueError, "resolve together"):
            select(others + [dict(pair, files={name: path}) for name, path in pair["files"].items()],
                   "discovery-v42")
        with self.assertRaisesRegex(ValueError, "missing required"):
            select(others, "discovery-v42")
        with self.assertRaisesRegex(ValueError, "missing required"):
            select([group for group in discovery if group["repository"] != "Loyalsoldier/geoip"],
                   "discovery-v42")


class DiscoveryReportTests(unittest.TestCase):
    def test_transfer_outage_is_typed_and_never_writes_placeholder(self):
        from download_v41_upstream_sources import TransferError
        from v42_reports import discovery_report

        with TemporaryDirectory() as folder:
            root = Path(folder)
            catalog = Path(__file__).resolve().parents[1] / "data" / "v41-upstream-sources.json"
            provenance = root / "discovery.tsv"

            def transfer(url, output, cap, *, metadata=False):
                output.write_bytes(b"partial response")
                raise TransferError(url)

            fetch(catalog, provenance, root, transfer=transfer, profile="discovery-v42")
            result = discovery_report(root, provenance)
            self.assertEqual(len(result["sources"]), 6)
            self.assertTrue(all(row["availability"] == "unavailable" and row["sha256"] is None
                                and row["bytes"] is None and row["categories"] is None
                                for row in result["sources"].values()))
            self.assertEqual(list(root.iterdir()), [provenance])
            with self.assertRaisesRegex(ValueError, "fresh"):
                fetch(catalog, provenance, root, transfer=transfer, profile="discovery-v42")

    def test_available_dat_pair_categories_and_integrity(self):
        from build_v41_overlay import encode_geoip
        from v42_sources import DISCOVERY_UPSTREAM
        from v42_reports import discovery_report

        with TemporaryDirectory() as folder:
            root = Path(folder)
            provenance = root / "discovery.tsv"
            n = ipaddress.ip_network("192.0.2.0/24")
            dat = encode_geoip({cat: {n} for cat in ("RU", "BY", "KZ")})
            checksum = (hashlib.sha256(dat).hexdigest() + "  geoip.dat\n").encode()
            urls = "https://github.com/v2fly/geoip/releases/download/v1/"
            rows = ["SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS"]
            for name in sorted(DISCOVERY_UPSTREAM):
                if name.startswith("v2fly-"):
                    data = checksum if name.endswith("sha256sum") else dat
                    (root / name).write_bytes(data)
                    rows.append(f"ROLLING {name}\t{name}\t{urls + name.removeprefix('v2fly-')}\t"
                                f"{hashlib.sha256(data).hexdigest()}\t{len(data)}\tdownloaded")
                else:
                    rows.append(f"ROLLING {name}\t{name}\thttps://example.test/metadata\t-\t0\tdiscovery-unavailable")
            provenance.write_text("\n".join(rows) + "\n", encoding="utf-8")
            result = discovery_report(root, provenance)
            entry = result["sources"]["v2fly-geoip.dat"]
            self.assertEqual(set(entry["categories"]), {"RU", "BY", "KZ"})
            self.assertEqual(entry["categories"]["RU"]["ipv4"]["addresses"], "256")
            self.assertEqual(entry["bytes"], len(dat))
            (root / "v2fly-geoip.dat").write_bytes(b"x" * len(dat))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                discovery_report(root, provenance)
            (root / "v2fly-geoip.dat").write_bytes(dat)
            (root / "hydra-geoip.dat").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "unavailable"):
                discovery_report(root, provenance)
            (root / "hydra-geoip.dat").unlink()
            (root / "v2fly-geoip.dat.sha256sum").unlink()
            with self.assertRaises(ValueError):
                discovery_report(root, provenance)
