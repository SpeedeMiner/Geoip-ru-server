from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest

import validate_v41_source_health as health


class SourceHealthTests(unittest.TestCase):
    def test_catalog_required_files_are_not_silently_omitted(self):
        path = Path(__file__).resolve().parent.parent / "data/v41-upstream-sources.json"
        catalog = json.loads(path.read_text(encoding="utf-8"))
        names = {name for group in catalog for name in group["files"]}
        diagnostic = {"hxehex-cidrwhitelist.txt", "hxehex-ipwhitelist.txt"}
        self.assertLessEqual(names - diagnostic, health.REQUIRED | health.ADVISORY)

    def write(self, path, *, omit=None, bad=None):
        rows = ["SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"]
        for name in sorted(health.REQUIRED - ({omit} if omit else set())):
            rows.append(f"test\t{name}\thttps://example.test/x\t{'a' * 64}\t1000\t{'unavailable' if name == bad else 'downloaded'}\n")
        path.write_text("".join(rows), encoding="utf-8")

    def test_requires_each_source_and_downloaded_status(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inputs.tsv"
            self.write(path)
            baseline = health.read_provenance(path)
            self.assertEqual(len(baseline), len(health.REQUIRED))
            name = sorted(health.REQUIRED)[0]
            self.write(path, omit=name)
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_provenance(path)
            self.write(path, bad=name)
            with self.assertRaisesRegex(ValueError, "invalid or duplicate"):
                health.read_provenance(path)

    def test_rollback_after_pruned_v42_uses_only_pinned_retired_baselines(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inputs.tsv"
            manifest = Path(folder) / "manifest.json"
            self.write(path)
            retired = health.REQUIRED - health.required_sources("v42")
            all_rows = path.read_text().splitlines(keepends=True)
            rows = [row for row in all_rows if row.split("\t")[1] not in retired]

            def bind(values, contract="v42-normalized-v1"):
                path.write_text("".join(values))
                manifest.write_text(json.dumps({
                    "pipeline_contract": contract,
                    "input_provenance_sha256": sha256(path.read_bytes()).hexdigest(),
                }))

            bind(rows)
            previous = health.read_previous(path, health.REQUIRED, manifest)
            self.assertEqual(set(previous), health.REQUIRED)
            self.assertEqual(previous["hydra-geoip.dat"], 1000)
            self.assertEqual(previous["grimbird-geoip.dat"], 401688)
            candidate = dict(previous)
            candidate["grimbird-geoip.dat"] = 1
            with self.assertRaisesRegex(ValueError, "fell below 50%"):
                health.enforce(health.compare(previous, candidate))
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_provenance(path, health.REQUIRED)
            bind(rows + [row for row in all_rows if row.split("\t")[1] == "grimbird-geoip.dat"])
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind([row for row in rows if row.split("\t")[1] != "hydra-geoip.dat"])
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind(rows, "legacy")
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind(rows)
            path.write_text(path.read_text() + "\\n")
            with self.assertRaisesRegex(ValueError, "does not match"):
                health.read_previous(path, health.REQUIRED, manifest)

    def test_below_half_is_flagged_without_confusing_exact_half(self):
        old = dict.fromkeys(health.REQUIRED, 1000)
        current = dict(old)
        names = sorted(health.REQUIRED)
        current[names[0]] = 499
        current[names[1]] = 500
        rows = {row["file"]: row for row in health.compare(old, current)}
        self.assertTrue(rows[names[0]]["needs_review"])
        self.assertFalse(rows[names[1]]["needs_review"])
        with self.assertRaisesRegex(ValueError, "fell below 50%"):
            health.enforce(list(rows.values()))
        health.enforce(list(rows.values()), report_only=True)

    def test_missing_and_shrunken_advisory_warn_but_never_block(self):
        from contextlib import redirect_stdout
        from io import StringIO
        old = dict.fromkeys(health.REQUIRED | health.ADVISORY, 1000)
        current = dict.fromkeys(health.REQUIRED, 1000)
        current["digne-geoip.dat"] = 499
        current["golukon-geoip.dat"] = 500
        rows = health.compare(old, current)
        output = StringIO()
        with redirect_stdout(output):
            health.enforce(rows)
        self.assertIn("digne-geoip.dat", output.getvalue())
        self.assertIn("kirill-geoip.dat", output.getvalue())
        self.assertNotIn("golukon-geoip.dat", output.getvalue())
        self.assertFalse(any(r["required"] and r["needs_review"] for r in rows))

    def test_v42_reports_only_active_advisory_sources(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from v42_sources import RETIRED

        old = dict.fromkeys(health.REQUIRED | health.ADVISORY, 1000)
        required = health.required_sources("v42")
        advisory = health.advisory_sources("v42")
        current = dict.fromkeys(required, 1000)
        rows = health.compare(old, current, required, advisory=advisory)
        self.assertEqual({r["file"] for r in rows}, required | (health.ADVISORY - RETIRED))
        self.assertFalse(any(r["file"] in RETIRED for r in rows))
        output = StringIO()
        with redirect_stdout(output):
            health.enforce(rows)
        for name in health.ADVISORY & RETIRED:
            self.assertNotIn(name, output.getvalue())

        name = sorted(required)[0]
        current[name] = 499
        with self.assertRaisesRegex(ValueError, "fell below 50%"):
            health.enforce(health.compare(old, current, required, advisory=advisory))

        self.assertEqual(health.advisory_sources("legacy"), health.ADVISORY)
        self.assertEqual(health.advisory_sources(None), health.ADVISORY)


    def test_mandatory_role_precedes_advisory_role(self):
        from unittest.mock import patch

        name = "loyalsoldier-private.dat"
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inputs.tsv"
            self.write(path, bad=name)
            with patch.object(health, "ADVISORY", frozenset({name})):
                with self.assertRaisesRegex(ValueError, "invalid or duplicate"):
                    health.read_provenance(path)
        rows = health.compare({name: 1000}, {name: 499}, frozenset({name}),
                              advisory=frozenset({name}))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["required"])
        with self.assertRaisesRegex(ValueError, "fell below 50%"):
            health.enforce(rows)

    def test_semantic_source_inventory_rejects_empty_garbage_and_same_size_damage(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            origins, rir, telegram = (root / name for name in ("origins", "rir", "telegram"))
            good = "192.0.2.0/24 # AS123\n2001:db8::/48 # AS123\n"
            origins.write_text(good)
            rir.write_text("country\tprefix\tregistry\tstatus\nRU\t192.0.2.0/24\tripencc\tallocated\n"
                           "BY\t198.51.100.0/24\tripencc\tallocated\nKZ\t203.0.113.0/24\tapnic\tallocated\n")
            telegram.write_text("149.154.160.0/20\n2001:67c:4e8::/48\n")

            def parse():
                return health.source_inventory(origins, rir, telegram, {
                    "regional_origin_prefixes": {"selected_origin_input_sha256": sha256(origins.read_bytes()).hexdigest()},
                    "input_sha256": {"regional_rir_inventory": sha256(rir.read_bytes()).hexdigest()},
                    "telegram_official": {"input_sha256": sha256(telegram.read_bytes()).hexdigest()},
                })

            baseline = parse()
            health.enforce_semantics(health.compare_semantics(baseline, parse()))
            origins.write_text(good.replace("192.0.2.0", "193.0.2.0"))
            self.assertEqual(len(origins.read_bytes()), len(good.encode()))
            rows = health.compare_semantics(baseline, parse())
            self.assertTrue(any("EXCESSIVE_LOSS" in row["reasons"] for row in rows))
            with self.assertRaisesRegex(ValueError, "semantic drift"):
                health.enforce_semantics(rows)
            for bad in ("", "# comment only\n", "x" * len(good)):
                origins.write_text(bad)
                with self.assertRaises(ValueError):
                    parse()

    def test_semantic_intervals_detect_family_growth_and_protected_loss(self):
        from ipaddress import ip_network

        def nets(*values):
            return {ip_network(value) for value in values}

        baseline = {"decision": nets("192.0.2.0/24", "2001:db8::/48"),
                    "Telegram": nets("149.154.160.0/20")}
        candidate = {"decision": nets("192.0.0.0/16"),
                     "Telegram": nets("149.154.160.0/21")}
        rows = health.compare_semantics(baseline, candidate)
        by_key = {(row["source"], row["family"]): row for row in rows}
        self.assertIn("ADDRESS_FAMILY_CHANGED", by_key["decision", 6]["reasons"])
        self.assertIn("EXCESSIVE_EXPANSION", by_key["decision", 4]["reasons"])
        self.assertIn("PROTECTED_SEGMENT_LOST", by_key["Telegram", 4]["reasons"])
        with self.assertRaisesRegex(ValueError, "semantic drift"):
            health.enforce_semantics(rows)
        health.enforce_semantics(rows, report_only=True)

    def test_exact_expansion_boundary_and_split_merge_parity(self):
        from ipaddress import ip_network

        old = {"decision": {ip_network("192.0.2.0/24")}}
        new = {"decision": {ip_network("192.0.2.0/25"), ip_network("192.0.2.128/25"),
                            ip_network("192.0.3.0/25")}}
        health.enforce_semantics(health.compare_semantics(old, new))
        new["decision"].add(ip_network("192.0.3.128/32"))
        with self.assertRaisesRegex(ValueError, "semantic drift"):
            health.enforce_semantics(health.compare_semantics(old, new))


    def test_raw_mandatory_private_and_service_semantics(self):
        from ipaddress import ip_network
        from build_v41_overlay import encode_geoip

        with TemporaryDirectory() as folder:
            root = Path(folder)
            private = root / "loyalsoldier-private.dat"
            service = root / "w1zardz-ru-ipv4.txt"
            provenance = root / "inputs.tsv"
            private.write_bytes(encode_geoip({"PRIVATE": {
                ip_network("10.0.0.0/8"), ip_network("fc00::/7")}}))
            service.write_text("192.0.2.0/24\n")

            def parse():
                header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
                rows = [f"test\t{path.name}\thttps://example.test\t{sha256(path.read_bytes()).hexdigest()}\t"
                        f"{path.stat().st_size}\tdownloaded\n" for path in (private, service)]
                provenance.write_text(header + "".join(rows))
                return health.upstream_inventory(root, provenance)

            previous = parse()
            health.enforce_semantics(health.compare_semantics(previous, parse()))
            private.write_bytes(encode_geoip({"PRIVATE": {
                ip_network("10.0.0.0/9"), ip_network("fc00::/7")}}))
            rows = health.compare_semantics(previous, parse())
            self.assertTrue(any("PROTECTED_SEGMENT_LOST" in row["reasons"] for row in rows))
            service.write_text("2001:db8::/48\n")
            with self.assertRaisesRegex(ValueError, "non-IPv4"):
                parse()
            service.write_text("garbage\n")
            with self.assertRaises(ValueError):
                parse()

    def test_previous_policy_binding_rejects_wrong_generation(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            provenance, policy, release = (root / name for name in ("provenance", "policy", "release"))
            provenance.write_text("previous source provenance")
            policy.write_text(json.dumps({"input_provenance_sha256": sha256(provenance.read_bytes()).hexdigest()}))
            release.write_text(json.dumps({"assets": {"geoip_RU_v41_manifest.json": {
                "bytes": policy.stat().st_size, "sha256": sha256(policy.read_bytes()).hexdigest()}}}))
            self.assertEqual(health.verify_previous_policy(policy, release, provenance),
                             json.loads(policy.read_text()))
            provenance.write_text("different provenance")
            with self.assertRaisesRegex(ValueError, "previous provenance"):
                health.verify_previous_policy(policy, release, provenance)
            policy.write_text("{}")
            with self.assertRaisesRegex(ValueError, "previous policy manifest"):
                health.verify_previous_policy(policy, release, provenance)


class SourceHealthFailureTests(unittest.TestCase):
    def test_failure_report_is_typed_and_does_not_echo_input(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        output = StringIO()
        with patch.object(health, "main", side_effect=health.SourceHealthError(
                "DUPLICATE_RECORD", "W1ZARDZ:IPv4", "raw input must not be logged")):
            with redirect_stdout(output):
                self.assertEqual(health.cli(), 1)
        row = json.loads(output.getvalue())["source_health"]
        self.assertEqual(row["reason_code"], "DUPLICATE_RECORD")
        self.assertEqual(row["semantic_status"], "FAIL")
        self.assertTrue(row["required"])
        self.assertNotIn("raw input", output.getvalue())

    def test_unexpected_parser_error_is_redacted(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        output = StringIO()
        with patch.object(health, "main", side_effect=ValueError("raw input")):
            with redirect_stdout(output):
                self.assertEqual(health.cli(), 1)
        self.assertEqual(json.loads(output.getvalue())["source_health"]["reason_code"],
                         "MANDATORY_SOURCE_INVALID")
        self.assertNotIn("raw input", output.getvalue())

    def test_count_collapse_with_small_interval_loss_and_exact_boundary(self):
        from ipaddress import ip_network

        old = {"decision": {ip_network("192.0.2.0/24")} |
               {ip_network(f"198.51.100.{i}/32") for i in range(10)}}
        boundary = {"decision": {ip_network("192.0.2.0/24")} |
                    {ip_network(f"198.51.100.{i}/32") for i in range(5)}}
        row = health.compare_semantics(old, boundary)[0]
        self.assertNotIn("RECORD_COUNT_COLLAPSE", row["reasons"])
        boundary["decision"].remove(ip_network("198.51.100.4/32"))
        row = health.compare_semantics(old, boundary)[0]
        self.assertIn("RECORD_COUNT_COLLAPSE", row["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics([row])
        old = {"decision": {ip_network(f"192.0.2.{i}/32") for i in range(256)}}
        new = {"decision": {ip_network("192.0.2.0/24")}}
        health.enforce_semantics(health.compare_semantics(old, new))

    def test_w1zardz_duplicate_and_broad_rejected(self):
        from ipaddress import ip_network
        from build_v41_overlay import encode_geoip

        with TemporaryDirectory() as folder:
            root = Path(folder)
            private = root / "loyalsoldier-private.dat"
            service = root / "w1zardz-ru-ipv4.txt"
            provenance = root / "inputs.tsv"
            private.write_bytes(encode_geoip({"PRIVATE": {
                ip_network("10.0.0.0/8"), ip_network("fc00::/7")}}))
            for content, reason in (("192.0.2.0/24\n192.0.2.0/24\n", "DUPLICATE_RECORD"),
                                    ("2.0.0.0/7\n", "OVERBROAD_PREFIX")):
                service.write_text(content)
                provenance.write_text("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n" +
                    "".join(f"test\t{p.name}\thttps://example.test\t{sha256(p.read_bytes()).hexdigest()}\t"
                            f"{p.stat().st_size}\tdownloaded\n" for p in (private, service)))
                with self.assertRaises(health.SourceHealthError) as ctx:
                    health.upstream_inventory(root, provenance)
                self.assertEqual(ctx.exception.code, reason)



class RawMandatoryCorpusTests(unittest.TestCase):
    def test_block_same_size_corruption_af_duplicate_empty_and_broad(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "antifilter-ip.lst"
            good = "192.0.2.1/32\n192.0.2.2/32\n"
            path.write_text(good)
            self.assertEqual(len(health.strict_block_inventory(path)), 2)
            for bad in ("x" * len(good), "# comment\n", "", "2001:db8::/48\n",
                        "2.0.0.0/7\n", "192.0.2.1/32\n192.0.2.1/32\n"):
                path.write_text(bad)
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    health.strict_block_inventory(path)

    def test_dat_categories_empty_broad_and_af(self):
        from ipaddress import ip_network
        from build_v41_overlay import encode_geoip

        with TemporaryDirectory() as folder:
            path = Path(folder) / "loyalsoldier-private.dat"
            good = encode_geoip({"PRIVATE": {ip_network("10.0.0.0/8"), ip_network("fc00::/7")}})
            path.write_bytes(good)
            self.assertEqual(len(health.strict_dat_inventory(path, {"PRIVATE"})), 1)
            for data in (b"x" * len(good), b"", encode_geoip({"PRIVATE": {ip_network("10.0.0.0/8")}})):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    health.strict_dat_inventory(path, {"PRIVATE"})
            path = Path(folder) / "loyalsoldier-ru.dat"
            path.write_bytes(encode_geoip({"RU": {ip_network("2.0.0.0/7")}}))
            with self.assertRaises(ValueError):
                health.strict_dat_inventory(path, {"RU"})

    def test_iana_same_size_bad_flag_and_family_and_protected_loss(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "iana-ipv4-special-registry.csv"
            header = ("Address Block,Name,RFC,Allocation Date,Termination Date,Source,"
                      "Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n")
            rows = ("192.0.2.0/24,A,RFC,2020-01,,False,False,False,False,False\n"
                    "198.51.100.0/24,B,RFC,2020-01,,True,True,True,True,False\n")
            path.write_text(header + rows)
            previous = health.strict_iana_inventory(path, 4)
            path.write_text(header + rows.replace("192.0.2.0", "193.0.2.0"))
            candidate = health.strict_iana_inventory(path, 4)
            result = health.compare_raw_inventories((previous, {}), (candidate, {}))
            self.assertTrue(any("PROTECTED_SEGMENT_LOST" in row["reasons"] for row in result))
            for bad in ("", "#" * len(rows), rows.replace("192.0.2.0/24", "2001:db8::/48"),
                        rows.replace("False,False\n", "XXXXX,False\n"), rows + rows):
                path.write_text(header + bad)
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    health.strict_iana_inventory(path, 4)

    def test_rir_structure_count_af_and_duplicate(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "delegated-arin-extended-latest"
            header = ("2|arin|1|3|20260101|20260101|+0000\n"
                      "arin|*|asn|*|1|summary\narin|*|ipv4|*|1|summary\narin|*|ipv6|*|1|summary\n")
            records = ("arin|US|asn|100|1|20260101|assigned\n"
                       "arin|US|ipv4|192.0.2.0|256|20260101|assigned\n"
                       "arin|US|ipv6|2001:db8::|48|20260101|assigned\n")
            path.write_text(header + records)
            nets, asns = health.strict_rir_inventory(path, "arin")
            self.assertEqual(len(asns), 1)
            self.assertEqual(len(nets[path.name + ":all"]), 2)
            for bad in ("", "x" * len(records), records + records,
                        records.replace("192.0.2.0", "2001:db8::"),
                        records.replace("192.0.2.0|256", "2.0.0.0|33554432")):
                path.write_text(header + bad)
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    health.strict_rir_inventory(path, "arin")

    def test_ipverse_af_duplicate_and_invalid_prefix(self):
        import io
        import tarfile
        from unittest.mock import patch

        with TemporaryDirectory() as folder:
            path = Path(folder) / "as-ip-blocks.tar.gz"
            def write(v4, v6):
                data = json.dumps({"asn": 123, "metadata": {}, "prefixes": {
                    "ipv4": v4, "ipv6": v6}}).encode()
                with tarfile.open(path, "w:gz") as archive:
                    member = tarfile.TarInfo("as/123/aggregated.json")
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))

            write(["192.0.2.0/24"], ["2001:db8::/48"])
            with patch("verify_v41_ipverse_archive.validate_ipverse"):
                nets, assignments = health.strict_ipverse_inventory(path)
                self.assertEqual(len(nets), 2)
                self.assertEqual(len(assignments), 2)
                for v4, v6 in (([], []), (["2001:db8::/48"], ["2001:db8::/48"]),
                               (["192.0.2.0/24"] * 2, ["2001:db8::/48"]),
                               (["garbage"], ["2001:db8::/48"]),
                               (["0.0.0.0/0"], ["2001:db8::/48"])):
                    write(v4, v6)
                    with self.assertRaises(ValueError):
                        health.strict_ipverse_inventory(path)

    def test_pinned_and_broad_change_with_same_source_size(self):
        from ipaddress import ip_network

        name = "geoip_RU_v38_pinned_antifilter-subnet.lst"
        old = {name: {ip_network("192.0.2.0/24")}}
        new = {name: {ip_network("193.0.2.0/24")}}
        rows = health.compare_raw_inventories((old, {}), (new, {}))
        self.assertTrue(any("PINNED_SEGMENT_CHANGED" in row["reasons"] for row in rows))
        self.assertTrue(any("PROTECTED_SEGMENT_LOST" in row["reasons"] for row in rows))
        health.enforce_semantics(health.compare_raw_inventories((old, {}), (old, {})))
        old = {"bgp": {ip_network("2.0.0.0/8")}}
        new = {"bgp": {ip_network("2.0.0.0/7")}}
        self.assertTrue(any("NEW_OVERBROAD_PREFIX" in row["reasons"]
                            for row in health.compare_raw_inventories((old, {}), (new, {}))))



class AntifilterShrinkHotfixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from ipaddress import IPv4Address, ip_network

        base = int(IPv4Address("198.18.0.0"))
        cls.hosts = [ip_network((base + i, 32)) for i in range(37703)]
        cls.previous = set(cls.hosts[:36373])
        cls.candidate = set(cls.hosts[4832:])
        cls.name = "antifilter-ip.lst"

    BASELINE_SHA = "ae995f74a32908019c80632fcb9ade5da88b29574ef2c190ac32c44dbf9753af"
    NEXT_SHA = "0c3b34fb72dbde77e9be012a98433c8f7e30ff6cf928c9cfc0f20ea227399deb"
    DEADLINE = datetime(2026, 12, 15, 18, tzinfo=timezone.utc)

    def compare(self, previous, candidate, name=None, *, old_sha256=BASELINE_SHA, now_utc=DEADLINE):
        name = name or self.name
        rows = health.compare_raw_inventories(({name: previous}, {}), ({name: candidate}, {}),
                                               old_sha256=old_sha256, now_utc=now_utc)
        return rows, next(row for row in rows if row["family"] == 4)

    def assert_blocked(self, rows, row, reason):
        self.assertIn(reason, row["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)

    def test_confirmed_shrink_shape_passes_through_strict_parser(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / self.name
            path.write_text("\n".join(map(str, sorted(self.previous))) + "\n")
            previous = health.strict_block_inventory(path)
            path.write_text("\n".join(map(str, sorted(self.candidate))) + "\n")
            candidate = health.strict_block_inventory(path)
        rows, row = self.compare(previous, candidate)
        self.assertEqual((row["previous_addresses"], row["current_addresses"],
                          row["added"], row["removed"]), ("36373", "32871", "1330", "4832"))
        self.assertEqual((row["previous_records"], row["current_records"]), (36373, 32871))
        self.assertFalse(row["needs_review"])
        self.assertEqual(row["reasons"], [])
        health.enforce_semantics(rows)

    def test_calibrated_loss_boundary_and_truncation_fail_closed(self):
        # Retain additions so the 25% boundary is independent of the volume floor.
        rows, row = self.compare(self.previous, set(self.hosts[9093:]))
        self.assertEqual(row["removed"], "9093")
        self.assertGreaterEqual(int(row["current_addresses"]), 28000)
        health.enforce_semantics(rows)
        rows, row = self.compare(self.previous, set(self.hosts[9094:]))
        self.assertEqual(row["removed"], "9094")
        self.assertGreaterEqual(int(row["current_addresses"]), 28000)
        self.assert_blocked(rows, row, "EXCESSIVE_LOSS")

    def test_volume_floor_boundary(self):
        rows, row = self.compare(self.previous, set(self.hosts[8373:36373]))
        self.assertEqual(row["current_addresses"], "28000")
        health.enforce_semantics(rows)
        rows, row = self.compare(self.previous, set(self.hosts[8374:36373]))
        self.assertEqual(row["current_addresses"], "27999")
        self.assertLessEqual(int(row["removed"]) * 100, 36373 * 25)
        self.assert_blocked(rows, row, "ANTIFILTER_TRANSITION_MINIMUM_COUNT")

    def test_missing_or_different_digest_restores_ten_percent(self):
        for digest in (None, self.NEXT_SHA):
            with self.subTest(digest=digest):
                rows, row = self.compare(self.previous, self.candidate, old_sha256=digest)
                self.assertEqual(row["previous_records"], 36373)
                self.assert_blocked(rows, row, "EXCESSIVE_LOSS")

    def test_utc_deadline_inclusive_and_expired(self):
        for moment in (self.DEADLINE - timedelta(seconds=1), self.DEADLINE):
            with self.subTest(moment=moment):
                rows, _ = self.compare(self.previous, self.candidate, now_utc=moment)
                health.enforce_semantics(rows)
        rows, row = self.compare(self.previous, self.candidate,
                                 now_utc=self.DEADLINE + timedelta(seconds=1))
        self.assert_blocked(rows, row, "EXCESSIVE_LOSS")

    def test_ipv6_is_not_calibrated(self):
        from ipaddress import ip_network

        previous = {ip_network(f"2001:db8::{i:x}/128") for i in range(100)}
        candidate = {ip_network(f"2001:db8::{i:x}/128") for i in range(13, 100)}
        rows = health.compare_semantics({self.name: previous}, {self.name: candidate},
                                        old_sha256=self.BASELINE_SHA, now_utc=self.DEADLINE)
        row = next(row for row in rows if row["family"] == 6)
        self.assert_blocked(rows, row, "EXCESSIVE_LOSS")

    def test_only_confirmed_antifilter_baseline_is_calibrated(self):
        for name in ("antifilter-subnet.lst", "w1zardz-ru-ipv4.txt",
                     "geoip_RU_v38_pinned_antifilter-ip.lst"):
            with self.subTest(name=name):
                rows, row = self.compare(self.previous, self.candidate, name)
                self.assertIn("EXCESSIVE_LOSS", row["reasons"])
                with self.assertRaises(health.SourceHealthError):
                    health.enforce_semantics(rows)
        # Once the rolling release advances, the ordinary 10% guard applies.
        rows, row = self.compare(self.candidate, set(self.hosts[8332:]), old_sha256=self.NEXT_SHA)
        self.assertEqual(row["removed"], "3500")
        self.assertIn("EXCESSIVE_LOSS", row["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)

    def test_antifilter_stays_required_and_invalid_input_is_rejected(self):
        self.assertIn(self.name, health.required_sources("v42"))
        with TemporaryDirectory() as folder:
            path = Path(folder) / self.name
            for bad in ("", "# comment\n", "not-an-ip\n", "2001:db8::/48\n",
                        "0.0.0.0/0\n", "198.18.0.1/32\n198.18.0.1/32\n"):
                with self.subTest(bad=bad):
                    path.write_text(bad)
                    with self.assertRaises(ValueError):
                        health.strict_block_inventory(path)
        byte_rows = health.compare({self.name: 512583}, {self.name: 256291},
                                   required=frozenset({self.name}), advisory=frozenset())
        with self.assertRaises(health.SourceHealthError):
            health.enforce(byte_rows)


class SelectedOriginLabelTests(unittest.TestCase):
    def test_same_size_origin_substitution_and_moas_boundary(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "origins.txt"
            good = "192.0.2.0/24 # AS123\n2001:db8::/48 # AS123\n"
            path.write_text(good)
            old = health.selected_origin_records(path)
            path.write_text(good.replace("AS123", "AS456", 1))
            self.assertEqual(path.stat().st_size, len(good))
            rows = health.compare_selected_origins(old, health.selected_origin_records(path))
            self.assertEqual(rows[0]["reasons"], ["ORIGIN_LABEL_REPLACED"])
            with self.assertRaises(health.SourceHealthError):
                health.enforce_semantics(rows)
            path.write_text(good.replace("AS123", "AS123,AS456", 1))
            rows = health.compare_selected_origins(old, health.selected_origin_records(path))
            self.assertEqual(rows[0]["changed_records"], 1)
            health.enforce_semantics(rows)
            for invalid in ("", "# comment\n", good.replace("AS123", "AS4294967296", 1),
                            good.replace("AS123", "AS123,AS123", 1)):
                path.write_text(invalid)
                with self.assertRaises(health.SourceHealthError):
                    health.selected_origin_records(path)



class RISSourceHealthTests(unittest.TestCase):
    def test_available_comparison_and_unknown_are_distinct(self):
        from ipaddress import ip_network

        def groups(*nets):
            return {"strong": {ip_network(n) for n in nets}, "weak": set(), "broad": set()}

        previous = {4: groups("192.0.2.0/24"), 6: groups("2001:db8::/48")}
        identical = health.compare_ris_inventory(previous, previous)
        health.enforce_semantics(identical)
        unknown = health.compare_ris_inventory(previous, {4: None, 6: previous[6]})
        self.assertEqual(unknown[0]["semantic_status"], "UNKNOWN")
        self.assertFalse(unknown[0]["needs_review"])
        changed = health.compare_ris_inventory(previous, {
            4: groups("193.0.2.0/24"), 6: previous[6]})
        self.assertIn("EXCESSIVE_LOSS", changed[0]["reasons"])
        self.assertIn("EXCESSIVE_EXPANSION", changed[0]["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(changed)

    def test_new_broad_ris_route_and_corrupt_bundle(self):
        from ipaddress import ip_network

        old = {"strong": {ip_network("192.0.2.0/24")}, "weak": set(), "broad": set()}
        new = dict(old, broad={ip_network("2.0.0.0/7")})
        rows = health.compare_ris_inventory({4: old, 6: None}, {4: new, 6: None})
        self.assertIn("NEW_OVERBROAD_RIS_PREFIX", rows[2]["reasons"])
        with TemporaryDirectory() as folder:
            path = Path(folder) / "ris.tar.gz"
            path.write_bytes(b"corrupt archive")
            policy = {"global_infrastructure_guard": {
                "ris_inputs_sha256": "0" * 64, "ris_sources": {}}}
            with self.assertRaises(health.SourceHealthError) as exc:
                health.ris_inventory(path, policy)
            self.assertEqual(exc.exception.code, "RIS_SEMANTIC_INVALID")




class RISBroadHotfixTests(unittest.TestCase):
    BASE4 = "64500\t192.0.2.0/24\t5\n"
    BASE6 = "64500\t2001:db8::/48\t5\n"
    PRIOR = "64501\t2400::/6\t1\n"
    ANOMALY = "24785\t2000::/3\t1\n"

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def bundle(self, name, ipv6, ipv4=BASE4):
        import gzip
        import io
        import tarfile
        from v41_riswhois import MIN_PEERS, URLS, parse_dump

        directory = self.root / name
        directory.mkdir()
        files = {}
        sources = {}
        for family, content in ((4, ipv4), (6, ipv6)):
            sources[str(family)] = {"url": URLS[family], "status": "unknown"}
            if content is None:
                continue
            filename = f"riswhoisdump.IPv{family}.gz"
            raw = gzip.compress(content.encode("ascii"))
            path = directory / filename
            path.write_bytes(raw)
            _, counts = parse_dump(path, family, minimum_rows=1)
            files[filename] = raw
            sources[str(family)].update(status="available", bytes=len(raw),
                                        sha256=sha256(raw).hexdigest(), counts=counts)
        files["riswhois-manifest.json"] = json.dumps({
            "schema": 1, "min_peers_seeing": MIN_PEERS, "sources": sources}).encode()
        archive_path = directory / "ris.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            for filename, raw in files.items():
                member = tarfile.TarInfo(filename)
                member.size = len(raw)
                archive.addfile(member, io.BytesIO(raw))
        return archive_path, {"global_infrastructure_guard": {
            "ris_inputs_sha256": sha256(archive_path.read_bytes()).hexdigest(), "ris_sources": sources}}

    def inventory(self, name, ipv6, ipv4=BASE4):
        path, policy = self.bundle(name, ipv6, ipv4)
        return health.ris_inventory(path, policy, minimum_rows=1)

    REGISTRY_HEADER = "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\n"
    REGISTRY_ROW = "AS13335\tFixture\tDENY_GEOIP_ONLY\thttps://example.test\tFixture\thttps://example.test\n"

    @staticmethod
    def compare(old, new, previous_assignments=frozenset(), candidate_assignments=frozenset(),
                global_guard_asns=frozenset({13335})):
        return health.compare_ris_inventory(old, new, previous_assignments=previous_assignments,
                                            candidate_assignments=candidate_assignments,
                                            global_guard_asns=global_guard_asns)

    @staticmethod
    def broad(rows, family=6):
        return next(row for row in rows if row["source"] == "RIS:broad" and row["family"] == family)

    def run_cli(self, previous, candidate, *, prior_telegram="2001:db8:ffff::/48",
                current_telegram="2001:db8:ffff::/48", previous_assignments=None,
                candidate_assignments=None, registry_path=None):
        """Real CLI, RIS/policy bindings, comparator and enforcement; small other corpora."""
        from contextlib import ExitStack, redirect_stdout
        from io import StringIO
        from ipaddress import ip_network
        import os
        import sys
        from unittest.mock import patch

        args = ["source-health"]
        dat = self.root / "candidate.dat"
        dat.write_bytes(b"fixture DAT")
        args.extend(("--dat", str(dat)))
        policies = []
        for side, (bundle, policy) in (("previous", previous), ("candidate", candidate)):
            provenance = self.root / f"{side}.tsv"
            provenance.write_text("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
            policy = dict(policy, input_provenance_sha256=sha256(provenance.read_bytes()).hexdigest())
            if side == "candidate":
                policy["output_sha256"] = sha256(dat.read_bytes()).hexdigest()
            manifest = self.root / f"{side}.json"
            manifest.write_text(json.dumps(policy))
            policies.append(manifest)
            args.extend((f"--{side}", str(provenance),
                         "--previous-manifest" if side == "previous" else "--manifest", str(manifest),
                         f"--{side}-ris-bundle", str(bundle)))
            for kind in ("upstream-root", "registry-root", "block-root", "ipverse", "origins", "rir", "telegram"):
                root = self.root
                if kind == "block-root":
                    root = self.root / f"{side}-block"
                    root.mkdir(exist_ok=True)
                    (root / "antifilter-ip.lst").write_bytes(
                        b"198.18.0.1\n" if side == "previous" else b"198.18.0.2\n")
                args.extend((f"--{side}-{kind}", str(root)))
        release = self.root / "release.json"
        raw = policies[0].read_bytes()
        release.write_text(json.dumps({"assets": {"geoip_RU_v41_manifest.json": {
            "bytes": len(raw), "sha256": sha256(raw).hexdigest()}}}))
        args.extend(("--previous-release-manifest", str(release)))
        common = {(64500, ip_network("192.0.2.0/24")), (64500, ip_network("2001:db8::/48"))}

        def raw_inventory(assignments):
            pairs = common if assignments is None else common | assignments
            return ({"as-ip-blocks.tar.gz": {net for _, net in pairs}}, {"as-ip-blocks.tar.gz": pairs})

        import v41_global_infrastructure_guard as guard

        if registry_path is None:
            registry_path = self.root / "global-asns.tsv"
            registry_path.write_text(self.REGISTRY_HEADER + self.REGISTRY_ROW, encoding="utf-8")
        actual_ris_inventory = health.ris_inventory
        output = StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"V42_PIPELINE_MODE": "v42"}))
            stack.enter_context(patch.object(sys, "argv", args))
            stack.enter_context(patch.object(guard, "REGISTRY", registry_path))
            for key, value in (("required_sources", frozenset()), ("advisory_sources", frozenset()),
                               ("upstream_inventory", {}), ("selected_origin_records", {}),
                               ("compare_selected_origins", []), ("read_source_sentinels", {})):
                stack.enter_context(patch.object(health, key, return_value=value))
            stack.enter_context(patch.object(health, "source_inventory", side_effect=[
                {"Telegram": {ip_network(prior_telegram)}}, {"Telegram": {ip_network(current_telegram)}}]))
            stack.enter_context(patch.object(health, "full_raw_inventory", side_effect=[
                raw_inventory(previous_assignments), raw_inventory(candidate_assignments)]))
            stack.enter_context(patch.object(health, "ris_inventory",
                                             side_effect=lambda *a: actual_ris_inventory(*a, minimum_rows=1)))
            stack.enter_context(redirect_stdout(output))
            code = health.cli()
        return code, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_cli_hashes_previous_block_bytes(self):
        from unittest.mock import patch

        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6)
        with patch.object(health, "compare_raw_inventories", wraps=health.compare_raw_inventories) as compare:
            code, _ = self.run_cli(old, new)
        self.assertEqual(code, 0)
        self.assertEqual(compare.call_args.kwargs["old_sha256"], sha256(b"198.18.0.1\n").hexdigest())

    def test_safe_new_ipv6_cli_warning(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + self.ANOMALY)
        code, reports = self.run_cli(old, new)
        self.assertEqual(code, 0)
        self.assertEqual(len(reports), 1)
        report = reports[0]
        self.assertFalse(report["needs_review"])
        self.assertEqual(report["semantic_status"], "CHECKED_WITH_WARNINGS")
        row = self.broad(report["semantic_sources"])
        self.assertEqual(row["semantic_status"], "WARNING")
        self.assertEqual(row["reasons"], ["NEW_OVERBROAD_RIS_PREFIX"])
        self.assertEqual(row["warnings"], [{"reason_code": "NEW_OVERBROAD_RIS_PREFIX", "records": 1}])
        self.assertEqual((row["previous_records"], row["current_records"]), (0, 1))
        self.assertEqual((row["added"], row["removed"]), (str(2**125), "0"))

    def test_active_global_origin_blocks_comparator_and_cli(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + "13335\t2000::/3\t4\n")
        rows = self.compare(health.ris_inventory(*old, minimum_rows=1),
                            health.ris_inventory(*new, minimum_rows=1))
        self.assertTrue(self.broad(rows)["needs_review"])
        self.assertEqual(self.broad(rows)["semantic_status"], "FAIL")
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)
        code, reports = self.run_cli(old, new)
        self.assertEqual(code, 1)
        self.assertTrue(reports[0]["needs_review"])
        row = self.broad(reports[0]["semantic_sources"])
        self.assertEqual(row["blocking_reasons"], ["NEW_OVERBROAD_RIS_PREFIX"])
        self.assertEqual(row["warnings"], [])
        self.assertEqual(reports[-1]["source_health"]["reason_code"], "MANDATORY_SEMANTIC_DRIFT")

    def test_missing_or_empty_global_guard_set_blocks(self):
        old = self.inventory("old", self.BASE6)
        new = self.inventory("new", self.BASE6 + self.ANOMALY)
        variants = (health.compare_ris_inventory(old, new, previous_assignments=set(),
                                                candidate_assignments=set()),
                    self.compare(old, new, global_guard_asns=None),
                    self.compare(old, new, global_guard_asns=set()))
        for rows in variants:
            self.assertTrue(self.broad(rows)["needs_review"])
            with self.assertRaises(health.SourceHealthError):
                health.enforce_semantics(rows)

    def test_invalid_global_guard_registry_blocks_cli(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + self.ANOMALY)
        path = self.root / "invalid-global-asns.tsv"
        header, row = self.REGISTRY_HEADER, self.REGISTRY_ROW
        cases = (None, b"", header.encode(), b"bad header\n",
                 (header + row.replace("AS13335", "broken")).encode(),
                 (header + row.replace("AS13335", "AS0")).encode(),
                 (header + row.replace("DENY_GEOIP_ONLY", "SHADOW_ONLY")).encode(),
                 (header + row + row).encode(),
                 (header + row + row.replace("AS13335", "AS24785").replace(
                     "DENY_GEOIP_ONLY", "INVALID")).encode(),
                 (header + row + "AS24785\tFixture\tDENY_GEOIP_ONLY\n").encode(),
                 (header + row).encode() + b"\xff")
        for content in cases:
            with self.subTest(content=content):
                if content is not None:
                    path.write_bytes(content)
                self.assertIsNone(health.load_global_guard_asns(path))
                code, reports = self.run_cli(old, new, registry_path=path)
                self.assertEqual(code, 1)
                self.assertTrue(self.broad(reports[0]["semantic_sources"])["needs_review"])
                self.assertEqual(reports[-1]["source_health"]["reason_code"], "MANDATORY_SEMANTIC_DRIFT")
        self.assertIsNone(health.load_global_guard_asns(None))

    def test_global_guard_loader_excludes_shadow_only(self):
        path = self.root / "registry.tsv"
        path.write_text(self.REGISTRY_HEADER + self.REGISTRY_ROW + self.REGISTRY_ROW.replace(
            "AS13335", "AS24785").replace("DENY_GEOIP_ONLY", "SHADOW_ONLY"), encoding="utf-8")
        self.assertEqual(health.load_global_guard_asns(path), frozenset({13335}))
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + self.ANOMALY)
        code, reports = self.run_cli(old, new, registry_path=path)
        self.assertEqual(code, 0)
        self.assertEqual(reports[0]["semantic_status"], "CHECKED_WITH_WARNINGS")
        self.assertEqual(self.broad(reports[0]["semantic_sources"])["semantic_status"], "WARNING")

    def test_exact_prefixlen_12_is_not_broad(self):
        from ipaddress import ip_network

        inventory = self.inventory("boundary", self.BASE6 + "64501\t2000::/12\t5\n")
        self.assertIn(ip_network("2000::/12"), inventory[6]["strong"])
        self.assertNotIn(ip_network("2000::/12"), inventory[6]["broad"])

    def test_prefixlen_11_is_broad(self):
        from ipaddress import ip_network

        old = self.inventory("old", self.BASE6)
        new = self.inventory("new", self.BASE6 + "64501\t2000::/11\t4\n")
        self.assertIn(ip_network("2000::/11"), new[6]["broad"])
        self.assertEqual(self.broad(self.compare(old, new))["semantic_status"], "WARNING")

    def test_disappearance_and_replacement(self):
        old = self.inventory("old", self.BASE6 + self.PRIOR)
        empty = self.inventory("empty", self.BASE6)
        replaced = self.inventory("replace", self.BASE6 + self.ANOMALY)
        for new, expected in ((empty, {"REMOVED_OVERBROAD_RIS_PREFIX"}),
                              (replaced, {"NEW_OVERBROAD_RIS_PREFIX", "REMOVED_OVERBROAD_RIS_PREFIX"})):
            rows = self.compare(old, new)
            row = self.broad(rows)
            self.assertEqual(set(row["reasons"]), expected)
            self.assertEqual(row["semantic_status"], "WARNING")
            health.enforce_semantics(rows)
        self.assertEqual(self.broad(self.compare(old, empty))["removed"], str(2**122))
        self.assertEqual(self.broad(self.compare(old, replaced))["added"], str(2**125 - 2**122))

    def test_repeat_and_existing_origin_or_visibility_change(self):
        old = self.inventory("old", self.BASE6 + self.ANOMALY)
        repeated = self.inventory("repeat", self.BASE6 + self.ANOMALY)
        row = self.broad(self.compare(old, repeated))
        self.assertEqual(row["semantic_status"], "CHECKED")
        self.assertEqual(row["warnings"], [])
        for i, extra in enumerate(("24786\t2000::/3\t1\n", "24785\t2000::/3\t2\n")):
            with self.subTest(extra=extra):
                new = self.inventory(f"changed-{i}", self.BASE6 + extra)
                rows = self.compare(old, new)
                self.assertIn("RIS_BROAD_ORIGIN_EVIDENCE_CHANGED", self.broad(rows)["blocking_reasons"])
                with self.assertRaises(health.SourceHealthError):
                    health.enforce_semantics(rows)

    def test_multiple_broad_prefixes_and_exact_union_delta(self):
        old = self.inventory("old", self.BASE6)
        new = self.inventory("new", self.BASE6 + self.PRIOR + self.ANOMALY)
        row = self.broad(self.compare(old, new))
        self.assertEqual(row["current_records"], 2)
        self.assertEqual(row["added"], str(2**125))
        self.assertEqual(row["warnings"][0]["records"], 2)
        mixed = self.inventory("mixed", self.BASE6 + self.ANOMALY + "64501\t2400::/6\t5\n")
        row = self.broad(self.compare(old, mixed))
        self.assertTrue(row["needs_review"])
        self.assertEqual(row["warnings"][0]["records"], 1)
        self.assertIn("NEW_OVERBROAD_RIS_PREFIX", row["blocking_reasons"])

    def test_visibility_ambiguous_origins_and_exact_ipverse_collision(self):
        from ipaddress import ip_network

        old = self.inventory("old", self.BASE6)
        for i, extra in enumerate(("24785\t2000::/3\t5\n", "24785\t2000::/3\t0\n",
                                   "{24785,24786}\t2000::/3\t1\n",
                                   self.ANOMALY + "24786\t2000::/3\t1\n",
                                   self.ANOMALY + "24785\t2000::/3\t5\n")):
            with self.subTest(extra=extra):
                new = self.inventory(f"unsafe-{i}", self.BASE6 + extra)
                rows = self.compare(old, new)
                self.assertTrue(self.broad(rows)["needs_review"])
                with self.assertRaises(health.SourceHealthError):
                    health.enforce_semantics(rows)
        new = self.inventory("weak", self.BASE6 + self.ANOMALY + "24785\t2000::/3\t4\n")
        self.assertFalse(self.broad(self.compare(old, new))["needs_review"])
        collision = {(24785, ip_network("2000::/3"))}
        for before, after in ((collision, set()), (set(), collision), (None, set()), (set(), None)):
            self.assertTrue(self.broad(self.compare(old, new, before, after))["needs_review"])
        self.assertTrue(self.broad(health.compare_ris_inventory(old, new))["needs_review"])
        missing = dict(new[6])
        missing.pop("broad_origins")
        self.assertTrue(self.broad(self.compare(old, new | {6: missing}))["needs_review"])
        self.assertTrue(self.broad(self.compare(new, old, collision, set()))["needs_review"])

    def test_admissible_expansion_still_blocks(self):
        old = self.inventory("old", self.BASE6)
        new = self.inventory("new", self.BASE6 + "64500\t2001:db8:1::/48\t5\n")
        rows = self.compare(old, new)
        self.assertIn("EXCESSIVE_EXPANSION", next(r for r in rows
                      if r["source"] == "RIS:strong" and r["family"] == 6)["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)

    def test_admissible_loss_still_blocks(self):
        old = self.inventory("old", self.BASE6 + "64500\t2001:db8:1::/48\t5\n")
        new = self.inventory("new", self.BASE6)
        rows = self.compare(old, new)
        self.assertIn("EXCESSIVE_LOSS", next(r for r in rows
                      if r["source"] == "RIS:strong" and r["family"] == 6)["reasons"])
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)

    def test_protected_segment_still_blocks_cli(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6)
        code, reports = self.run_cli(old, new, current_telegram="2001:db8:fffe::/48")
        self.assertEqual(code, 1)
        self.assertTrue(any("PROTECTED_SEGMENT_LOST" in row["reasons"]
                            for row in reports[0]["semantic_sources"]))
        self.assertEqual(reports[-1]["source_health"]["reason_code"], "MANDATORY_SEMANTIC_DRIFT")

    def test_corrupt_bundle_and_binding_fail_closed(self):
        old = self.bundle("old", self.BASE6)
        path, policy = self.bundle("new", self.BASE6 + self.ANOMALY)
        path.write_bytes(b"corrupt archive")
        code, reports = self.run_cli(old, (path, policy))
        self.assertEqual(code, 1)
        self.assertEqual(reports[-1]["source_health"]["reason_code"], "RIS_SEMANTIC_INVALID")
        policy["global_infrastructure_guard"]["ris_inputs_sha256"] = sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(health.SourceHealthError):
            health.ris_inventory(path, policy, minimum_rows=1)

    def test_unknown_is_not_route_absence(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("unknown", None)
        code, reports = self.run_cli(old, new)
        self.assertEqual(code, 0)
        self.assertEqual(reports[0]["semantic_status"], "CHECKED_WITH_UNKNOWN")
        row = next(r for r in reports[0]["semantic_sources"] if r["source"] == "RIS")
        self.assertEqual(row["reasons"], ["RIS_EVIDENCE_UNAVAILABLE"])
        self.assertFalse(row["needs_review"])
        mixed = self.bundle("mixed", self.BASE6 + self.ANOMALY, None)
        code, reports = self.run_cli(old, mixed)
        self.assertEqual(code, 0)
        self.assertEqual(reports[0]["semantic_status"], "CHECKED_WITH_WARNINGS_AND_UNKNOWN")

    def test_warning_plus_blocking_error_cli(self):
        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + self.ANOMALY + "64500\t2001:db8:1::/48\t5\n")
        code, reports = self.run_cli(old, new)
        self.assertEqual(code, 1)
        self.assertTrue(reports[0]["needs_review"])
        self.assertEqual(reports[0]["semantic_status"], "FAIL")
        self.assertEqual(self.broad(reports[0]["semantic_sources"])["semantic_status"], "WARNING")
        self.assertEqual(reports[-1]["source_health"]["reason_code"], "MANDATORY_SEMANTIC_DRIFT")

    def test_ipv4_broad_behavior_unchanged(self):
        old = self.inventory("old", self.BASE6)
        new = self.inventory("new", self.BASE6, self.BASE4 + "64501\t2.0.0.0/7\t1\n")
        row = self.broad(self.compare(old, new), 4)
        self.assertTrue(row["needs_review"])
        self.assertEqual(row["semantic_status"], "FAIL")
        self.assertFalse(self.broad(self.compare(new, old), 4)["needs_review"])

    def test_policy_replay_fixture_exact_intervals(self):
        from ipaddress import ip_network
        from unittest.mock import patch
        import build_v41_overlay as b
        import v41_ipv6_evidence as evidence
        from v41_global_infrastructure_guard import mask_from_evidence
        from v41_global_infrastructure_shadow import _finalize_origin_evidence
        from v41_riswhois import parse_dump

        self.bundle("old", self.BASE6 + self.PRIOR)
        self.bundle("new", self.BASE6 + self.PRIOR + self.ANOMALY)
        final = {ip_network("2001:db8::/48"), ip_network("2001:db8:1::/48")}
        independent = {ip_network("2001:db8:1::/48")}
        providers = {"provider": {ip_network("2001:db8::/32")}}
        final_intervals = {v: b.intervals(final, v) for v in (4, 6)}
        results = []
        for name in ("old", "new"):
            path = self.root / name / "riswhoisdump.IPv6.gz"
            routes, _ = parse_dump(path, 6, minimum_rows=1)
            with patch.object(evidence, "parse_dump", side_effect=lambda p, f: parse_dump(p, f, minimum_rows=1)):
                indexes, ignored = evidence.ris_indexes(path)
            _, _, ambiguity, _, _ = _finalize_origin_evidence(
                {64500: "provider"}, final_intervals, providers, {}, {4: [], 6: []}, {6: routes}, {})
            mask = mask_from_evidence(final, {}, independent, b.union_networks(*providers.values()),
                                      ambiguity, authoritative_core=True)
            results.append((indexes, ignored, tuple(b.subtract(final_intervals[v], b.intervals(mask, v))
                                                     for v in (4, 6))))
        self.assertEqual(results[0][0], results[1][0])
        self.assertEqual((results[0][1], results[1][1]), (1, 2))
        self.assertEqual(results[0][2], results[1][2])
        self.assertEqual(results[1][2][1], b.intervals(independent, 6))

    def test_production_regression_shape_48782430079(self):
        old = self.bundle("old", self.BASE6 + self.PRIOR)
        new = self.bundle("new", self.BASE6 + self.PRIOR + self.ANOMALY)
        code, reports = self.run_cli(old, new)
        self.assertEqual(code, 0)
        report = reports[0]
        self.assertFalse(report["needs_review"])
        row = self.broad(report["semantic_sources"])
        self.assertEqual((row["previous_records"], row["current_records"]), (1, 2))
        self.assertEqual(row["added"], "37218383881977644441306597687849648128")
        self.assertEqual(row["removed"], "0")
        self.assertEqual(row["semantic_status"], "WARNING")
        self.assertTrue(all(r["semantic_status"] == "CHECKED" for r in report["semantic_sources"]
                            if r["source"] in ("RIS:strong", "RIS:weak")))

    def test_exact_ipverse_collision_reaches_cli(self):
        from ipaddress import ip_network

        old = self.bundle("old", self.BASE6)
        new = self.bundle("new", self.BASE6 + self.ANOMALY)
        collision = {(24785, ip_network("2000::/3"))}
        code, reports = self.run_cli(old, new, previous_assignments=collision,
                                     candidate_assignments=collision)
        self.assertEqual(code, 1)
        row = self.broad(reports[0]["semantic_sources"])
        self.assertTrue(row["needs_review"])
        self.assertIn("NEW_OVERBROAD_RIS_PREFIX", row["blocking_reasons"])
        self.assertEqual(row["warnings"], [])


class SourceSentinelTests(unittest.TestCase):
    def test_subthreshold_loss_of_role_matched_control_blocks(self):
        from ipaddress import ip_address, ip_network

        name = "w1zardz-ru-ipv4.txt"
        old = {name: {ip_network("192.0.2.0/24"), ip_network("198.51.100.7/32")}}
        new = {name: {ip_network("192.0.2.0/24"), ip_network("198.51.100.8/32")}}
        health.enforce_semantics(health.compare_semantics(old, new))
        controls = {ip_address("198.51.100.7"): "DIRECT", ip_address("192.0.2.3"): "PROXY",
                    ip_address("203.0.113.1"): "DIRECT"}
        rows = health.compare_sentinels(old, new, controls)
        self.assertEqual(rows[0]["previous_controls"], 1)
        self.assertEqual(rows[0]["lost_controls"], 1)
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)
        health.enforce_semantics(health.compare_sentinels(old, old, controls))

    def test_controls_are_policy_bound_and_do_not_imply_unobserved_coverage(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "fixtures.tsv"
            text = "address\texpected\n192.0.2.1\tDIRECT\n198.51.100.1\tPROXY\n10.0.0.1\tPRIVATE\n"
            path.write_text(text)
            policy = {"input_sha256": {"routing_fixtures": sha256(path.read_bytes()).hexdigest()}}
            self.assertEqual(len(health.read_source_sentinels(path, policy)), 3)
            path.write_text(text.replace("192.0.2.1", "193.0.2.1"))
            with self.assertRaises(health.SourceHealthError):
                health.read_source_sentinels(path, policy)
