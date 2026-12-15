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
            origins.write_bytes(good.replace("192.0.2.0", "193.0.2.0").encode())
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



class SelectedOriginLabelTests(unittest.TestCase):
    def test_same_size_origin_substitution_and_moas_boundary(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "origins.txt"
            good = "192.0.2.0/24 # AS123\n2001:db8::/48 # AS123\n"
            path.write_text(good)
            old = health.selected_origin_records(path)
            path.write_bytes(good.replace("AS123", "AS456", 1).encode())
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

        args = ["source-health", "--predecessor-release-sha", "a"*40, "--previous-tag", "v41.2", "--candidate-tag", "v41.3"]
        dat = self.root / "candidate.dat"
        dat.write_bytes(b"fixture DAT")
        args.extend(("--dat", str(dat)))
        policies = []
        for side, (bundle, policy) in (("previous", previous), ("candidate", candidate)):
            provenance = self.root / f"{side}.tsv"
            provenance.write_text("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
            policy = dict(policy, input_provenance_sha256=sha256(provenance.read_bytes()).hexdigest())
            if side == "candidate":
                policy.update(pipeline_contract="v42-normalized-v1", source_profile="v42-authoritative-core",
                              normalized_manifest_sha256="a"*64, pre_overlay_sha256="b"*64, input_sha256={})
                policy["output_sha256"] = sha256(dat.read_bytes()).hexdigest()
            manifest = self.root / f"{side}.json"
            manifest.write_text(json.dumps(policy))
            policies.append(manifest)
            args.extend((f"--{side}", str(provenance),
                         "--previous-manifest" if side == "previous" else "--manifest", str(manifest),
                         f"--{side}-ris-bundle", str(bundle)))
            for kind in ("upstream-root", "registry-root", "block-root", "ipverse", "origins", "rir", "telegram"):
                args.extend((f"--{side}-{kind}", str(self.root)))
        release = self.root / "release.json"
        raw = policies[0].read_bytes()
        release.write_text(json.dumps({"assets": {"geoip_RU_v41_manifest.json": {
            "bytes": len(raw), "sha256": sha256(raw).hexdigest()}}}))
        args.extend(("--previous-release-manifest", str(release)))
        common = {(64500, ip_network("192.0.2.0/24")), (64500, ip_network("2001:db8::/48"))}

        def raw_inventory(assignments):
            pairs = common if assignments is None else common | assignments
            return ({health.IP: {ip_network("192.0.2.1")}, "as-ip-blocks.tar.gz": {net for _, net in pairs}}, {"as-ip-blocks.tar.gz": pairs})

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
                               ("verify_profile_files", None), ("block_digests", dict.fromkeys(health.RAW_BLOCK, "a"*64)),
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


class RoleContract(unittest.TestCase):
    def setUp(self):
        from ipaddress import ip_network
        self.ip = "antifilter-ip.lst"
        self.subnet = "antifilter-subnet.lst"
        self.before = [ip_network(0xc0000000 + i) for i in range(1000)]
        self.after = [ip_network(0xc0010000 + i) for i in range(1000)]
        self.policy = dict(pipeline_contract="v42-normalized-v1", source_profile="v42-authoritative-core",
                           normalized_manifest_sha256="a"*64, pre_overlay_sha256="b"*64, input_sha256={})
        self.legacy = dict(base_v37_sha256="a"*64, input_sha256={"base_v37_geoip": "a"*64})

    def loss(self, name, count):
        return health.compare_semantics({name: set(self.before)},
                                        {name: set(self.before[count:] + self.after[:count])})

    def test_t01_t03_t13_t14_t32(self):
        from ipaddress import ip_network
        for removed in (99, 100, 101):
            row = self.loss(self.subnet, removed)[0]
            self.assertEqual(row["needs_review"], removed > 100)
            self.assertEqual(row["current_addresses"], "1000")
        self.assertIn("PROTECTED_SEGMENT_LOST", self.loss("Telegram", 1)[0]["reasons"])
        network = ip_network("192.0.2.0/24")
        self.assertFalse(any(r["needs_review"] for r in health.compare_semantics(
            {self.subnet: {network}}, {self.subnet: set(network.subnets())})))

    def test_t04_t05_t16_t18_t31(self):
        rows = self.loss(self.ip, 133)
        report = health.health_report("v42", rows, "a"*40, "b"*64, "c"*64, "v41.2", "v41.3")
        self.assertTrue(report["publication_allowed"])
        self.assertEqual(report["advisory_status"], "DEGRADED")
        reason, = report["degraded_sources"]
        self.assertEqual(reason["removed_percent"], 13.3)
        self.assertFalse(reason["negative_evidence_allowed"])
        self.assertEqual(reason["status"], "ADVISORY_SEMANTIC_DRIFT")
        self.assertEqual(report["advisory_baselines"][self.ip]["last_healthy_snapshot"], "v41.2")
        for extra in (self.loss(self.subnet, 101), self.loss("Telegram", 1)):
            self.assertFalse(health.health_report("v42", rows + extra, "a"*40, "b"*64,
                                                 "c"*64, "v41.2", "v41.3")["publication_allowed"])
        for cause in ("RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "NEW_OVERBROAD_PREFIX"):
            mixed = dict(rows[0], reasons=["EXCESSIVE_LOSS", cause])
            self.assertFalse(health.health_report("v42", [mixed], "a"*40, "b"*64,
                                                 "c"*64, "v41.2", "v41.3")["publication_allowed"])
        healthy = health.health_report("v42", self.loss(self.ip, 0), "a"*40, "b"*64,
                                       "c"*64, "v41.2", "v41.3")
        self.assertEqual(healthy["advisory_baselines"][self.ip]["last_healthy_sha256"], "c"*64)
        with self.assertRaises(ValueError):
            health.source_policy("mystery", "v42")

    def test_t06_t12(self):
        with TemporaryDirectory() as d:
            path = Path(d) / self.ip
            for content in ("", "<html>broken", "0.0.0.0/0", "2001:db8::1", "192.0.2.1", "1.1.1.1\n1.1.1.1"):
                path.write_text(content)
                with self.subTest(content=content), self.assertRaises(ValueError):
                    health.host_inventory(path)
            path.write_text("\n".join(map(str, self.before)))
            self.assertEqual(len(health.host_inventory(path)), 1000)
            with self.assertRaises(ValueError):
                health.check_pins({"geoip_RU_v38_pinned_antifilter-ip.lst": "a"*64},
                                  {"geoip_RU_v38_pinned_antifilter-ip.lst": "b"*64})

    def test_t09_same_size_wrong_digest(self):
        with TemporaryDirectory() as d:
            path = Path(d) / self.ip
            path.write_bytes(b"192.0.2.1\n")
            provenance = Path(d) / "input.tsv"
            provenance.write_text("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
                                  f"fixture\t{self.ip}\thttps://example.org\t{sha256(path.read_bytes()).hexdigest()}"
                                  f"\t{path.stat().st_size}\tdownloaded\n")
            health.bound_inputs(provenance, {self.ip: path})
            path.write_bytes(b"192.0.2.2\n")
            with self.assertRaises(health.SourceHealthError) as caught:
                health.bound_inputs(provenance, {self.ip: path})
            self.assertEqual(caught.exception.code, "INPUT_BINDING_MISMATCH")

    def test_t15_resolver_rotation_cannot_admit_or_retain(self):
        from datetime import date
        from ipaddress import ip_network
        from v42_legacy_compat import reconstruct
        from v42_shared_infra import partition
        from v42_hold import evaluate
        from build_v41_overlay import retention_admission
        trusted, private = ip_network("192.0.0.0/22"), ip_network("192.0.0.0/26")
        with TemporaryDirectory() as d:
            selected = Path(d) / "selected"
            selected.write_text("192.0.2.0/24 # AS64500\n192.0.3.0/24 # AS64501\n")
            policy = {64501: {"class": "SHARED_INFRA", "note": ""}}
            hold = Path(d) / "hold"
            hold.write_text('{"schema": 1, "entries": {"192.0.2.0/24": {}}}')

            def run(hosts):
                admitted = partition(selected, policy, {64500}, set())["admitted"]
                self.assertEqual(admitted, {ip_network("192.0.2.0/24")})
                stages = reconstruct({"trusted": {trusted}, "grimbird": set(), "davoyan": set()},
                                     {private}, admitted, set(), hosts, single_pass=True)
                retained = retention_admission(hosts, reduced=True)
                held, report = evaluate(retained, policy_path=hold, review_date=date(2026, 12, 12))
                self.assertFalse(retained or held)
                return stages["P01"], stages["P06"], admitted, report

            self.assertEqual(run(set(self.before)), run(set(self.after)))

    def test_t18_unknown_role_and_forged_profile(self):
        from unittest.mock import patch
        import os
        with TemporaryDirectory() as d, patch.dict(os.environ, {"NORMALIZED_DIR": "normalized"}):
            root = Path(d)
            (root / "normalized").mkdir()
            (root / "normalized/manifest.json").write_text("{}")
            with patch("v42_legacy_compat.load_inputs", return_value=({"PRIVATE": set(), "RU": set()}, None, None, None)):
                with self.assertRaises(ValueError):
                    health.verify_profile_files(self.policy, "v42", root)
        with self.assertRaises(ValueError):
            health.health_report("v42", self.loss("future-source", 133), "a"*40, "b"*64, "c"*64, "v41.2", "v41.3")
        self.assertNotIn("antifilter-ipresolve.lst", health.health_report(
            "v42", [], "a"*40, "b"*64, "c"*64, "v41.2", "v41.3")["source_policies"])

    def test_t16_repeat_recovery_and_archive_integrity(self):
        import io
        import tarfile

        original = self.before + self.after[:200]
        raw = "\n".join(map(str, original)).encode()
        digest = sha256(raw).hexdigest()
        rows = health.compare_semantics({self.ip: set(original)}, {self.ip: set(self.before)})
        first = health.health_report("v42", rows, "a"*40, digest, "b"*64, "v41.2", "v41.3")
        policy = {"source_health": first, "predecessor_release_sha": "a"*40}
        with TemporaryDirectory() as d:
            archive = Path(d) / "healthy.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                member = tarfile.TarInfo(self.ip)
                member.size = len(raw)
                bundle.addfile(member, io.BytesIO(raw))
            for current, expected in ((self.before, "DEGRADED"), (original, "PASS")):
                compared = []
                prior, tag = health.baseline(policy, "b"*64, "v41.3", archive, compared, set(current))
                report = health.health_report("v42", compared, "c"*40, prior, "d"*64, tag, "v41.4")
                self.assertEqual(report["advisory_status"], expected)
                self.assertEqual(report["advisory_baselines"][self.ip]["last_healthy_snapshot"],
                                 "v41.4" if expected == "PASS" else "v41.2")
            churn = health.compare_semantics({self.ip: set(self.before + self.after[200:400])}, {self.ip: set(original)})
            self.assertTrue(churn[0]["needs_review"])
            health.baseline(policy, "b"*64, "v41.3", archive, churn, set(original))
            self.assertFalse(churn[0]["needs_review"])
            rotated = health.compare_semantics({self.ip: set(self.after)}, {self.ip: set(original)})
            health.baseline(policy, "b"*64, "v41.3", archive, rotated, set(original))
            self.assertFalse(health.health_report("v42", rotated, "c"*40, digest,
                                                  digest, "v41.2", "v41.4")["publication_allowed"])
            with self.assertRaises(ValueError):
                health.baseline(policy, "b"*64, "v41.3", None, [], set(self.before))
            first["advisory_baselines"][self.ip]["last_healthy_sha256"] = "0"*64
            with self.assertRaises(ValueError):
                health.baseline(policy, "b"*64, "v41.3", archive, [], set(self.before))

    def test_t19_t21(self):
        health.require_profile(self.policy, "v42")
        health.require_profile(self.legacy, "legacy")
        for policy, mode in ((self.legacy, "v42"), (self.policy, "legacy"), ({}, "v42"),
                             (dict(self.policy, reduced=False), "v42"), (self.policy, None)):
            with self.assertRaises(ValueError):
                health.require_profile(policy, mode)
        self.assertFalse(health.health_report("legacy", self.loss(self.ip, 133), "a"*40,
                                             "b"*64, "c"*64, "v41.2", "v41.3")["publication_allowed"])


class ReviewedSemanticDriftRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.ref = "74bfadfb7e992fbc47f61c2e25e56652c3a2fa79"
        self.prov = "1" * 64
        self.cand = "2" * 64
        self.healthy = "3" * 64
        self.observed = "4" * 64
        self.origin_v4 = {
            "source": "selected-origin-labels",
            "family": 4,
            "common_records": 21595,
            "changed_records": 9,
            "replaced_records": 2,
            "reasons": ["ORIGIN_LABEL_REPLACED"],
            "needs_review": True,
        }
        self.origin_v6 = {
            "source": "selected-origin-labels",
            "family": 6,
            "common_records": 2166,
            "changed_records": 1,
            "replaced_records": 1,
            "reasons": ["ORIGIN_LABEL_REPLACED"],
            "needs_review": True,
        }
        self.lacnic = {
            "source": "delegated-lacnic-latest:available",
            "family": 4,
            "previous_addresses": "2816",
            "current_addresses": "5888",
            "added": "4096",
            "removed": "1024",
            "previous_records": 5,
            "current_records": 5,
            "reasons": ["EXCESSIVE_EXPANSION", "EXCESSIVE_LOSS"],
            "needs_review": True,
        }
        self.antifilter_degraded = {
            "source": "antifilter-ip.lst",
            "family": 4,
            "previous_addresses": "36373",
            "current_addresses": "35680",
            "added": "11038",
            "removed": "11731",
            "previous_records": 36373,
            "current_records": 35680,
            "reasons": ["EXCESSIVE_LOSS"],
            "needs_review": True,
        }
        self.blocking = [self.origin_v4, self.origin_v6, self.lacnic]

    def test_blocks_without_confirmation_and_recovers_with_exact_digest(self):
        rows = [*self.blocking, self.antifilter_degraded]
        blocked = health.health_report(
            "v42", rows, self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
        )
        self.assertFalse(blocked["publication_allowed"])
        self.assertEqual(blocked["integrity_status"], "PASS")
        self.assertEqual(blocked["routing_critical_status"], "FAIL")
        self.assertNotIn("reviewed_recovery", blocked)

        digest, rows_digest = health.semantic_review_digest(self.ref, self.blocking)
        recovered = health.health_report(
            "v42", rows, self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertTrue(recovered["publication_allowed"])
        self.assertEqual(recovered["integrity_status"], "PASS")
        self.assertEqual(recovered["routing_critical_status"], "REVIEWED_RECOVERY")
        self.assertEqual(recovered["advisory_status"], "DEGRADED")
        self.assertEqual(recovered["advisory_baselines"][health.IP]["last_healthy_snapshot"], "v41.2")
        self.assertEqual(recovered["reviewed_recovery"], {
            "status": "REVIEWED_SEMANTIC_DRIFT",
            "review_digest": digest,
            "predecessor_release_sha": self.ref,
            "input_provenance_sha256": self.prov,
            "candidate_sha256": self.cand,
            "blocking_rows_digest": rows_digest,
            "blocking_sources": ["delegated-lacnic-latest:available", "selected-origin-labels"],
            "blocking_row_count": 3,
        })
        # Diagnostic blocking rows remain untouched in place.
        self.assertTrue(all(r["needs_review"] for r in self.blocking))
        # Check binding verifies exact recovery report and rejects tampered report.
        policy = {"predecessor_release_sha": self.ref, "source_health": recovered}
        health.check_binding(policy, recovered)
        tampered = dict(recovered, routing_critical_status="PASS")
        with self.assertRaises(health.SourceHealthError):
            health.check_binding({"predecessor_release_sha": self.ref, "source_health": tampered}, recovered)

    def test_preserves_digest_on_unrelated_input_change_and_invalidates_on_deviation_or_predecessor_change(self):
        row = {
            "source": "routing-outcome:RU", "family": 4,
            "previous_addresses": "1000", "current_addresses": "1256",
            "added": "256", "removed": "0", "unconfirmed_added": "256",
            "affected_intervals_digest": "a" * 64,
            "reasons": ["UNCONFIRMED_DIRECT_EXPANSION"], "needs_review": True,
        }
        digest, _ = health.semantic_review_digest(self.ref, [row])
        # Unrelated live input SHA-256 / candidate SHA-256 changes preserve semantic review digest,
        # while reviewed_recovery still cryptographically binds the exact new candidate & provenance.
        unrelated_change = health.health_report(
            "v42", [row, self.antifilter_degraded], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha="9" * 64, candidate_sha="8" * 64,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertTrue(unrelated_change["publication_allowed"])
        self.assertEqual(unrelated_change["reviewed_recovery"]["input_provenance_sha256"], "9" * 64)
        self.assertEqual(unrelated_change["reviewed_recovery"]["candidate_sha256"], "8" * 64)

        # Wrong 64-hex digest fails closed.
        bad = health.health_report(
            "v42", [row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha="f" * 64,
        )
        self.assertFalse(bad["publication_allowed"])
        # Malformed digest raises fail-closed.
        with self.assertRaises(health.SourceHealthError):
            health.health_report(
                "v42", [row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
                provenance_sha=self.prov, candidate_sha=self.cand,
                reviewed_semantic_drift_sha="not-a-sha256",
            )
        # Changed predecessor SHA invalidates digest.
        changed_ref = health.health_report(
            "v42", [row], "b" * 40, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertFalse(changed_ref["publication_allowed"])
        # Changed affected intervals (same size, different interval digest) invalidates digest.
        different_intervals = dict(row, affected_intervals_digest="b" * 64)
        changed_iv = health.health_report(
            "v42", [different_intervals], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertFalse(changed_iv["publication_allowed"])
        # Additional unconfirmed blocking row invalidates digest.
        extra_row = {
            "source": "RIR:RU", "family": 4, "previous_addresses": "1000", "current_addresses": "800",
            "added": "0", "removed": "200", "previous_records": 10, "current_records": 8,
            "affected_intervals_digest": "c" * 64,
            "reasons": ["EXCESSIVE_LOSS"], "needs_review": True,
        }
        with_extra = health.health_report(
            "v42", [row, extra_row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertFalse(with_extra["publication_allowed"])

    def test_never_recovers_integrity_or_protected_failures(self):
        digest, _ = health.semantic_review_digest(self.ref, self.blocking)
        # Mandatory integrity=False (e.g. size loss / missing source).
        bad_integrity = health.health_report(
            "v42", self.blocking, self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            integrity=False, provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        self.assertFalse(bad_integrity["publication_allowed"])
        self.assertEqual(bad_integrity["integrity_status"], "FAIL")

        for reason in ("RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "NEW_OVERBROAD_PREFIX",
                       "PROTECTED_SEGMENT_LOST", "PROTECTED_SENTINEL_LOST",
                       "MANDATORY_HARD_EXCLUSION_VIOLATED", "PROTECTED_COVERAGE_LOST"):
            row = {
                "source": "Telegram", "family": 4, "previous_addresses": "100", "current_addresses": "90",
                "added": "0", "removed": "10", "previous_records": 2, "current_records": 1,
                "reasons": [reason], "needs_review": True,
            }
            forged_digest, _ = health.semantic_review_digest(self.ref, [row])
            rep = health.health_report(
                "v42", [row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
                provenance_sha=self.prov, candidate_sha=self.cand,
                reviewed_semantic_drift_sha=forged_digest,
            )
            self.assertFalse(rep["publication_allowed"], f"{reason} must never be recoverable")
            self.assertNotIn("reviewed_recovery", rep)

    def test_normal_healthy_publication_unchanged_and_rejects_stale_review_digest(self):
        clean_row = {
            "source": "RIR:RU", "family": 4, "previous_addresses": "1000", "current_addresses": "1000",
            "added": "0", "removed": "0", "previous_records": 10, "current_records": 10,
            "reasons": [], "needs_review": False,
        }
        normal = health.health_report(
            "v42", [clean_row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
        )
        self.assertTrue(normal["publication_allowed"])
        self.assertEqual(normal["routing_critical_status"], "PASS")
        self.assertNotIn("reviewed_recovery", normal)
        with self.assertRaises(health.SourceHealthError):
            health.health_report(
                "v42", [clean_row], self.ref, self.healthy, self.observed, "v41.2", "v41.3",
                provenance_sha=self.prov, candidate_sha=self.cand,
                reviewed_semantic_drift_sha="a" * 64,
            )

    def test_baseline_accepts_valid_reviewed_recovery_predecessor_and_rejects_tampered(self):
        digest, _ = health.semantic_review_digest(self.ref, self.blocking)
        recovered = health.health_report(
            "v42", self.blocking, self.ref, self.observed, self.observed, "v41.3", "v41.3",
            provenance_sha=self.prov, candidate_sha=self.cand,
            reviewed_semantic_drift_sha=digest,
        )
        policy = {
            "predecessor_release_sha": self.ref,
            "input_provenance_sha256": self.prov,
            "output_sha256": self.cand,
            "source_health": recovered,
        }
        h_sha, h_tag = health.baseline(policy, self.observed, "v41.3", None, [], set())
        self.assertEqual((h_sha, h_tag), (self.observed, "v41.3"))

        # Tampered candidate_sha256 inside reviewed_recovery fails closed.
        bad_policy = json.loads(json.dumps(policy))
        bad_policy["source_health"]["reviewed_recovery"]["candidate_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            health.baseline(bad_policy, self.observed, "v41.3", None, [], set())

        # PASS with unexpected reviewed_recovery fails closed.
        pass_with_rec = json.loads(json.dumps(policy))
        pass_with_rec["source_health"]["routing_critical_status"] = "PASS"
        with self.assertRaises(ValueError):
            health.baseline(pass_with_rec, self.observed, "v41.3", None, [], set())

        # Reviewed recovery is NOT treated as ordinary HEALTHY by allow_negative().
        import v41_corporate_review_report as review_report
        with TemporaryDirectory() as d:
            p_path = Path(d) / "manifest.json"
            f_path = Path(d) / "ip.lst"
            raw_feed = b"1.2.3.4\n"
            f_path.write_bytes(raw_feed)
            feed_sha = sha256(raw_feed).hexdigest()
            rec2 = health.health_report(
                "v42", self.blocking, self.ref, feed_sha, feed_sha, "v41.3", "v41.3",
                provenance_sha=self.prov, candidate_sha=self.cand,
                reviewed_semantic_drift_sha=digest,
            )
            p_bytes = json.dumps({
                "predecessor_release_sha": self.ref,
                "input_provenance_sha256": self.prov,
                "output_sha256": self.cand,
                "source_health": rec2,
            }).encode()
            p_path.write_bytes(p_bytes)
            self.assertFalse(review_report.allow_negative(p_path, sha256(p_bytes).hexdigest(), f_path))


class SemanticRoutingHealthRegressionTests(unittest.TestCase):
    """Mandatory regressions 1..10 for F-043-v2 semantic routing health."""

    def _write_dat(self, path, ru_cidrs, private_cidrs=("10.0.0.0/8", "fc00::/7")):
        from ipaddress import ip_network
        from build_v41_overlay import encode_geoip
        path.write_bytes(encode_geoip({
            "RU": {ip_network(c) for c in ru_cidrs},
            "PRIVATE": {ip_network(c) for c in private_cidrs},
        }))

    def test_01_lacnic_available_legitimate_churn_passes_automatically(self):
        from ipaddress import ip_network
        old = {"delegated-lacnic-latest:available": {ip_network("192.0.2.0/24"), ip_network("198.51.100.0/22")}}
        new = {"delegated-lacnic-latest:available": {ip_network("203.0.112.0/20"), ip_network("198.51.100.0/22")}}
        rows = health.compare_raw_inventories((old, {}), (new, {}))
        v4 = next(r for r in rows if r["source"] == "delegated-lacnic-latest:available" and r["family"] == 4)
        self.assertFalse(v4["needs_review"])
        self.assertEqual(v4["blocking_reasons"], [])
        self.assertTrue(v4["warnings"])
        health.enforce_semantics(rows)
        report = health.health_report("v42", rows, "a" * 40, "b" * 64, "c" * 64, "v41.2", "v41.3")
        self.assertTrue(report["publication_allowed"])
        self.assertEqual(report["routing_critical_status"], "PASS")

    def test_02_origin_asn_change_preserving_admission_passes_automatically(self):
        from ipaddress import ip_network
        old = {ip_network("192.0.2.0/24"): frozenset({13238}), ip_network("2001:db8::/48"): frozenset({13238})}
        new = {ip_network("192.0.2.0/24"): frozenset({200350}), ip_network("2001:db8::/48"): frozenset({64501})}
        rows = health.compare_selected_origins(
            old, new,
            regional_asn_ranges=[(64500, 64510)],
            company_asns=frozenset({13238, 200350}),
            global_guard_asns=frozenset({16276}),
        )
        for row in rows:
            self.assertFalse(row["needs_review"])
            self.assertEqual(row["replaced_records"], 1)
            self.assertEqual(row["admissible_replaced_records"], 1)
            self.assertEqual(row["unconfirmed_replaced_records"], 0)
            self.assertEqual(row["blocking_reasons"], [])
            self.assertEqual(row["warnings"], [{"reason_code": "ORIGIN_LABEL_REPLACED", "records": 1}])
        health.enforce_semantics(rows)

    def test_03_origin_asn_change_losing_admission_blocks(self):
        from ipaddress import ip_network
        old = {ip_network("192.0.2.0/24"): frozenset({13238}), ip_network("2001:db8::/48"): frozenset({13238})}
        # IPv4 replaced with foreign/unconfirmed ASN; IPv6 replaced with Global Guard ASN.
        new = {ip_network("192.0.2.0/24"): frozenset({999999}), ip_network("2001:db8::/48"): frozenset({16276})}
        rows = health.compare_selected_origins(
            old, new,
            regional_asn_ranges=[(64500, 64510)],
            company_asns=frozenset({13238, 200350}),
            global_guard_asns=frozenset({16276}),
        )
        for row in rows:
            self.assertTrue(row["needs_review"])
            self.assertEqual(row["reasons"], ["ORIGIN_ADMISSION_LOST"])
            self.assertEqual(row["unconfirmed_replaced_records"], 1)
        with self.assertRaises(health.SourceHealthError):
            health.enforce_semantics(rows)

    def test_04_input_reaggregation_and_identical_final_coverage_pass(self):
        from ipaddress import ip_network
        # 4x /26 -> 1x /24 (record count drops 4 -> 1, >50% fewer CIDRs, identical interval coverage).
        old_src = {"RIR:RU": {ip_network("192.0.2.0/26"), ip_network("192.0.2.64/26"),
                              ip_network("192.0.2.128/26"), ip_network("192.0.2.192/26")}}
        new_src = {"RIR:RU": {ip_network("192.0.2.0/24")}}
        src_rows = health.compare_semantics(old_src, new_src)
        self.assertTrue(all(not r["needs_review"] and r["added"] == "0" and r["removed"] == "0" for r in src_rows))
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"))
            self._write_dat(cand_dat, ("192.0.2.0/25", "192.0.2.128/25", "2001:db8::/49", "2001:db8:0:8000::/49"))
            rows = health.compare_routing_outcome(prev_dat, cand_dat)
            self.assertTrue(all(not r["needs_review"] and r["added"] == "0" and r["removed"] == "0" for r in rows))

    def test_05_justified_nonzero_ru_delta_passes_automatically(self):
        from ipaddress import ip_network
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"))
            self._write_dat(cand_dat, ("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/48", "2001:db8:1::/48"))
            admission = {ip_network("192.0.2.0/24"), ip_network("198.51.100.0/24"),
                         ip_network("2001:db8::/48"), ip_network("2001:db8:1::/48")}
            excl = health.load_mandatory_hard_exclusions({ip_network("149.154.160.0/20")},
                                                         {ip_network("10.0.0.0/8"), ip_network("fc00::/7")},
                                                         include_confirmed_ip=False)
            rows = health.compare_routing_outcome(prev_dat, cand_dat, admission_nets=admission,
                                                  mandatory_exclusions_iv=excl)
            ru_v4 = next(r for r in rows if r["source"] == "routing-outcome:RU" and r["family"] == 4)
            ru_v6 = next(r for r in rows if r["source"] == "routing-outcome:RU" and r["family"] == 6)
            self.assertEqual(ru_v4["added"], "256")
            self.assertEqual(ru_v4["unconfirmed_added"], "0")
            self.assertEqual(ru_v6["added"], str(2**80))
            self.assertEqual(ru_v6["unconfirmed_added"], "0")
            self.assertTrue(all(not r["needs_review"] for r in rows))
            report = health.health_report("v42", rows, "a" * 40, "b" * 64, "c" * 64, "v41.2", "v41.3")
            self.assertTrue(report["publication_allowed"])
            self.assertEqual(report["routing_critical_status"], "PASS")

    def test_06_unconfirmed_direct_expansion_blocks(self):
        from ipaddress import ip_network
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"))
            self._write_dat(cand_dat, ("192.0.2.0/24", "203.0.113.0/24", "2001:db8::/48"))
            admission = {ip_network("192.0.2.0/24"), ip_network("2001:db8::/48")}
            rows = health.compare_routing_outcome(prev_dat, cand_dat, admission_nets=admission)
            ru_v4 = next(r for r in rows if r["source"] == "routing-outcome:RU" and r["family"] == 4)
            self.assertTrue(ru_v4["needs_review"])
            self.assertEqual(ru_v4["reasons"], ["UNCONFIRMED_DIRECT_EXPANSION"])
            self.assertEqual(ru_v4["unconfirmed_added"], "256")
            with self.assertRaises(health.SourceHealthError):
                health.enforce_semantics(rows)

    def test_07_protected_coverage_loss_blocks_non_recoverably(self):
        from ipaddress import ip_address
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"),
                            private_cidrs=("10.0.0.0/8", "172.16.0.0/12", "fc00::/7"))
            # Drop 172.16.0.0/12 from PRIVATE and drop 192.0.2.0/24 (DIRECT sentinel).
            self._write_dat(cand_dat, ("198.51.100.0/24", "2001:db8::/48"),
                            private_cidrs=("10.0.0.0/8", "fc00::/7"))
            sentinels = {ip_address("192.0.2.1"): "DIRECT", ip_address("10.0.0.1"): "PRIVATE"}
            rows = health.compare_routing_outcome(prev_dat, cand_dat, sentinels=sentinels)
            ru_v4 = next(r for r in rows if r["source"] == "routing-outcome:RU" and r["family"] == 4)
            priv_v4 = next(r for r in rows if r["source"] == "routing-outcome:PRIVATE" and r["family"] == 4)
            self.assertIn("PROTECTED_COVERAGE_LOST", ru_v4["reasons"])
            self.assertIn("PROTECTED_COVERAGE_LOST", priv_v4["reasons"])
            digest, _ = health.semantic_review_digest("a" * 40, [ru_v4, priv_v4])
            rep = health.health_report("v42", rows, "a" * 40, "b" * 64, "c" * 64, "v41.2", "v41.3",
                                       provenance_sha="1" * 64, candidate_sha="2" * 64,
                                       reviewed_semantic_drift_sha=digest)
            self.assertFalse(rep["publication_allowed"])
            self.assertEqual(rep["integrity_status"], "FAIL")

    def test_08_corrupted_mandatory_source_blocks_even_when_final_ru_unchanged(self):
        from ipaddress import ip_network
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"))
            self._write_dat(cand_dat, ("192.0.2.0/24", "2001:db8::/48"))
            outcome_rows = health.compare_routing_outcome(prev_dat, cand_dat)
            self.assertTrue(all(not r["needs_review"] for r in outcome_rows))
            # Mandatory source collapsed despite identical final RU.
            collapsed = {
                "source": "delegated-ripencc-latest:allocated", "family": 4,
                "previous_addresses": "10000", "current_addresses": "4000",
                "added": "0", "removed": "6000", "previous_records": 100, "current_records": 40,
                "reasons": ["RECORD_COUNT_COLLAPSE", "EXCESSIVE_LOSS"], "needs_review": True,
            }
            rep = health.health_report("v42", [*outcome_rows, collapsed], "a" * 40, "b" * 64, "c" * 64,
                                       "v41.2", "v41.3", provenance_sha="1" * 64, candidate_sha="2" * 64)
            self.assertFalse(rep["publication_allowed"])
            self.assertEqual(rep["integrity_status"], "FAIL")

    def test_09_mandatory_hard_exclusion_violation_blocks_non_recoverably(self):
        from ipaddress import ip_address, ip_network
        with TemporaryDirectory() as d:
            prev_dat = Path(d) / "prev.dat"
            cand_dat = Path(d) / "cand.dat"
            self._write_dat(prev_dat, ("192.0.2.0/24", "2001:db8::/48"))
            # Leak Telegram CIDR 149.154.160.0/24 into RU.
            self._write_dat(cand_dat, ("192.0.2.0/24", "149.154.160.0/24", "2001:db8::/48"))
            excl = health.load_mandatory_hard_exclusions({ip_network("149.154.160.0/20")},
                                                         {ip_network("10.0.0.0/8"), ip_network("fc00::/7")},
                                                         include_confirmed_ip=False)
            sentinels = {ip_address("149.154.160.1"): "PROXY"}
            rows = health.compare_routing_outcome(prev_dat, cand_dat, mandatory_exclusions_iv=excl,
                                                  sentinels=sentinels)
            ru_v4 = next(r for r in rows if r["source"] == "routing-outcome:RU" and r["family"] == 4)
            self.assertTrue(ru_v4["needs_review"])
            self.assertIn("MANDATORY_HARD_EXCLUSION_VIOLATED", ru_v4["reasons"])
            self.assertEqual(ru_v4["hard_exclusion_overlap"], "256")
            self.assertEqual(ru_v4["leaked_proxy_sentinels"], 1)
            digest, _ = health.semantic_review_digest("a" * 40, [ru_v4])
            rep = health.health_report("v42", rows, "a" * 40, "b" * 64, "c" * 64, "v41.2", "v41.3",
                                       provenance_sha="1" * 64, candidate_sha="2" * 64,
                                       reviewed_semantic_drift_sha=digest)
            self.assertFalse(rep["publication_allowed"])
            self.assertEqual(rep["integrity_status"], "FAIL")




