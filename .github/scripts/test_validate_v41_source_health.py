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
