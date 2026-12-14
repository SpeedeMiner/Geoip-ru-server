import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from audit_v42_wave15a import load_fixture, verify_fixture_assets
from v41_release_manifest import CORE, MANIFEST, RIS_SCHEMA, RIS_SNAPSHOT

REGISTRY = Path(__file__).resolve().parents[2] / "docs/audit/2026-12-10/implementation/wave15a-fixtures.json"


MEASUREMENT = {
    "stage": "offline-replay", "exit_code": 0, "timeout_seconds": 300,
    "wall_seconds": 1.0, "cpu_seconds": 0.5, "peak_rss_kib": 2048,
    "disk_bytes": 256, "disk_before_bytes": 128, "disk_delta_bytes": 128,
    "disk_input_block_ops": 0, "disk_output_block_ops": 2, "transfer_bytes": 0,
    "disk_metric": "logical bytes", "memory_metric": "wait4 RSS", "transfer_metric": "RX+TX",
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class FixtureRegistryTests(unittest.TestCase):
    def test_pinned_real_snapshots_have_distinct_roles(self):
        for key in ("48506923416.1", "49033687449.1", "47549538380.1"):
            with self.subTest(key=key):
                fixture = load_fixture(REGISTRY, key)
                self.assertEqual(set(fixture["assets"]), set(RIS_SNAPSHOT))
                self.assertEqual(fixture["snapshot_tag"], f"geoip-v41-snapshot-{key}")
                self.assertFalse(fixture["asset_bytes_verified"])
                self.assertEqual(fixture["replay_status"], "NOT_RUN")
        legacy = load_fixture(REGISTRY, "47549538380.1")
        self.assertEqual(legacy["historical_p10"]["removed_addresses"],
                         {"ipv4": "46503", "ipv6": "1805239714206685904246931456"})
        for key in ("48506923416.1", "49033687449.1"):
            self.assertEqual(load_fixture(REGISTRY, key)["historical_p10"]["removed_addresses"],
                             {"ipv4": "0", "ipv6": "0"})
        gate = json.loads(REGISTRY.read_text())["positive_core_reduced"]
        self.assertEqual(gate["status"], "BLOCKED_NO_VERIFIED_POSITIVE_FIXTURE")
        self.assertIsNone(gate["eligible_byoip_positive_fixture"])
        self.assertIsNone(gate["nonempty_exact_p10_fixture"])

    def test_invalid_registry_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            doc = json.loads(REGISTRY.read_text())
            key = "49033687449.1"
            for mutation in ("missing", "boolean", "uppercase", "extra"):
                with self.subTest(mutation=mutation):
                    bad = copy.deepcopy(doc)
                    assets = bad["fixtures"][key]["assets"]
                    if mutation == "missing":
                        assets.pop("geoip_RU.dat")
                    elif mutation == "boolean":
                        assets["geoip_RU.dat"]["bytes"] = True
                    elif mutation == "uppercase":
                        assets["geoip_RU.dat"]["sha256"] = "A" * 64
                    else:
                        assets["../unsafe"] = assets["geoip_RU.dat"]
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError):
                        load_fixture(path, key)
            path.write_text(json.dumps(doc))
            with self.assertRaisesRegex(ValueError, "unknown fixture"):
                load_fixture(path, "unknown")
            path.write_text('{"schema": 1, "schema": 2}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                load_fixture(path, key)
            path.write_bytes(b" " * 65537)
            with self.assertRaisesRegex(ValueError, "size"):
                load_fixture(path, key)


class FixtureAssetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        # Synthetic byte fixtures exercise identity validation only, never routing/replay.
        self.fixture = copy.deepcopy(load_fixture(REGISTRY, "49033687449.1"))
        for name in RIS_SNAPSHOT:
            (self.root / name).write_bytes(b"fixture")
        for name in CORE[::2]:
            raw = (self.root / name).read_bytes()
            (self.root / (name + ".sha256sum")).write_text(
                f"{identity(raw)['sha256']}  {name}\n", encoding="ascii")
        self.policy = {
            "source_profile": self.fixture["source_profile"],
            "review_as_of": self.fixture["review_as_of"],
            "output_sha256": identity((self.root / "geoip_RU.dat").read_bytes())["sha256"],
            "input_provenance_sha256": identity((self.root / "geoip_RU_input_provenance.tsv").read_bytes())["sha256"],
            "predecessor_release_sha": self.fixture["predecessor_recorded_in_policy"],
            "global_infrastructure_guard": self.fixture["historical_p10"],
        }
        self.write_manifests()

    def write_manifests(self, **changes):
        (self.root / "geoip_RU_v41_manifest.json").write_text(json.dumps(self.policy))
        specs = {name: identity((self.root / name).read_bytes()) for name in RIS_SNAPSHOT}
        for name, spec in specs.items():
            self.fixture["assets"][name].update(spec)
        release = {
            "schema": RIS_SCHEMA, "source_commit": self.fixture["source_sha"],
            "workflow_run": self.fixture["workflow_run"], "run_attempt": self.fixture["run_attempt"],
            "assets": specs, **changes,
        }
        raw = json.dumps(release).encode()
        (self.root / MANIFEST).write_bytes(raw)
        self.fixture["release_manifest"].update(identity(raw))

    def verify(self):
        return verify_fixture_assets(self.fixture, self.root, release_sha=self.fixture["release_sha"])

    def test_all_assets_exactly_at_pinned_size(self):
        release, policy = self.verify()
        self.assertEqual(release["source_commit"], self.fixture["source_sha"])
        self.assertEqual(policy["review_as_of"], self.fixture["review_as_of"])

    def test_release_identity_and_independent_manifest_digest(self):
        with self.assertRaisesRegex(ValueError, "release SHA"):
            verify_fixture_assets(self.fixture, self.root, release_sha="0" * 40)
        raw = (self.root / MANIFEST).read_bytes()
        (self.root / MANIFEST).write_bytes(raw + b" ")
        with self.assertRaises(ValueError):
            self.verify()
        self.write_manifests(source_commit="0" * 40)
        with self.assertRaisesRegex(ValueError, "source"):
            self.verify()

    def test_corruption_truncation_extension_and_symlink(self):
        path = self.root / "v41-riswhois-inputs.tar.gz"
        original = path.read_bytes()
        for raw in (b"Fixture", original[:-1], original + b"x"):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    self.verify()
        path.unlink()
        with self.assertRaises(OSError):
            self.verify()
        target = self.root / "target"
        target.write_bytes(original)
        path.symlink_to(target)
        with self.assertRaises(OSError):
            self.verify()

    def test_policy_date_profile_and_predecessor_must_match(self):
        original = dict(self.policy)
        for field, value in (("review_as_of", "2026-12-13"), ("source_profile", "legacy"),
                             ("predecessor_release_sha", "0" * 40)):
            with self.subTest(field=field):
                self.policy = {**original, field: value}
                self.write_manifests()
                with self.assertRaisesRegex(ValueError, "policy"):
                    self.verify()

    def test_release_asset_manifest_cannot_rebind_independent_pin(self):
        path = self.root / "v41-block-inputs.tar.gz"
        path.write_bytes(b"changed")
        old = dict(self.fixture["assets"][path.name])
        self.write_manifests()
        self.fixture["assets"][path.name] = old
        with self.assertRaisesRegex(ValueError, "asset inventory"):
            self.verify()



class BaselineRunnerTests(unittest.TestCase):
    def test_retry_retains_both_attempts(self):
        from audit_v42_wave15a import run_with_retry
        calls = []

        def attempt(seconds):
            calls.append(seconds)
            return {"status": "TIMEOUT" if seconds == 300 else "BASELINE_CLIENT_PARITY"}

        self.assertEqual([row["status"] for row in run_with_retry(attempt)],
                         ["TIMEOUT", "BASELINE_CLIENT_PARITY"])
        self.assertEqual(calls, [300, 600])
        self.assertEqual(len(run_with_retry(lambda _: {"status": "ERROR"})), 1)
        self.assertEqual([row["status"] for row in run_with_retry(
            lambda _: {"status": "TIMEOUT"})], ["TIMEOUT", "TIMEOUT"])

    def test_unmeasured_report_has_no_fabricated_delta(self):
        from audit_v42_wave15a import baseline_result
        report = baseline_result(load_fixture(REGISTRY, "49033687449.1"))
        self.assertEqual(report["schema"], "v42-wave15a-v1")
        self.assertEqual(report["status"], "NOT_RUN")
        self.assertIsNone(report["delta"])
        self.assertIsNone(report["hold"]["expiry_verified"])
        self.assertIsNone(report["guards"])
        self.assertIsNone(report["client_assets"])

    def test_isolation_rejects_root_same_namespace_and_writable_inputs(self):
        from audit_v42_wave15a import validate_isolation
        for uid, expected, current, parent, ro in (
            (0, 0, "b", "a", True), (1, 2, "b", "a", True),
            (1, 1, "a", "a", True), (1, 1, "b", "", True),
            (1, 1, "b", "a", False),
        ):
            with self.subTest(uid=uid, current=current, parent=parent, ro=ro):
                with self.assertRaises(ValueError):
                    validate_isolation(uid, expected, current, parent, ro)
        validate_isolation(1, 1, "b", "a", True)

    def test_output_must_be_new_and_separate(self):
        from audit_v42_wave15a import validate_output
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            inputs.mkdir()
            for bad in (inputs, inputs / "new", root):
                with self.assertRaises(ValueError):
                    validate_output(bad, (inputs,))
            validate_output(root / "new", (inputs,))

    def test_replay_environment_rejects_unknown_duplicate_and_missing_keys(self):
        from audit_v42_wave15a import REPLAY_VARS, parse_replay_env
        raw = b"".join(f"{name}=value\0".encode() for name in sorted(REPLAY_VARS))
        self.assertEqual(set(parse_replay_env(raw)), REPLAY_VARS)
        for bad in (raw + b"LD_PRELOAD=evil\0", raw + raw, b"", raw[:-1]):
            with self.assertRaises(ValueError):
                parse_replay_env(bad)



class RawOmissionTests(unittest.TestCase):
    def test_combined_omission_is_exact_union_and_preserves_private(self):
        from audit_v42_wave15a import RAW_OMISSIONS, omit_raw_sources
        from bundle_v41_registry_inputs import HEADER
        from verify_v41_snapshot_replay import PROVENANCE
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = set().union(*(set(RAW_OMISSIONS[key]) for key in "ABCD"))
            self.assertEqual(set(RAW_OMISSIONS["E"]), expected)
            protected = {"loyalsoldier-private.dat", "antifilter-subnet.lst", "telegram-official-cidrs.txt"}
            names = sorted(expected | protected)
            rows = ["\t".join(HEADER)]
            for name in names:
                (root / name).write_bytes(b"fixture")
                rows.append("\t".join(("source", name, "https://example.invalid/asset",
                                        identity(b"fixture")["sha256"], "7", "downloaded")))
            (root / PROVENANCE).write_text("\n".join(rows) + "\n")
            evidence = omit_raw_sources(root, "E")
            self.assertEqual(set(evidence["removed"]), expected)
            self.assertNotEqual(evidence["baseline_provenance"], evidence["variant_provenance"])
            self.assertTrue(all((root / name).is_file() for name in protected))
            self.assertTrue(all(not (root / name).exists() for name in expected))
            self.assertEqual({row.split("\t")[1] for row in
                              (root / PROVENANCE).read_text().splitlines()[1:]}, protected)

    def test_missing_source_gate_requires_actual_exact_error(self):
        from audit_v42_wave15a import missing_extract_input
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            log.write_text("open v2fly-geoip.dat: no such file or directory\n")
            self.assertEqual(missing_extract_input(log, {"v2fly-geoip.dat"}), "v2fly-geoip.dat")
            self.assertIsNone(missing_extract_input(log, {"hydra-geoip.dat"}))
            log.write_text("panic: no such file or directory\n")
            self.assertIsNone(missing_extract_input(log, {"v2fly-geoip.dat"}))

    def test_missing_provenance_fails_before_deleting_inputs(self):
        from audit_v42_wave15a import omit_raw_sources
        from bundle_v41_registry_inputs import HEADER
        from verify_v41_snapshot_replay import PROVENANCE
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "v2fly-geoip.dat").write_bytes(b"fixture")
            (root / PROVENANCE).write_text("\t".join(HEADER) + "\n")
            with self.assertRaises(ValueError):
                omit_raw_sources(root, "A")
            self.assertTrue((root / "v2fly-geoip.dat").is_file())



class ResolverVariantTests(unittest.TestCase):
    def test_alias_and_empty_observation_keep_historical_bytes(self):
        from audit_v42_wave15a import (RESOLVER_LIVE, RESOLVER_HISTORICAL,
                                      setup_resolver_variant)
        from verify_v41_snapshot_replay import PROVENANCE
        for alias in (True, False):
            with self.subTest(alias=alias), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                live, old = root / RESOLVER_LIVE, root / RESOLVER_HISTORICAL
                live.write_bytes(b"real-fixture")
                old.write_bytes(b"real-fixture")
                (root / PROVENANCE).write_bytes(b"original")
                result = setup_resolver_variant(root, alias)
                self.assertEqual(live.samefile(old), alias)
                self.assertEqual(old.read_bytes(), b"real-fixture")
                self.assertEqual(live.read_bytes(), b"real-fixture" if alias else b"")
                self.assertEqual(result["samefile"], alias)
                self.assertEqual((root / PROVENANCE).read_bytes(), b"original")
                self.assertIn("variant_provenance", result)

    def test_alias_never_replaces_different_observed_bytes(self):
        from audit_v42_wave15a import (RESOLVER_LIVE, RESOLVER_HISTORICAL,
                                      setup_resolver_variant)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / RESOLVER_LIVE).write_bytes(b"live")
            (root / RESOLVER_HISTORICAL).write_bytes(b"old")
            with self.assertRaisesRegex(ValueError, "different observed digest"):
                setup_resolver_variant(root, True)
            self.assertEqual((root / RESOLVER_LIVE).read_bytes(), b"live")



class IntegrityProbeTests(unittest.TestCase):
    def test_corruption_mutations_change_digest_and_exact_expected_length(self):
        from audit_v42_wave15a import mutate_verified_file
        for kind in ("flip", "truncate", "sidecar"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "input"
                path.write_bytes(b"0123456789")
                result = mutate_verified_file(path, kind)
                self.assertNotEqual(result["before"]["sha256"], result["after"]["sha256"])
                self.assertEqual(result["after"]["bytes"], 9 if kind == "truncate" else 10)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "small"
            path.write_bytes(b"a")
            with self.assertRaises(ValueError):
                mutate_verified_file(path, "flip")

    def test_combined_g_does_not_omit_mandatory_or_private(self):
        from audit_v42_wave15a import RAW_OMISSIONS
        combined = set(RAW_OMISSIONS["G"])
        self.assertTrue(set(RAW_OMISSIONS["E"]) < combined)
        self.assertTrue({"antifilter-ipresolve.lst", "antifilter-ip.lst",
                         "geoip_RU_v38_approved_blocked_baseline.txt"} <= combined)
        self.assertFalse(combined & {"loyalsoldier-private.dat", "antifilter-subnet.lst",
                                     "telegram-official-cidrs.txt"})

    def test_preparer_refusal_needs_exact_omitted_file(self):
        from audit_v42_wave15a import missing_preparer_input
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            name = "geoip_RU_v38_pinned_antifilter-ip.lst"
            path.write_text(f"FileNotFoundError: [Errno 2] No such file or directory: '{name}'\n")
            self.assertEqual(missing_preparer_input(path, {name}), name)
            self.assertIsNone(missing_preparer_input(path, {"unrelated"}))
            path.write_text("PermissionError: denied\n")
            self.assertIsNone(missing_preparer_input(path, {name}))



class PrivateProbeTests(unittest.TestCase):
    def test_historical_literal_private_source_and_nonliteral_rejection(self):
        from audit_v42_wave15a import historical_builtin_private
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "main.go"
            declaration = (
                'func insertBuiltInPrivate(t *ipTrie) {\n'
                '\tfor _, value := range []string{\n'
                '\t\t"10.0.0.0/8", "fc00::/7",\n'
                '\t} {\n\t}\n}\n'
            )
            path.write_text(declaration)
            self.assertEqual({str(net) for net in historical_builtin_private(path)},
                             {"10.0.0.0/8", "fc00::/7"})
            for bad in (declaration.replace('"fc00::/7"', 'dynamic'),
                        declaration.replace('"fc00::/7"', '"10.0.0.0/8"'),
                        declaration.replace('"fc00::/7"', '"fc01::/7"')):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    historical_builtin_private(path)



class StaleAndAggregateTests(unittest.TestCase):
    def test_stale_boundary_uses_utc_and_diagnostic_ttl_only(self):
        from audit_v42_wave15a import stale_age
        self.assertEqual(stale_age("2026-12-09T00:00:00Z", "2026-12-10", 24), (86400, True))
        self.assertFalse(stale_age("2026-12-09T00:00:01Z", "2026-12-10", 24)[1])
        for observation in ("2026-12-10T00:00:01Z", "2026-12-09T00:00:00"):
            with self.assertRaises(ValueError):
                stale_age(observation, "2026-12-10", 24)

    def test_expected_matrix_has_legacy_baseline_and_all_core_cases(self):
        from audit_v42_wave15a import expected_pairs
        pairs = expected_pairs(REGISTRY)
        self.assertIn(("47549538380.1", "baseline"), pairs)
        self.assertNotIn(("47549538380.1", "J"), pairs)
        for key in ("48506923416.1", "49033687449.1"):
            for case in ("A", "F-raw", "G", "H-ru", "I-critical", "J", "K-iana-only", "L-fallback"):
                self.assertIn((key, case), pairs)

    def test_shard_matrix_is_complete_and_groups_resolver_cases(self):
        import re
        from audit_v42_wave15a import expected_pairs, RESOLVER_CASES
        workflow = (REGISTRY.parents[4] / ".github/workflows/v42-audit-source-loo.yml").read_text()
        matrix = workflow.split("  wave15a-baseline:", 1)[1].split("    steps:", 1)[0]
        self.assertIn("max-parallel: 8", matrix)
        groups = re.findall(r"(?m)^          - shard: ([1-8])\n            cases: '([^']+)'$", matrix)
        self.assertEqual({int(shard) for shard, _ in groups}, set(range(1, 9)))
        pairs = [tuple(pair.split("/")) for _, cases in groups for pair in cases.split()]
        self.assertEqual(len(pairs), len(set(pairs)))
        self.assertEqual(set(pairs), set(expected_pairs(REGISTRY)))
        for fixture in ("48506923416.1", "49033687449.1"):
            compatible = {f"{fixture}/{case}" for case in RESOLVER_CASES}
            self.assertEqual(sum(compatible <= set(cases.split()) for _, cases in groups), 1)

    def test_shared_baseline_variants_have_private_workspaces(self):
        from unittest.mock import patch
        from audit_v42_wave15a import execute_shard_variants, baseline_result
        fixture = load_fixture(REGISTRY, "49033687449.1")
        common = baseline_result(fixture)
        common["status"] = "BASELINE_CLIENT_PARITY"
        reports = {case: baseline_result(fixture, case) for case in ("A", "B")}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "replay"
            work.mkdir()
            (work / "input").write_text("original")
            seen = []
            def variant(case, report, frozen, private, tools, case_root, fixture, **kwargs):
                self.assertEqual((private / "input").read_text(), "original")
                self.assertNotEqual(private, work)
                seen.append(private)
                (private / "input").write_text(case)
                report["status"] = "MEASURED_PARTIAL"
            with patch("audit_v42_wave15a.run_shard_case", side_effect=variant):
                execute_shard_variants(reports, common, work, work, root, root, fixture)
            self.assertEqual(len(set(seen)), 2)
            self.assertEqual((work / "input").read_text(), "original")
            self.assertEqual(common["status"], "BASELINE_CLIENT_PARITY")
            self.assertEqual([reports[case]["case"] for case in reports], ["A", "B"])
            self.assertTrue(all(row["shared_baseline_cases"] == ["A", "B"] for row in reports.values()))

    def test_shared_index_is_built_once_and_reused(self):
        from unittest.mock import patch
        from audit_v42_wave15a import execute_shard_variants, baseline_result, RESOLVER_CASES
        fixture = load_fixture(REGISTRY, "49033687449.1")
        common = baseline_result(fixture)
        common["status"] = "BASELINE_CLIENT_PARITY"
        reports = {case: baseline_result(fixture, case) for case in RESOLVER_CASES}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "replay"
            work.mkdir()
            index = root / "index"
            index.mkdir()
            (index / "manifest").write_text("pinned")
            prepared = (index, {"status": "MEASURED"})
            with patch("audit_v42_wave15a.build_resolver_index", return_value=prepared) as build:
                with patch("audit_v42_wave15a.run_shard_case") as variant:
                    execute_shard_variants(reports, common, work, work, root, root, fixture)
                    self.assertEqual(build.call_count, 1)
                    self.assertEqual(variant.call_count, len(reports))
                    self.assertTrue(all(call.kwargs["prepared_index"] is prepared
                                        for call in variant.call_args_list))
            (index / "manifest").write_text("pinned")
            # An unrelated first case must not poison the next resolver case,
            # even when it throws before it produces a report.
            reports = {case: baseline_result(fixture, case) for case in ("A", *RESOLVER_CASES)}
            for crash in (False, True):
                with self.subTest(crash=crash):
                    (index / "manifest").write_text("pinned")

                    def mutate(*args, **kwargs):
                        (index / "manifest").write_text("changed")
                        if crash:
                            raise ValueError("failed variant")

                    with patch("audit_v42_wave15a.build_resolver_index", return_value=prepared):
                        with patch("audit_v42_wave15a.run_shard_case", side_effect=mutate) as variant:
                            with self.assertRaisesRegex(ValueError, "shared BGP index changed after scenario"):
                                execute_shard_variants(reports, common, work, work, root, root, fixture)
                            self.assertEqual(variant.call_count, 1)

    def test_measured_attempts_have_fresh_tmp_home_and_caches(self):
        import os
        import sys
        from unittest.mock import patch
        from audit_v42_wave15a import _measure
        script = (
            "import os,tempfile; from pathlib import Path; "
            "assert 'WAVE15A_LEAK_TEST' not in os.environ; "
            "keys=('TMPDIR','HOME','XDG_CACHE_HOME','XDG_CONFIG_HOME',"
            "'XDG_DATA_HOME','XDG_STATE_HOME','XDG_RUNTIME_DIR'); "
            "assert Path(tempfile.gettempdir()) == Path(os.environ['TMPDIR']); "
            "assert all(not (Path(os.environ[k])/'marker').exists() for k in keys); "
            "[(Path(os.environ[k])/'marker').write_text('private') for k in keys]"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, {"WAVE15A_LEAK_TEST": "parent"}):
                for attempt in (1, 2):
                    row = _measure([sys.executable, "-c", script], root, root / f"{attempt}.log", 10)
                    self.assertEqual(row["exit_code"], 0, (root / f"{attempt}.log").read_text())
                    self.assertEqual(list(root.glob("attempt-env-*")), [])
                    self.assertEqual(os.environ["WAVE15A_LEAK_TEST"], "parent")

    def test_shard_case_uses_fresh_interpreter(self):
        from audit_v42_wave15a import baseline_result, run_shard_case
        fixture = load_fixture(REGISTRY, "49033687449.1")
        report = baseline_result(fixture, "A")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            run_shard_case("A", report, work, work, work, root, fixture)
            self.assertEqual(report["status"], "BLOCKED_BASELINE")
            self.assertTrue((root / "case-response.json").is_file())

    def test_aggregate_refuses_missing_or_unbound_artifacts(self):
        from audit_v42_wave15a import aggregate_reports, baseline_result
        from v41_release_manifest import CORE
        key = ("49033687449.1", "baseline")
        fixture = load_fixture(REGISTRY, key[0])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = {key: fixture}
            result = aggregate_reports(root, expected, "12", "1", "a" * 40)
            self.assertEqual(result["status"], "BLOCKED_INCOMPLETE")
            self.assertEqual(result["missing"], [list(key)])
            path = root / "wave15a-49033687449.1-baseline"
            path.mkdir()
            report = baseline_result(fixture)
            report["status"] = "BASELINE_CLIENT_PARITY"
            report["client_assets"] = {}
            for name in CORE:
                spec = {k: fixture["assets"][name][k] for k in ("bytes", "sha256")}
                report["client_assets"][name] = {"match": True, "actual": spec, "expected": spec}
            report["guards"] = {"P10": {"status": "MATCH"}, "P11": {"status": "MATCH"}}
            report["attempts"] = [{**MEASUREMENT, "status": "BASELINE_CLIENT_PARITY",
                                   "client_assets": report["client_assets"], "raw_inputs_unchanged": True,
                                   "guards": report["guards"]}]
            report["execution"] = {"FIXTURE_ID": key[0], "CASE_ID": key[1],
                                   "GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1", "PR_HEAD": "a" * 40}
            (path / "report.json").write_text(json.dumps(report))
            valid = aggregate_reports(root, expected, "12", "1", "a" * 40)
            self.assertEqual(valid["status"], "COMPLETE_DIAGNOSTIC_NO_GO")
            self.assertEqual(valid["cutover_gate"], "NO_GO")
            shard = root / "wave15a-shard-1"
            shard.mkdir()
            nested = shard / path.name
            path.rename(nested)
            report["execution"]["SHARD_ID"] = "1"
            report["shared_baseline_cases"] = ["baseline"]
            (nested / "report.json").write_text(json.dumps(report))
            self.assertEqual(aggregate_reports(root, expected, "12", "1", "a" * 40)["status"],
                             "COMPLETE_DIAGNOSTIC_NO_GO")
            duplicate = root / path.name
            duplicate.mkdir()
            (duplicate / "report.json").write_text(json.dumps(report))
            self.assertEqual(aggregate_reports(root, expected, "12", "1", "a" * 40)["status"],
                             "BLOCKED_INCOMPLETE")
            (duplicate / "report.json").unlink()
            duplicate.rmdir()
            report["execution"]["SHARD_ID"] = "2"
            (nested / "report.json").write_text(json.dumps(report))
            self.assertEqual(aggregate_reports(root, expected, "12", "1", "a" * 40)["status"],
                             "BLOCKED_INCOMPLETE")
            report["execution"].pop("SHARD_ID")
            report.pop("shared_baseline_cases")
            nested.rename(path)
            (path / "report.json").write_text(json.dumps(report))
            self.assertEqual(aggregate_reports(root, expected, "12", "2", "a" * 40)["status"],
                             "BLOCKED_INCOMPLETE")
            report["client_assets"][CORE[0]]["match"] = False
            (path / "report.json").write_text(json.dumps(report))
            self.assertEqual(aggregate_reports(root, expected, "12", "1", "a" * 40)["status"],
                             "BLOCKED_INCOMPLETE")

    def test_guard_manifest_comparison_does_not_promote_missing_or_changed_masks(self):
        from audit_v42_wave15a import baseline_guards
        guard = {"mode": "active", "mask_sha256": "a" * 64, "removed_addresses": {"ipv4": "0", "ipv6": "0"}}
        old = {"global_infrastructure_guard": guard}
        self.assertEqual(baseline_guards(old, old)["P10"]["status"], "MATCH")
        self.assertEqual(baseline_guards(old, {})["P10"]["status"], "MISMATCH")
        self.assertEqual(baseline_guards(old, old)["P11"]["status"], "N/A_HISTORICAL")



class ProfileAndMetricsTests(unittest.TestCase):
    def test_three_pairs_alternate_and_separate_cold_warm(self):
        from audit_v42_wave15a import profile_schedule
        rows = profile_schedule("A")
        self.assertEqual(len(rows), 12)
        self.assertEqual(len({r["directory"] for r in rows}), 12)
        self.assertEqual([r["arm"] for r in rows[::2]],
                         ["control", "variant", "variant", "control", "control", "variant"])
        self.assertEqual([r["cache"] for r in rows], ["cold", "warm"] * 6)
        self.assertTrue(all(r["case"] == ("baseline" if r["arm"] == "control" else "A")
                            for r in rows))
        with self.assertRaises(ValueError):
            profile_schedule("baseline")

    def test_profile_rejects_missing_wrong_fixture_and_timed_out_report(self):
        from audit_v42_wave15a import profile_execution, profile_schedule, profile_summary, baseline_result
        fixture = load_fixture(REGISTRY, "49033687449.1")
        execution = profile_execution("12", "1", "a" * 40)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(profile_summary(root, fixture, "A", execution)["status"], "BLOCKED_PROFILE")
            for entry in profile_schedule("A"):
                path = root / entry["directory"]
                path.mkdir()
                report = baseline_result(fixture, entry["case"])
                report["status"] = ("BASELINE_CLIENT_PARITY" if entry["arm"] == "control"
                                    else "requires_builder_hook")
                report["asset_bytes_verified"] = True
                report["tool_digests"] = {name: identity(b"tool") for name in
                                          ("geoip-direct-ru-by-kz-v37-builder", "sing-box", "mihomo")}
                report["attempts"] = [{**MEASUREMENT, "status": "BASELINE_CLIENT_PARITY"}]
                report["execution"] = {**execution, "directory": entry["directory"]}
                report["isolation"] = {"non_root": True, "network_namespace": True,
                                       "read_only_inputs_source_tools": True}
                report["guards"] = {"P10": {"status": "MATCH"}, "P11": {"status": "MATCH"}}
                report["baseline_status"] = "BASELINE_CLIENT_PARITY"
                if entry["arm"] == "variant":
                    report["variant_attempts"] = [{**MEASUREMENT, "stage": "extract",
                                                   "status": "requires_builder_hook", "exit_code": 1,
                                                   "blocked_file": "v2fly-geoip.dat",
                                                   "provenance": {"removed": {"v2fly-geoip.dat": identity(b"x")}}}]
                report["cutover_gate"] = "NO_GO"
                report["client_assets"] = {
                    name: {"match": True, "expected": {k: fixture["assets"][name][k] for k in ("bytes", "sha256")},
                           "actual": {k: fixture["assets"][name][k] for k in ("bytes", "sha256")}}
                    for name in CORE}
                report["baseline_client_assets"] = report["client_assets"]
                report["attempts"][0].update(client_assets=report["client_assets"],
                                             raw_inputs_unchanged=True, guards=report["guards"])
                (path / "report.json").write_text(json.dumps(report))
            complete = profile_summary(root, fixture, "A", execution)
            self.assertEqual(complete["status"], "PROFILE_COMPLETE_DIAGNOSTIC_NO_GO")
            self.assertEqual(len(complete["runs"]), 12)
            self.assertTrue(all(row["execution"] == {**execution, "directory": row["directory"]}
                                for row in complete["runs"]))
            first = root / profile_schedule("A")[0]["directory"] / "report.json"
            original = json.loads(first.read_text())
            for field in ("wall_seconds", "cpu_seconds", "peak_rss_kib", "disk_bytes",
                          "disk_before_bytes", "disk_delta_bytes", "disk_input_block_ops",
                          "disk_output_block_ops", "transfer_bytes"):
                with self.subTest(missing=field):
                    row = {k: v for k, v in original["attempts"][0].items() if k != field}
                    first.write_text(json.dumps({**original, "attempts": [row]}))
                    self.assertEqual(profile_summary(root, fixture, "A", execution)["status"], "BLOCKED_PROFILE")
            for patch in ({"status": "TIMEOUT"}, {"identity": {}}, {"tool_digests": {}},
                          {"attempts": [{"status": "TIMEOUT"}]}, {"execution": None},
                          *({"execution": {**original["execution"], key: bad}} for key, bad in (
                              ("run", "13"), ("attempt", "2"), ("head", "b" * 40),
                              ("directory", "pair-1-control-warm")))):
                first.write_text(json.dumps({**original, **patch}))
                self.assertEqual(profile_summary(root, fixture, "A", execution)["status"], "BLOCKED_PROFILE")
            first.write_text(json.dumps(original))
            variant = root / "pair-1-variant-cold" / "report.json"
            original = json.loads(variant.read_text())
            for key, bad in (("wall_seconds", float("nan")), ("cpu_seconds", float("inf")),
                             ("peak_rss_kib", -1), ("transfer_bytes", None),
                             ("disk_bytes", True), ("disk_delta_bytes", 0),
                             ("stage", "")):
                with self.subTest(invalid=key, value=bad):
                    row = {**original["variant_attempts"][0], key: bad}
                    variant.write_text(json.dumps({**original, "variant_attempts": [row]}))
                    self.assertEqual(profile_summary(root, fixture, "A", execution)["status"], "BLOCKED_PROFILE")

    def test_integrity_report_fail_closed_in_both_aggregators(self):
        from audit_v42_wave15a import aggregate_reports, baseline_result, profile_execution, profile_schedule, profile_summary
        fixture_id, case = "49033687449.1", "I-critical"
        fixture = load_fixture(REGISTRY, fixture_id)
        execution = profile_execution("12", "1", "a" * 40)
        clients = {}
        for name in CORE:
            spec = {k: fixture["assets"][name][k] for k in ("bytes", "sha256")}
            clients[name] = {"match": True, "actual": spec, "expected": spec}
        guards = {"P10": {"status": "MATCH"}, "P11": {"status": "MATCH"}}
        baseline = {**MEASUREMENT, "status": "BASELINE_CLIENT_PARITY", "client_assets": clients,
                    "raw_inputs_unchanged": True, "guards": guards}
        rejection = {**MEASUREMENT, "stage": "reports", "status": "INTEGRITY_REJECTED", "exit_code": 1,
                     "provenance": {"file": "loyalsoldier-private.dat", "mutation": "flip",
                                    "before": identity(b"a"), "after": identity(b"b"),
                                    "baseline_provenance": identity(b"p"), "variant_provenance": identity(b"q")}}
        report = baseline_result(fixture, case)
        report.update(status="INTEGRITY_REJECTED", baseline_status="BASELINE_CLIENT_PARITY",
                      baseline_client_assets=clients, guards=guards, attempts=[baseline],
                      variant_attempts=[rejection], cutover_gate="NO_GO", asset_bytes_verified=True,
                      tool_digests={name: identity(b"tool") for name in
                                    ("geoip-direct-ru-by-kz-v37-builder", "sing-box", "mihomo")})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / f"wave15a-{fixture_id}-{case}"
            path.mkdir()
            for entry in profile_schedule(case):
                arm = root / entry["directory"]
                arm.mkdir()
                row = copy.deepcopy(report)
                if entry["arm"] == "control":
                    row.update(case="baseline", status="BASELINE_CLIENT_PARITY",
                               client_assets=clients, variant_attempts=[])
                row["execution"] = {**execution, "directory": entry["directory"]}
                (arm / "report.json").write_text(json.dumps(row))
            mutations = [
                ({}, True),
                ({"variant_attempts": [{**rejection, "status": "TIMEOUT"}]}, False),
                ({"variant_attempts": []}, False),
                ({"status": "MEASURED_PARTIAL",
                  "variant_attempts": [{**rejection, "status": "MEASURED_PARTIAL", "exit_code": 0}]}, False),
                ({"status": "requires_builder_hook",
                  "variant_attempts": [{**rejection, "status": "requires_builder_hook"}]}, False),
                ({"variant_attempts": [{**rejection, "exit_code": 0}]}, False),
                ({"variant_attempts": [{**rejection, "exit_code": True}]}, False),
                ({"variant_attempts": [{**rejection, "provenance": None}]}, False),
                ({"variant_attempts": [rejection, rejection]}, False),
                ({"variant_attempts": [{**rejection, "status": "TIMEOUT"},
                                       {**rejection, "timeout_seconds": 600}]}, True),
                ({"attempts": []}, False),
                ({"attempts": [{**baseline, "status": "TIMEOUT"}]}, False),
                ({"attempts": [{**baseline, "client_assets": None}]}, False),
                ({"delta_status": "PARTIAL"}, False),
            ]
            for patch, accepted in mutations:
                with self.subTest(patch=patch):
                    row = {**report, **patch}
                    correctness = {**row, "execution": {"FIXTURE_ID": fixture_id, "CASE_ID": case,
                                   "GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1", "PR_HEAD": "a" * 40}}
                    (path / "report.json").write_text(json.dumps(correctness))
                    result = aggregate_reports(root, {(fixture_id, case): fixture}, "12", "1", "a" * 40)
                    self.assertEqual(result["status"], "COMPLETE_DIAGNOSTIC_NO_GO" if accepted else "BLOCKED_INCOMPLETE")
                    directory = "pair-1-variant-cold"
                    row["execution"] = {**execution, "directory": directory}
                    (root / directory / "report.json").write_text(json.dumps(row))
                    profile = profile_summary(root, fixture, case, execution)
                    self.assertEqual(profile["status"], "PROFILE_COMPLETE_DIAGNOSTIC_NO_GO" if accepted else "BLOCKED_PROFILE")
                    self.assertEqual(result["cutover_gate"], profile["cutover_gate"])
                    self.assertEqual(result["cutover_gate"], "NO_GO")

    def test_profile_execution_rejects_unbound_identity(self):
        from audit_v42_wave15a import profile_execution
        for execution in ((None, "1", "a" * 40), ("0", "1", "a" * 40),
                          ("12", "0", "a" * 40), ("12", "1", "a" * 39)):
            with self.subTest(execution=execution), self.assertRaises(ValueError):
                profile_execution(*execution)

    def test_workspace_bytes_ignore_symlinks_and_deduplicate_hardlinks(self):
        import os
        from audit_v42_wave15a import logical_workspace_bytes
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "file"
            path.write_bytes(b"123")
            os.link(path, root / "alias")
            (root / "link").symlink_to(path)
            (root / "dir").mkdir()
            (root / "dir" / "second").write_bytes(b"45")
            self.assertEqual(logical_workspace_bytes(root), 5)

    def test_network_counter_delta_never_assumes_missing_or_reset_is_zero(self):
        from audit_v42_wave15a import transfer_delta
        self.assertEqual(transfer_delta({"lo": (1, 2)}, {"lo": (3, 5)}), 5)
        self.assertEqual(transfer_delta({"lo": (1, 2)}, {"lo": (1, 2)}), 0)
        for before, after in ((None, {"lo": (0, 0)}),
                              ({"lo": (1, 2)}, {"lo": (0, 2)}),
                              ({"lo": (0, 0)}, {"eth0": (0, 0)})):
            self.assertIsNone(transfer_delta(before, after))

    def test_tree_identity_detects_replay_directory_mutation(self):
        from audit_v42_wave15a import tree_identity
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "nested"
            sub.mkdir()
            f = sub / "sample.txt"
            f.write_text("alpha\n", encoding="utf-8")
            before = tree_identity(root)
            self.assertIn("nested/sample.txt", before)
            self.assertEqual(tree_identity(root), before)
            f.write_text("beta\n", encoding="utf-8")
            self.assertNotEqual(tree_identity(root), before)
            (root / "extra.txt").write_text("x\n", encoding="utf-8")
            self.assertNotEqual(tree_identity(root), before)


if __name__ == "__main__":
    unittest.main()
