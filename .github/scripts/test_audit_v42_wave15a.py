import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from audit_v42_wave15a import load_fixture, verify_fixture_assets
from v41_release_manifest import CORE, MANIFEST, RIS_SCHEMA, RIS_SNAPSHOT

REGISTRY = Path(__file__).resolve().parents[2] / "docs/audit/2026-12-10/implementation/wave15a-fixtures.json"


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

    def test_aggregate_refuses_missing_or_unbound_artifacts(self):
        from audit_v42_wave15a import aggregate_reports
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
            report = ReportFactory(fixture).report("baseline")
            report["execution"] = {"FIXTURE_ID": key[0], "CASE_ID": key[1],
                                   "GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1", "PR_HEAD": "a" * 40}
            (path / "report.json").write_text(json.dumps(report))
            valid = aggregate_reports(root, expected, "12", "1", "a" * 40)
            self.assertEqual(valid["status"], "COMPLETE_DIAGNOSTIC_NO_GO")
            self.assertEqual(valid["cutover_gate"], "NO_GO")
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
        from audit_v42_wave15a import profile_execution, profile_schedule, profile_summary
        fixture = load_fixture(REGISTRY, "49033687449.1")
        execution = profile_execution("12", "1", "a" * 40)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(profile_summary(root, fixture, "A", execution)["status"], "BLOCKED_PROFILE")
            for entry in profile_schedule("A"):
                path = root / entry["directory"]
                path.mkdir()
                report = ReportFactory(fixture).report(entry["case"])
                report["execution"] = {**execution, "directory": entry["directory"]}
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


class ReportFactory:
    """Synthetic unit reports shaped like the producer; no real workflow claims."""

    def __init__(self, fixture):
        import audit_v42_wave15a as wave
        self.wave = wave
        self.fixture = fixture

    @staticmethod
    def attempt(stage, status, code, **extra):
        return dict(stage=stage, status=status, exit_code=code, timeout_seconds=300,
                    wall_seconds=1.0, cpu_seconds=0.5, peak_rss_kib=2048,
                    disk_bytes=256, disk_before_bytes=128, disk_delta_bytes=128,
                    disk_input_block_ops=0, disk_output_block_ops=2, transfer_bytes=0,
                    disk_metric='logical bytes', memory_metric='wait4 RSS', transfer_metric='RX+TX',
                    **extra)

    def report(self, case):
        report = self.wave.baseline_result(self.fixture, case)
        clients = {}
        for name in CORE:
            spec = {k: self.fixture['assets'][name][k] for k in ('bytes', 'sha256')}
            clients[name] = dict(expected=spec, actual=spec.copy(), match=True)
        parity = 'BASELINE_CLIENT_PARITY'
        p10 = self.fixture['historical_p10']
        p11 = dict(status='applied', removed_addresses='0', mask_sha256=hashlib.sha256(b'').hexdigest())
        guards = dict(P10=dict(status='MATCH', published=p10, replay=p10),
                      P11=dict(status='MATCH', published=p11, replay=p11))
        if self.fixture['role'] != 'core-baseline':
            guards['P11'] = {'status': 'N/A_HISTORICAL'}
        baseline = self.attempt('offline-replay', parity, 0, raw_inputs_unchanged=True,
                                client_assets=copy.deepcopy(clients), guards=guards)
        report.update(status=parity, reason='client parity', asset_bytes_verified=True,
                      tool_digests={n: identity(n.encode()) for n in self.wave.TOOLS},
                      isolation=dict(non_root=True, network_namespace=True, read_only_inputs_source_tools=True),
                      attempts=[baseline], guards=guards, client_assets=clients)
        if case == 'baseline':
            return report
        variant = self.variant(case, clients)
        report.update(status=variant['status'], reason='diagnostic', cutover_gate='NO_GO',
                      baseline_status=parity, baseline_client_assets=clients, client_assets=None,
                      variant_attempts=[variant], delta=copy.deepcopy(variant['delta']),
                      delta_status='PARTIAL' if variant['delta'] is not None else 'NOT_MEASURED')
        if case in self.wave.RESOLVER_CASES:
            report['index'] = self.attempt('bgp-index', 'MEASURED', 0)
        return report

    @staticmethod
    def counts():
        return {af: dict(addresses='0', cidrs=0, intervals=0) for af in ('ipv4', 'ipv6')}

    def difference(self):
        return {af: {key: counts.copy() for key in ('loss', 'gain', 'intersection')}
                for af, counts in self.counts().items()}

    def variant(self, case, clients):
        wave = self.wave
        assets = self.fixture['assets']
        def pin(name):
            return {key: assets[name][key] for key in ('bytes', 'sha256')}

        provenance = dict(baseline_provenance=pin(wave.PROVENANCE), variant_provenance=identity(b'variant'))
        local = 'upstream-downloader-local-transport'
        hook = 'requires_builder_hook'
        partial = 'MEASURED_PARTIAL'
        if case in wave.INTEGRITY_CASES:
            name, mutation = wave.INTEGRITY_CASES[case]
            after = {'flip': b'ac', 'truncate': b'a', 'sidecar': b'0b'}[mutation]
            provenance.update(file=name, mutation=mutation, before=identity(b'ab'), after=identity(after))
            sidecar = case == 'I-sidecar'
            marker = ('ValueError: v2fly checksum sidecar does not match its GeoIP DAT' if sidecar else
                      f'ValueError: invalid raw input or checksum: {name}')
            return self.attempt(local if sidecar else 'reports', 'INTEGRITY_REJECTED', 1,
                                provenance=provenance, rejection_marker=marker, delta=None,
                                **({'actual_network_egress': False} if sidecar else {}))
        if case in wave.RAW_OMISSIONS:
            removed = {name: identity(name.encode()) for name in wave.RAW_OMISSIONS[case]}
            provenance['removed'] = removed
            blocked = 'geoip_RU_v38_pinned_antifilter-ip.lst' if case == 'G' else next(iter(removed))
            return self.attempt('blocked-preparation' if case == 'G' else 'extract', hook, 1,
                                provenance=provenance, blocked_file=blocked, delta=None)
        if case in wave.TRANSPORT_CASES:
            return self.attempt(local, hook, 1, private_path_control=True, actual_network_egress=False,
                                denied_path='dat/by.dat' if case == 'H-by' else 'dat/ru.dat', delta=None)
        if case in wave.RESOLVER_PREP_CASES:
            alias = case == 'F-alias'
            provenance.update(source=wave.RESOLVER_LIVE, samefile=alias, historical=identity(b'hosts'),
                              baseline=identity(b'hosts'), variant=identity(b'hosts' if alias else b''),
                              variant_kind='historical-alias' if alias else 'empty-live-observation')
            return self.attempt('blocked-preparation', partial, 0, provenance=provenance, delta=None,
                                resolver_status='AVAILABLE' if alias else 'EMPTY_FALLBACK_V38_PINNED_BASELINE',
                                prepared_delta={k: self.difference() for k in
                                                ('approved', 'exact-approved', 'resolved-approved')})
        if case in wave.RESOLVER_CASES:
            masks = {key: self.difference() for key in ('P08', 'P09', 'P10', 'P11', 'mandatory')}
            delta = dict(ru=self.difference(), private=self.difference(), masks=masks)
            oracle = dict(status='measured', **copy.deepcopy(delta), active_invariants_pass=True,
                          baseline_mandatory_invariants_pass=True,
                          active_invariants=dict(private=self.counts(), hard=self.counts()),
                          guard_status={key: {'status': 'applied'} for key in
                                        ('global-guard', 'unobserved-ipv6-guard')},
                          baseline_mask_overlaps={k: self.counts() for k in
                                                  ('private', 'mandatory_hard', 'effective_hard', 'P09', 'P10', 'P11')})
            if case == 'F-raw':
                oracle['raw_isolation'] = dict(method='raw-empty-feed-and-blocked-reprepare',
                                               fallback='EMPTY_FALLBACK_V38_PINNED_BASELINE')
            if case == 'L-ris-loss':
                oracle['raw_isolation'] = dict(method='unknown-ris-bundle-no-dump-bytes',
                                               guard_input='explicitly unavailable')
            row = self.attempt('loo-oracle', partial, 0, oracle=oracle, scenario_timeout_seconds=300,
                               oracle_baseline_dat=assets['geoip_RU.dat']['sha256'], delta=delta)
            row['timeout_seconds'] = 660
            return row
        if case in wave.PRIVATE_CASES:
            srs = {k: copy.deepcopy(v) for k, v in clients.items() if '.srs' in k}
            for name in ('geoip_PRIVATE.srs', 'geoip_PRIVATE.srs.sha256sum'):
                srs[name].update(actual=identity(name.encode()), match=False)
            evidence = dict(private=self.difference(), ru_overlap_with_candidate_private=self.counts(),
                            client_assets=srs, srs_compile_decode_interval_parity=True)
            return self.attempt('private-srs', partial, 0, evidence=evidence,
                                delta={'private': copy.deepcopy(evidence['private'])})
        if case == 'J':
            pin = self.fixture['stale_probe']
            day = self.fixture['review_as_of']
            age, expired = wave.stale_age(pin['observed_at'], day, pin['diagnostic_ttl_hours'])
            obs = dict(pin, as_of_utc_date=day, age_seconds_at_utc_midnight=age,
                       expired_under_diagnostic_ttl=expired, variant_provenance=identity(b'observation'))
            return self.attempt('reports', partial, 0, observation=obs, production_ttl_gate_exercised=False, delta=None)
        if case == 'L-ipverse-missing':
            return self.attempt('bgp-index', hook, 1, blocked_file='absent-ipverse.tar.gz', delta=None)
        if case == 'L-fallback':
            counts = dict(exact_prefixes=1, both_exact=1, different_origin_sets=0, ipverse_moas=0,
                          ris_moas=0, ris_low_visibility_only=0, ipverse_only_exact=0, ris_only_exact=0)
            obs = dict(status='available', sha256='b'*64)
            evidence = dict(regional_origin_intervals=self.difference(), ipverse_identity=pin('as-ip-blocks.tar.gz'),
                            selected_asns=10, minimum_ris_peers=5, ipverse_observation_time=None,
                            independent_lineage=None, lineage_status='NOT_ESTABLISHED', freshness_status='NOT_ESTABLISHED',
                            origin_sets={'4': counts, '6': counts}, ris_observations={'4': obs, '6': obs})
            return self.attempt('bgp-fallback-comparison', partial, 0, evidence=evidence, delta=None)
        raise AssertionError(case)


class EvidenceContractTests(unittest.TestCase):
    """Exercise both consumers with one changed report and real fixture identities."""

    fixture_id = '49033687449.1'
    head = 'a' * 40

    def setUp(self):
        import audit_v42_wave15a as wave
        self.wave = wave
        self.fixture = load_fixture(REGISTRY, self.fixture_id)
        self.execution = wave.profile_execution('12', '1', self.head)

    def check_reports(self, case, mutate, *, profile, accept=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if profile:
                target = 'pair-1-variant-cold'
                for entry in self.wave.profile_schedule(case):
                    directory = entry['directory']
                    report = ReportFactory(self.fixture).report(entry['case'])
                    report['execution'] = dict(self.execution, directory=directory)
                    if directory == target:
                        mutate(report)
                    (root / directory).mkdir()
                    (root / directory / 'report.json').write_text(json.dumps(report))
                result = self.wave.profile_summary(root, self.fixture, case, self.execution)
                if accept:
                    self.assertEqual(result['status'], 'PROFILE_COMPLETE_DIAGNOSTIC_NO_GO', result['errors'])
                    self.assertEqual(result['cutover_gate'], 'NO_GO')
                    return
                self.assertEqual(result['status'], 'BLOCKED_PROFILE')
                self.assertTrue(any(e['directory'] == target and e['error'] for e in result['errors']))
            else:
                key = (self.fixture_id, case)
                target = f'wave15a-{self.fixture_id}-{case}'
                report = ReportFactory(self.fixture).report(case)
                report['execution'] = dict(FIXTURE_ID=self.fixture_id, CASE_ID=case,
                                           GITHUB_RUN_ID='12', GITHUB_RUN_ATTEMPT='1', PR_HEAD=self.head)
                mutate(report)
                (root / target).mkdir()
                (root / target / 'report.json').write_text(json.dumps(report))
                result = self.wave.aggregate_reports(root, {key: self.fixture}, '12', '1', self.head)
                if accept:
                    self.assertEqual(result['status'], 'COMPLETE_DIAGNOSTIC_NO_GO', result['errors'])
                    self.assertEqual(result['cutover_gate'], 'NO_GO')
                    return
                self.assertEqual(result['status'], 'BLOCKED_INCOMPLETE')
                self.assertIn(list(key), result['missing'])
                self.assertTrue(any(e['artifact'] == target and e['error'] for e in result['errors']))
            self.assertEqual(result['cutover_gate'], 'NO_GO')

    def test_correctness_baseline_attempts(self):
        for label, change in (
            ('empty', lambda r: r.update(attempts=[])),
            ('exit', lambda r: r['attempts'][0].update(exit_code=1)),
            ('timeout', lambda r: r['attempts'][0].update(status='TIMEOUT')),
            ('nested_mismatch', lambda r: r['attempts'][0]['client_assets'][CORE[0]].update(match=False)),
        ):
            with self.subTest(label=label):
                self.check_reports('baseline', change, profile=False)

    def test_correctness_malformed_client_is_structured(self):
        def change(report):
            report['client_assets'][CORE[0]] = None
        self.check_reports('baseline', change, profile=False)

    def test_integrity_attempts(self):
        def second(report):
            rows = report['variant_attempts']
            rows.append(dict(rows[0], timeout_seconds=600))

        def two_timeouts(report):
            report['variant_attempts'][0].update(status='TIMEOUT', exit_code=-9)
            second(report)

        for profile in (False, True):
            for label, change in (
                ('missing', lambda r: r.pop('variant_attempts')),
                ('empty', lambda r: r.update(variant_attempts=[])),
                ('wrong_type', lambda r: r.update(variant_attempts={})),
                ('mismatch', lambda r: r['variant_attempts'][0].update(status='ERROR')),
                ('timeout', lambda r: r['variant_attempts'][0].update(status='TIMEOUT', exit_code=-9)),
                ('partial_timeout', lambda r: r.update(status='MEASURED_PARTIAL',
                                                      variant_attempts=[dict(r['variant_attempts'][0],
                                                                             status='TIMEOUT', exit_code=-9)])),
                ('bad_retry', second), ('two_timeouts', two_timeouts),
                ('three', lambda r: r.update(variant_attempts=r['variant_attempts'] * 3)),
                ('zero', lambda r: r['variant_attempts'][0].update(exit_code=0)),
                ('boolean', lambda r: r['variant_attempts'][0].update(exit_code=True)),
                ('no_mutation', lambda r: r['variant_attempts'][0].pop('provenance')),
                ('wrong_stage', lambda r: r['variant_attempts'][0].update(stage='extract')),
                ('bad_budget', lambda r: r['variant_attempts'][0].update(timeout_seconds=600)),
                ('delta', lambda r: r.update(delta_status='PARTIAL', delta={'ru': {}})),
            ):
                with self.subTest(profile=profile, label=label):
                    self.check_reports('I-critical', change, profile=profile)

    def test_integrity_disallows_otherwise_accepted_statuses(self):
        for profile in (False, True):
            for status in ('MEASURED_PARTIAL', 'requires_builder_hook'):
                def change(report, status=status):
                    report['status'] = status
                    report['variant_attempts'][0]['status'] = status
                with self.subTest(profile=profile, status=status):
                    self.check_reports('I-critical', change, profile=profile)


    def test_all_scheduled_pairs_and_profile_families(self):
        pairs = self.wave.expected_pairs(REGISTRY)
        self.assertEqual(len(pairs), 47)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for (fid, case), fixture in pairs.items():
                item = ReportFactory(fixture).report(case)
                item['execution'] = dict(FIXTURE_ID=fid, CASE_ID=case, GITHUB_RUN_ID='12',
                                         GITHUB_RUN_ATTEMPT='1', PR_HEAD=self.head)
                path = root / f'wave15a-{fid}-{case}'
                path.mkdir()
                (path / 'report.json').write_text(json.dumps(item))
            result = self.wave.aggregate_reports(root, pairs, '12', '1', self.head)
            self.assertEqual(result['errors'], [])
            self.assertEqual(result['accepted_reports'], 47)
            self.assertEqual(result['cutover_gate'], 'NO_GO')
        for fid, case in pairs:
            if fid == self.fixture_id and case != 'baseline':
                with self.subTest(case=case):
                    self.check_reports(case, lambda r: None, profile=True, accept=True)

    def test_retry_and_oracle_budgets(self):
        def retry(report):
            final = report['variant_attempts'][0]
            first = dict(final, status='TIMEOUT', exit_code=-9, delta=None)
            first.pop('rejection_marker', None)
            first.pop('oracle', None)
            first.pop('oracle_baseline_dat', None)
            final['timeout_seconds'] = 600
            if final['stage'] == 'loo-oracle':
                final.update(timeout_seconds=1260, scenario_timeout_seconds=600)
            report['variant_attempts'] = [first, final]

        def replay_retry(report):
            final = report['attempts'][0]
            first = dict(final, status='TIMEOUT', exit_code=-9, client_assets=None)
            first.pop('guards')
            final['timeout_seconds'] = 600
            report['attempts'] = [first, final]

        def invalid_retry(report):
            retry(report)
            report['variant_attempts'][0]['delta'] = {}

        def hook(report):
            report.update(status='requires_builder_hook', delta=None, delta_status='NOT_MEASURED')
            report['variant_attempts'][0].update(status=report['status'], delta=None,
                oracle={'status': report['status'], 'reason': 'service overlay requires observed BGP for every reviewed ASN'})

        for profile in (False, True):
            for case in ('I-critical', 'F-raw'):
                self.check_reports(case, retry, profile=profile, accept=True)
            self.check_reports('A', replay_retry, profile=profile, accept=True)
            self.check_reports('I-critical', invalid_retry, profile=profile)
            self.check_reports('L-ris-loss', hook, profile=profile, accept=True)

    def test_case_specific_evidence(self):
        for profile in (False, True):
            for case, key in [('A', 'blocked_file'), ('G', 'provenance'), ('H-ru', 'private_path_control'),
                              ('H-by', 'denied_path'), ('I-sidecar', 'rejection_marker'),
                              ('I-critical', 'rejection_marker'), ('F-no-alias', 'prepared_delta'),
                              ('F-alias', 'resolver_status'), ('F-materialized', 'oracle_baseline_dat'),
                              ('F-raw', 'oracle'), ('K-built-in', 'evidence'), ('K-iana-only', 'delta'),
                              ('L-fallback', 'evidence'), ('L-ipverse-missing', 'blocked_file'), ('J', 'observation')]:
                with self.subTest(case=case, key=key, profile=profile):
                    self.check_reports(case, lambda r, k=key: r['variant_attempts'][0].pop(k), profile=profile)

    def test_inconsistent_nested_evidence(self):
        for profile in (False, True):
            for case, change in (
                ('F-raw', lambda r: r['index'].update(exit_code=1)),
                ('F-raw', lambda r: r['variant_attempts'][0].update(timeout_seconds=300)),
                ('F-raw', lambda r: r['variant_attempts'][0]['oracle']['masks'].pop('P08')),
                ('F-alias', lambda r: r['variant_attempts'][0]['provenance'].update(samefile=False)),
                ('K-built-in', lambda r: r['delta']['private']['ipv4']['gain'].update(addresses='1')),
                ('K-iana-only', lambda r: r['variant_attempts'][0]['evidence'].update(client_assets={})),
                ('I-critical', lambda r: r['variant_attempts'][0].update(rejection_marker='unrelated failure')),
                ('I-truncation', lambda r: r['variant_attempts'][0]['provenance'].update(after=identity(b'cd'))),
                ('I-same-length', lambda r: r['variant_attempts'][0]['provenance'].update(after=identity(b'ab'))),
                ('H-by', lambda r: r['variant_attempts'][0].update(actual_network_egress=True)),
                ('A', lambda r: r['attempts'][0].update(raw_inputs_unchanged=False)),
                ('A', lambda r: r['attempts'][0].update(exit_code=False)),
                ('A', lambda r: r['attempts'][0].update(guards=None)),
                ('A', lambda r: r.update(cutover_gate='GO')),
                ('A', lambda r: r.update(attempts=[])),
                ('A', lambda r: r.update(attempts=[{'status': 'BASELINE_CLIENT_PARITY'}])),
                ('A', lambda r: r.update(variant_attempts=[None])),
            ):
                with self.subTest(case=case, profile=profile, mutation=change.__code__.co_firstlineno):
                    self.check_reports(case, change, profile=profile)

    def test_producer_records_only_observed_integrity_refusal(self):
        from unittest.mock import patch
        wave = self.wave
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / 'baseline'
            baseline.mkdir()
            (baseline / 'v2fly-geoip.dat').write_bytes(b'fixture')
            (baseline / 'v2fly-geoip.dat.sha256sum').write_text('1' * 64)
            (baseline / wave.PROVENANCE).write_text('test provenance')
            marker = 'ValueError: v2fly checksum sidecar does not match its GeoIP DAT'
            for i, (line, code, status) in enumerate(((marker, 1, 'INTEGRITY_REJECTED'),
                                                       ('unrelated error', 1, 'ERROR'), (marker, 0, 'NO_GO'))):
                work = root / str(i)
                work.mkdir()

                def measure(command, cwd, log, seconds, text=line, exit_code=code):
                    log.write_text(text + '\n')
                    return dict(exit_code=exit_code, status='EXITED')

                with patch.object(wave, '_measure', measure):
                    result, = wave.execute_integrity_or_transport('I-sidecar', baseline, work)
                self.assertEqual(result['status'], status)
                if status == 'INTEGRITY_REJECTED':
                    self.assertEqual(result['rejection_marker'], marker)
                else:
                    self.assertNotIn('rejection_marker', result)

    def test_incomplete_legacy_summaries_are_not_evidence(self):
        def omit_nested_fields(report):
            final = report['attempts'][-1]
            for field in ('raw_inputs_unchanged', 'client_assets', 'guards'):
                final.pop(field)
        self.check_reports('A', omit_nested_fields, profile=True)
        self.check_reports('baseline', lambda r: r.update(attempts=[], guards=None), profile=False)

    def test_typed_nested_values_and_boundary_metrics(self):
        for profile in (False, True):
            def boundary(report):
                report['variant_attempts'][0].update(wall_seconds=0, cpu_seconds=0.0, peak_rss_kib=0,
                                                     disk_bytes=0, disk_before_bytes=1, disk_delta_bytes=-1)
            self.check_reports('A', boundary, profile=profile, accept=True)
            self.check_reports('K-built-in', lambda r: r['delta']['private']['ipv4']['gain'].update(cidrs=False),
                               profile=profile)
            self.check_reports('A', lambda r: r['attempts'][0]['client_assets'][CORE[0]].update(match=1),
                               profile=profile)
            self.check_reports('I-critical', lambda r: r['variant_attempts'][0].update(exit_code=-9), profile=profile)
            self.check_reports('F-raw', lambda r: r['variant_attempts'][0]['oracle'].pop('guard_status'),
                               profile=profile)

    def test_invalid_metrics_both_consumers(self):
        for profile in (False, True):
            for field, value in [('wall_seconds', float('nan')), ('cpu_seconds', float('inf')),
                                 ('disk_bytes', True), ('transfer_bytes', None), ('peak_rss_kib', -1)]:
                with self.subTest(field=field, profile=profile):
                    self.check_reports('A', lambda r, k=field, v=value: r['attempts'][0].update({k: v}), profile=profile)


if __name__ == "__main__":
    unittest.main()
