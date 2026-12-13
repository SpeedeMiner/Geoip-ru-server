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


if __name__ == "__main__":
    unittest.main()
