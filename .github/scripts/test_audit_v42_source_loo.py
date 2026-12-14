"""Synthetic, offline tests for the audit-only v42 LOO adapter."""
from contextlib import redirect_stderr, redirect_stdout
import io
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import audit_v42_source_loo as loo


def nets(*items):
    return {ipaddress.ip_network(item) for item in items}


def stages(ru, *, private=None, hard=None, guard=None):
    return {"P01": private or set(), "P08": hard or set(),
            "P09": set(), "P10": guard or set(), "P11": set(), "P12": ru,
            "mandatory": hard or set(), "output_sha256": "pinned",
            "global-guard": {"status": "applied"},
            "unobserved-ipv6-guard": {"status": "applied"}}


def fixture(root):
    (root / loo.EXACT).write_text(
        "192.0.2.1/32 # sources=reviewed-rkn-ip-record\n"
        "192.0.2.2/32 # sources=reviewed-rkn-ip-record,antifilter-subnet.lst\n",
        encoding="utf-8",
    )
    (root / loo.RESOLVED).write_text("192.0.2.3/32\n", encoding="utf-8")
    (root / loo.BLOCKED).write_text("192.0.2.1/32\n192.0.2.2/32\n192.0.2.3/32\n",
                                  encoding="utf-8")


class ExactDeltaTests(unittest.TestCase):
    def test_partial_cidr_and_ipv6_exact_counts(self):
        full = nets("192.0.2.0/24", "2001:db8::/64")
        other = nets("192.0.2.0/25", "198.51.100.1/32",
                     "2001:db8::/65", "2001:db9::1/128")
        row = loo.difference(full, other)
        self.assertEqual(row["ipv4"]["loss"], {"intervals": 1, "cidrs": 1, "addresses": "128"})
        self.assertEqual(row["ipv4"]["gain"]["addresses"], "1")
        self.assertEqual(row["ipv4"]["intersection"]["addresses"], "128")
        self.assertEqual(row["ipv6"]["loss"]["addresses"], str(2**63))
        self.assertEqual(row["ipv6"]["gain"]["addresses"], "1")
        self.assertEqual(row["ipv6"]["intersection"]["addresses"], str(2**63))
        # Equivalent adjacent prefixes must have zero exact delta.
        equal = loo.difference(nets("192.0.2.0/24"),
                               nets("192.0.2.0/25", "192.0.2.128/25"))
        self.assertEqual(equal["ipv4"]["loss"]["addresses"], "0")
        self.assertEqual(equal["ipv4"]["gain"]["addresses"], "0")

    def test_fixed_and_active_invariants(self):
        full = stages(nets("192.0.2.0/25"), private=nets("10.0.0.0/8"),
                      hard=nets("192.0.2.128/25"), guard=nets("198.51.100.0/24"))
        hypothetical = stages(nets("192.0.2.0/24", "10.0.0.1/32", "198.51.100.1/32"))
        row = loo.compare(full, hypothetical)
        self.assertTrue(row["active_invariants_pass"])
        self.assertFalse(row["baseline_mandatory_invariants_pass"])
        self.assertEqual(row["baseline_mask_overlaps"]["private"]["ipv4"]["addresses"], "1")
        self.assertEqual(row["baseline_mask_overlaps"]["mandatory_hard"]["ipv4"]["addresses"], "128")
        self.assertEqual(row["baseline_mask_overlaps"]["P10"]["ipv4"]["addresses"], "1")
        hypothetical["mandatory"] = full["mandatory"]
        self.assertFalse(loo.compare(full, hypothetical)["active_invariants_pass"])

    def test_evaluate_roles_pin_failure_and_unavailable(self):
        calls = []
        full = stages(nets("192.0.2.0/24"), hard=nets("198.51.100.1/32"))

        def run(source):
            calls.append(source)
            if source == "rir-decision":
                return stages(nets("192.0.2.0/25"), hard=full["mandatory"])
            if source == "global-guard":
                return stages(full["P12"] | nets("198.51.100.1/32"))
            if source == "ipsum":
                raise ValueError("private raw CIDR 192.0.2.0/24")
            return full

        _, result = loo.evaluate(run, ["rir-decision", "hydra", "global-guard",
                                       "ipverse-raw", "ipsum"], expected_sha="pinned")
        rows = result["sources"]
        self.assertEqual(loo.SOURCES["rir-decision"][0], "decision")
        self.assertEqual(loo.SOURCES["hydra"][0], "advisory")
        self.assertEqual(loo.SOURCES["global-guard"][0], "guard")
        self.assertEqual(rows["rir-decision"]["ru"]["ipv4"]["loss"]["addresses"], "128")
        self.assertEqual(rows["hydra"]["ru"]["ipv4"]["loss"]["addresses"], "0")
        self.assertEqual(rows["global-guard"]["ru"]["ipv4"]["gain"]["addresses"], "1")
        self.assertFalse(rows["global-guard"]["baseline_mandatory_invariants_pass"])
        self.assertEqual(rows["ipverse-raw"]["status"], "requires_builder_hook")
        self.assertIn("nonempty archive", rows["ipverse-raw"]["reason"])
        self.assertNotIn("ipverse-raw", calls)
        self.assertEqual(rows["ipsum"], {"status": "error", "error_type": "ValueError"})
        self.assertNotIn("192.0.2.0/24", json.dumps(result))
        self.assertEqual(rows["hydra"]["memory_metric"], "unavailable")
        with self.assertRaisesRegex(ValueError, "pinned"):
            loo.evaluate(run, [], expected_sha="different")
        leaking = stages(nets("10.0.0.1/32"), private=nets("10.0.0.0/8"))
        with self.assertRaisesRegex(ValueError, "invariants"):
            loo.evaluate(lambda _: leaking, [], expected_sha="pinned")


class IsolationTests(unittest.TestCase):
    def test_multi_provenance_preserved(self):
        text = ("# comment\n192.0.2.1/32 # sources=reviewed-rkn-ip-record\n"
                "192.0.2.2/32 # sources=reviewed-rkn-ip-record,antifilter-subnet.lst\n")
        result = loo.omit_provenance(text, "reviewed-rkn-ip-record")
        self.assertEqual(result, "# comment\n192.0.2.2/32 # sources=antifilter-subnet.lst\n")

    def test_real_loader_hooks_and_no_workspace_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "snapshot"
            root.mkdir()
            fixture(root)
            before = {p.name: p.read_bytes() for p in root.iterdir()}
            cwd, env, argv = Path.cwd(), dict(os.environ), list(sys.argv)
            original_tempdir = tempfile.tempdir
            private_paths = []
            parser = loo.b.parse_blocked_base
            mandatory = loo.priority.read_mandatory

            def fake_builder(*, observe):
                self.assertNotEqual(Path.cwd(), root)
                self.assertEqual(os.environ["V42_PIPELINE_MODE"], "v42")
                self.assertEqual(Path(tempfile.gettempdir()), Path(os.environ["TMPDIR"]))
                for key in ("HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
                            "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"):
                    directory = Path(os.environ[key])
                    self.assertTrue(directory.is_dir())
                    self.assertFalse(directory.is_relative_to(root))
                    self.assertFalse((directory / "marker").exists())
                    (directory / "marker").write_text("private")
                    private_paths.append(directory)
                self.assertEqual(loo.b.parse_blocked_base(Path(loo.EXACT)), nets("192.0.2.2/32"))
                self.assertEqual(loo.b.parse_blocked_base(Path(loo.BLOCKED)),
                                 nets("192.0.2.2/32", "192.0.2.3/32"))
                self.assertEqual(loo.priority.read_mandatory(Path(loo.EXACT), set()), set())
                Path("v41-global-pre-guard.dat").write_bytes(b"scratch only")
                observe({"P01": set()})
                observe({"P08": nets("192.0.2.2/32"), "P09": set(), "P10": set(),
                         "P11": set(), "P12": nets("192.0.2.1/32")})
                self.fail("counterfactual must stop at final policy observer")

            with patch.object(loo.policy, "main", side_effect=fake_builder), \
                    patch.object(loo.b, "read_telegram_feed", return_value=set()):
                result = loo.run_policy(root, "reviewed-rkn", "2026-12-10")
            self.assertEqual(result["P12"], nets("192.0.2.1/32"))
            self.assertEqual(result["mandatory"], set())
            self.assertEqual(before, {p.name: p.read_bytes() for p in root.iterdir()})
            self.assertEqual(Path.cwd(), cwd)
            self.assertEqual(dict(os.environ), env)
            self.assertEqual(tempfile.tempdir, original_tempdir)
            self.assertTrue(private_paths)
            self.assertFalse(any(path.exists() for path in private_paths))
            self.assertEqual(sys.argv, argv)
            self.assertIs(loo.b.parse_blocked_base, parser)
            self.assertIs(loo.priority.read_mandatory, mandatory)

    def test_advisory_and_guard_hooks_restore_after_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture(root)
            original = {"hydra-direct": nets("192.0.2.0/24"),
                        "hydra-whitelist": nets("198.51.100.0/24")}
            with loo.working_directory(root), \
                    patch.object(loo.b, "parse_hydra_direct_whitelist", return_value=original) as loader:
                with self.assertRaises(RuntimeError):
                    with loo.scenario_hooks("hydra", {}):
                        self.assertEqual(loo.b.parse_hydra_direct_whitelist(Path("hydra-geoip.dat")),
                                         {"hydra-direct": set(), "hydra-whitelist": set()})
                        raise RuntimeError("synthetic error")
                self.assertIs(loo.b.parse_hydra_direct_whitelist, loader)
                self.assertEqual(loader.call_count, 1)
                self.assertEqual(original["hydra-direct"], nets("192.0.2.0/24"))
            with loo.working_directory(root), \
                    patch.object(loo.global_guard, "compute", return_value=(nets("192.0.2.0/24"), {})) as compute:
                state = {}
                with loo.scenario_hooks("global-guard", state):
                    self.assertEqual(loo.global_guard.compute(), (set(), {"status": "omitted"}))
                self.assertIs(loo.global_guard.compute, compute)
                compute.assert_not_called()
                self.assertEqual(state["global-guard"], {"status": "omitted"})


class RawIsolationTests(unittest.TestCase):
    def test_ipresolve_real_reprepare_preserves_history_and_shared_workspace(self):
        with tempfile.TemporaryDirectory() as temp:
            root, scratch = Path(temp) / "root", Path(temp) / "scratch"
            root.mkdir()

            def hosts(offset):
                base = int(ipaddress.ip_address("198.18.0.0")) + offset
                return "".join(f"{ipaddress.ip_address(base + i)}/32\n" for i in range(1000))

            inputs = loo.BLOCKED_INPUTS
            contents = {
                "ip-list": hosts(0),
                "ipresolve": hosts(2048) + "2001:db8:1::1/128\n",
                "baseline": hosts(4096) + "198.18.8.0/32\n",
                "historical-ip-list": hosts(4096),
                "historical-ipresolve": hosts(4096) + "198.18.8.0/32\n",
                "historical-subnet": "203.0.113.0/24\n",
                "subnet": "203.0.113.0/24\n",
                "community": "# no candidate\n", "refilter": "# no candidate\n",
                "confirmed-ip-records": "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n",
            }
            for key, value in contents.items():
                path = root / inputs[key]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value, encoding="utf-8")
            with loo.working_directory(root), patch.object(sys, "argv", loo.blocked_argv()), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(loo.blocked_prepare.main(), 0)
            original = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            with patch.object(loo, "readonly", return_value=True):
                loo.workspace(root, scratch)
            with loo.working_directory(scratch), redirect_stdout(io.StringIO()):
                result = loo.prepare_ipresolve()
                self.assertEqual(result["fallback"], "EMPTY_FALLBACK_V38_PINNED_BASELINE")
                self.assertEqual(Path(inputs["ipresolve"]).read_bytes(), b"")
                self.assertFalse(Path(inputs["ipresolve"]).is_symlink())
                self.assertEqual(Path(loo.EXACT).read_bytes(), original[Path(loo.EXACT)])
                before = loo.b.parse_blocked_base(root / loo.RESOLVED)
                after = loo.b.parse_blocked_base(Path(loo.RESOLVED))
                delta = loo.difference(before, after)
                self.assertEqual(delta["ipv4"]["loss"]["addresses"], "999")
                self.assertEqual(delta["ipv6"]["loss"]["addresses"], "1")
                self.assertIn(ipaddress.ip_network("198.18.8.0/32"), after)
            self.assertEqual(original, {p.relative_to(root): p.read_bytes()
                                        for p in root.rglob("*") if p.is_file()})

    def test_iana_retained_family_reextract_and_no_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root, scratch = Path(temp) / "root", Path(temp) / "scratch"
            root.mkdir()
            for name in (*loo.IANA_FILES.values(), loo.IANA_PRIVATE, loo.IANA_REACHABLE):
                (root / name).write_text("original", encoding="utf-8")
            (root / "normalized").mkdir()
            (root / "normalized" / "manifest.json").write_text("original", encoding="utf-8")
            with patch.object(loo, "readonly", return_value=True):
                loo.workspace(root, scratch)

            def extract(command, **kwargs):
                self.assertEqual(command[1:], ["extract", ".", "normalized"])
                self.assertTrue(kwargs["check"])
                self.assertFalse(Path(loo.IANA_FILES[4]).exists())
                self.assertFalse(Path("normalized").exists())
                self.assertIn("2001:db8::/32", Path(loo.IANA_PRIVATE).read_text())
                self.assertIn("2001:db8:1::/48", Path(loo.IANA_REACHABLE).read_text())
                Path("normalized").mkdir()

            with loo.working_directory(scratch), \
                    patch.object(loo.iana, "read_required_registry",
                                 return_value=(nets("2001:db8::/32"), nets("2001:db8:1::/48"))) as read, \
                    patch.object(loo.subprocess, "run", side_effect=extract), \
                    patch.object(loo, "reports") as validate:
                result = loo.prepare_iana(4, Path("/pinned/go"))
                read.assert_called_once_with(Path(loo.IANA_FILES[6]), 6)
                validate.assert_called_once_with(Path("normalized"))
                self.assertEqual(result["omitted_family"], 4)
            self.assertEqual((root / loo.IANA_FILES[4]).read_text(), "original")
            self.assertEqual((root / loo.IANA_PRIVATE).read_text(), "original")
            self.assertEqual((root / "normalized" / "manifest.json").read_text(), "original")

    def test_empty_rir_header_and_provenance_do_not_claim_downloaded(self):
        with tempfile.TemporaryDirectory() as temp:
            root, scratch = Path(temp) / "root", Path(temp) / "scratch"
            root.mkdir()
            name = loo.RIR_FILES[0]
            original = "2|afrinic|20261210|1|20261210|20261210|+0000\nafrinic|ZZ|ipv6|2001:db8::|32|20261210|allocated\n"
            (root / name).write_text(original)
            (root / loo.PROVENANCE).write_text(
                "LOCAL_FILE\tSTATUS\tBYTES\tSHA256\n" + name + "\tdownloaded\t1\told\n")
            with patch.object(loo, "readonly", return_value=True):
                loo.workspace(root, scratch)
            with loo.working_directory(scratch):
                loo.omit_rir_records(Path(name), "afrinic")
                loo.mark_rir_omitted(name)
                self.assertNotIn("2001:db8", Path(name).read_text())
                self.assertIn("2|afrinic|20261210|0|", Path(name).read_text())
                self.assertIn("afrinic|*|ipv6|*|0|summary", Path(name).read_text())
                self.assertIn("\taudit_omitted\t", Path(loo.PROVENANCE).read_text())
                self.assertIn(loo.digest(Path(name)), Path(loo.PROVENANCE).read_text())
            self.assertEqual((root / name).read_text(), original)
            self.assertIn("\tdownloaded\t", (root / loo.PROVENANCE).read_text())

    def test_ris_unknown_bundle_replaces_both_paths_without_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root, scratch = Path(temp) / "root", Path(temp) / "scratch"
            root.mkdir()
            directory = root / "ris"
            directory.mkdir()
            manifest = directory / "riswhois-manifest.json"
            dump = directory / "riswhoisdump.IPv6.gz"
            dump.write_bytes(b"synthetic fixture")
            meta = {"schema": 1, "min_peers_seeing": 5, "ipverse_sha256": "a" * 64,
                    "policy_sha256": "b" * 64, "sources": {
                        "4": {"url": loo.riswhois.URLS[4], "status": "unknown"},
                        "6": {"url": loo.riswhois.URLS[6], "status": "available",
                              "bytes": dump.stat().st_size, "sha256": loo.digest(dump)}}}
            manifest.write_text(json.dumps(meta))
            with loo.tarfile.open(directory / loo.RIS, "w:gz") as archive:
                for path in (manifest, dump):
                    archive.add(path, arcname=path.name)
            (root / loo.RIS).write_bytes((directory / loo.RIS).read_bytes())
            original = (root / loo.RIS).read_bytes()
            with patch.object(loo, "readonly", return_value=True):
                loo.workspace(root, scratch)
            with loo.working_directory(scratch), patch.object(loo.subprocess, "run") as run:
                result, index = loo.prepare_ris(Path("/pinned/go"), Path("/shared/index"))
                self.assertEqual(result["method"], "unknown-ris-bundle-no-dump-bytes")
                self.assertEqual(index, scratch / "audit-bgp-index")
                self.assertFalse(Path("ris/riswhoisdump.IPv6.gz").exists())
                counterfactual = loo.riswhois.verify_bundle(Path(loo.RIS))
                self.assertEqual([row["status"] for row in counterfactual["sources"].values()],
                                 ["unknown", "unknown"])
                command = run.call_args.args[0]
                self.assertNotIn("--ris-ipv6", command)
                self.assertNotIn("--ris-ipv4", command)
            self.assertEqual((root / loo.RIS).read_bytes(), original)
            self.assertEqual(dump.read_bytes(), b"synthetic fixture")

    def test_raw_scenario_delta_and_builder_gate_parallel_order(self):
        full = stages(nets("192.0.2.0/24", "2001:db8::/64"))

        def run(source):
            if source == "raw:delegated-ripencc-latest":
                return {"requires_builder_hook": "RIR registry gate"}
            if source:
                return {**stages(nets("192.0.2.0/25", "198.51.100.1/32",
                                      "2001:db8::/65", "2001:db9::1/128")),
                        "raw_isolation": {"method": "synthetic raw omission"}}
            return full

        _, report = loo.evaluate(run, ["raw:delegated-ripencc-latest", "iana-v4",
                                       "antifilter-ip-raw"], expected_sha="pinned", workers=2)
        rows = report["sources"]
        self.assertEqual(list(rows), sorted(rows))
        self.assertEqual(rows["iana-v4"]["ru"]["ipv4"]["loss"]["addresses"], "128")
        self.assertEqual(rows["iana-v4"]["ru"]["ipv4"]["gain"]["addresses"], "1")
        self.assertEqual(rows["iana-v4"]["ru"]["ipv6"]["loss"]["addresses"], str(2**63))
        self.assertEqual(rows["iana-v4"]["ru"]["ipv6"]["gain"]["addresses"], "1")
        for source in ("raw:delegated-ripencc-latest", "antifilter-ip-raw"):
            self.assertEqual(rows[source]["status"], "requires_builder_hook")
            self.assertNotIn("ru", rows[source])
        self.assertEqual(len(loo.RAW_SOURCES), 13)

    def test_unexpected_preparer_failure_is_not_a_builder_hook(self):
        result = loo.subprocess.CompletedProcess([], 1, "", "unexpected failure")
        with patch.object(loo.subprocess, "run", return_value=result), redirect_stderr(io.StringIO()):
            with self.assertRaises(loo.subprocess.CalledProcessError):
                loo.script_command("preparer.py", gate_prefixes=("known gate:",))
        result = loo.subprocess.CompletedProcess([], 1, "", "known gate: details")
        with patch.object(loo.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(loo.BuilderHookRequired, "known gate:"):
                loo.script_command("preparer.py", gate_prefixes=("known gate:",))


class ProcessTests(unittest.TestCase):
    def test_workspace_writes_are_private(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "snapshot"
            root.mkdir()
            (root / "input.txt").write_text("original")
            (root / "normalized").mkdir()
            (root / "normalized" / "manifest.json").write_text("original")
            (root / "v41-global-pre-guard.dat").write_text("original")
            left, right = Path(temp) / "left", Path(temp) / "right"
            loo.workspace(root, left)
            loo.workspace(root, right)
            (left / "input.txt").write_text("changed")
            (left / "normalized" / "manifest.json").write_text("changed")
            (left / "v41-global-pre-guard.dat").write_text("changed")
            self.assertEqual((root / "input.txt").read_text(), "original")
            self.assertEqual((right / "normalized" / "manifest.json").read_text(), "original")
            self.assertEqual((root / "v41-global-pre-guard.dat").read_text(), "original")
            self.assertFalse((right / "v41-global-pre-guard.dat").exists())

    def test_timeout_and_redacted_stderr(self):
        with tempfile.TemporaryDirectory() as temp:
            result = Path(temp) / "state.json"
            command = [sys.executable, "-u", "-c",
                       "import sys,time; print('failure 192.0.2.1/32', file=sys.stderr); time.sleep(30)"]
            with self.assertRaises(loo.ScenarioFailure) as caught:
                loo.run_child(command, result, 0.5)
            row = caught.exception.row
            self.assertEqual(row["status"], "timeout")
            self.assertNotIn("192.0.2.1", json.dumps(row))
            self.assertIn("failure", json.dumps(row))
            self.assertLess(row["wall_seconds"], 5)

    def test_parallel_process_results_order_progress_and_output(self):
        full = stages(nets("192.0.2.0/24"))
        with tempfile.TemporaryDirectory() as temp:
            def runner(source):
                with tempfile.TemporaryDirectory(dir=temp) as child:
                    result = Path(child) / "state.json"
                    loo.write_state(result, full)
                    command = [sys.executable, "-c", "import time; time.sleep(" +
                               ("0.15" if source == "hydra" else "0.01") + ")"]
                    return loo.run_child(command, result, 5)

            err, out = io.StringIO(), io.StringIO()
            with redirect_stderr(err), redirect_stdout(out):
                _, report = loo.evaluate(None, ["w1zardz-ru", "hydra"], expected_sha="pinned",
                                         workers=2, run_measured=runner)
                loo.emit(report, None)
            self.assertEqual(list(json.loads(out.getvalue())["sources"]), ["hydra", "w1zardz-ru"])
            self.assertIn("START baseline", err.getvalue())
            self.assertIn("DONE hydra status=measured", err.getvalue())
            self.assertIn("DONE w1zardz-ru status=measured", err.getvalue())
            output = Path(temp) / "report.json"
            loo.emit(report, output)
            self.assertEqual(json.loads(output.read_text()), json.loads(out.getvalue()))

    def test_baseline_fail_fast(self):
        calls = []

        def runner(source):
            calls.append(source)
            return stages(nets("192.0.2.0/24")), {}

        with self.assertRaisesRegex(ValueError, "pinned"):
            loo.evaluate(None, ["hydra", "w1zardz-ru"], expected_sha="wrong",
                         workers=2, run_measured=runner)
        self.assertEqual(calls, [None])


class GoShadowTests(unittest.TestCase):
    def test_native_snapshot_binds_inputs_without_serializing_policy_decisions(self):
        shadow = loo.shadow
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = root / "index"
            index.mkdir()
            registry = root / "data"
            registry.mkdir()
            for parent, names in ((root, shadow.REPLAY_FILES.values()), (registry, shadow.REGISTRIES.values()),
                                  (index, shadow.INDEX_FILES)):
                for name in names:
                    (parent / name).write_text(name, encoding="ascii")
            output = root / "bindings.json"
            with patch.object(shadow, "DATA", registry):
                shadow.bind_snapshot(root, index, "2026-12-14", output)
            result = json.loads(output.read_text(encoding="ascii"))
            self.assertEqual(result["as_of"], "2026-12-14")
            files = result["files"]
            self.assertEqual(files["ipverse"]["sha256"], loo.digest(root / "as-ip-blocks.tar.gz"))
            self.assertEqual(files["index-manifest.json"]["path"], str(index / "index-manifest.json"))
            self.assertNotIn("ris4", files)


class FrozenLOOTests(unittest.TestCase):
    def test_complete_rows_and_interval_digest_are_bound(self):
        import hashlib

        report = {
            "schema": "v42-policy-shadow-materialized-v1", "status": "measured",
            "baseline": {"case": "baseline", "status": "measured",
                         "stages": {"P12": {"interval_sha256": "a", "ipv4_addresses": "1"}}},
            "scenarios": [{"case": "retired", "status": "retired"},
                          {"case": "active", "status": "measured",
                           "deltas": {"P12": {"gain": {"interval_sha256": "b"}}}}],
        }
        sources = ["active", "retired"]
        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp)
            tsv = loo.canonical_loo_tsv(report, sources)
            self.assertEqual([line.split(b"\t")[0] for line in tsv.splitlines()],
                             [b"case", b"active", b"baseline", b"retired"])
            (golden / "expected_loo.tsv").write_bytes(tsv)
            metadata = {"expected_loo_sha256": hashlib.sha256(tsv).hexdigest()}
            loo.verify_loo_golden(report, sources, golden, metadata)
            report["scenarios"].reverse()
            report["timings"] = {"baseline_ns": 42}
            loo.verify_loo_golden(report, sources, golden, metadata)
            report["baseline"]["stages"]["P12"]["interval_sha256"] = "c"
            with self.assertRaisesRegex(ValueError, "golden LOO mismatch: baseline"):
                loo.verify_loo_golden(report, sources, golden, metadata)
            report["scenarios"].pop()
            with self.assertRaisesRegex(ValueError, "incomplete"):
                loo.verify_loo_golden(report, sources, golden, metadata)
            (golden / "expected_loo.tsv").write_bytes(tsv + b"corrupt")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                loo.verify_loo_golden(report, sources, golden, metadata)


class WorkflowExecutionMetadataTests(unittest.TestCase):
    def test_go_only_never_claims_client_parity_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            gman = Path(tmp) / "manifest.v1.json"
            gman.write_text(json.dumps({
                "snapshot_id": "48506923416.1",
                "run_id": 49316883739,
                "client_parity": True,
            }), encoding="utf-8")
            meta = loo.build_execution_metadata(
                mode="loo",
                exit_code=0,
                snapshot_tag="geoip-v41-snapshot-48506923416.1",
                release_sha="a" * 40,
                manifest_sha256="b" * 64,
                run_id="12345",
                head_sha="c" * 40,
                compare_client_verified=None,
                golden_manifest_path=gman,
            )
            self.assertIsNone(meta["client_parity"])
            self.assertIsNot(meta["client_parity"], True)
            self.assertEqual(meta["client_parity_status"], "not_measured_in_go_only")
            self.assertEqual(meta["client_parity_mode"], "deferred_to_full_ab")
            self.assertEqual(
                meta["historical_client_parity_ref"],
                "testdata/golden/48506923416.1/manifest.v1.json#run_id=49316883739",
            )

    def test_full_ab_derives_client_parity_strictly(self):
        ok_meta = loo.build_execution_metadata(
            mode="full-ab",
            exit_code=0,
            snapshot_tag="geoip-v41-snapshot-48506923416.1",
            release_sha="a" * 40,
            manifest_sha256="b" * 64,
            run_id="12345",
            head_sha="c" * 40,
            compare_client_verified=True,
        )
        self.assertIs(ok_meta["client_parity"], True)
        self.assertEqual(ok_meta["client_parity_status"], "verified")
        self.assertEqual(ok_meta["client_parity_mode"], "full_ab_compare_client")

        for val in (False, None):
            fail_meta = loo.build_execution_metadata(
                mode="full-ab",
                exit_code=2,
                snapshot_tag="geoip-v41-snapshot-48506923416.1",
                release_sha="a" * 40,
                manifest_sha256="b" * 64,
                run_id="12345",
                head_sha="c" * 40,
                compare_client_verified=val,
            )
            self.assertIs(fail_meta["client_parity"], False)
            self.assertEqual(fail_meta["client_parity_status"], "failed")
            self.assertEqual(fail_meta["client_parity_mode"], "full_ab_compare_client")

    def test_workflow_yaml_go_only_does_not_hardcode_client_parity_true(self):
        import yaml

        wf_path = Path(__file__).resolve().parents[1] / "workflows" / "v42-audit-source-loo.yml"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        steps = {s["name"]: s for s in wf["jobs"]["source-loo"]["steps"]}

        go_only_run = steps["Run geoip-ctl replay, audit-loo, and verify-golden offline"]["run"]
        self.assertNotIn('"client_parity": True', go_only_run)
        self.assertIn("build_execution_metadata(", go_only_run)
        self.assertIn('mode="loo"', go_only_run)
        self.assertIn('--compare-intervals "$reference" --out-dir "$go_replay_out"', go_only_run)
        self.assertIn('replay-index-comparison.json', go_only_run)
        self.assertIn('if changed or missing:', go_only_run)
        self.assertIn('native-replay-loo.json', go_only_run)
        self.assertNotIn("if", steps["Run geoip-ctl replay, audit-loo, and verify-golden offline"])
        artifacts = steps["Upload compact LOO evidence"]["with"]["path"]
        for name in ("native-replay-loo.json", "verify-golden.json",
                     "replay-interval-comparison.json", "replay-index-comparison.json"):
            self.assertIn(name, artifacts)

        replay_run = steps["Replay in separate network namespace and verify client parity"]["run"]
        self.assertIn("LOO_CLIENT_PARITY_VERIFIED", replay_run)
        self.assertIn("compare_client_rc", replay_run)

        full_ab_run = steps["Run all source LOO scenarios offline (full-ab Python oracle)"]["run"]
        self.assertNotIn('"client_parity": True', full_ab_run)
        self.assertIn("LOO_CLIENT_PARITY_VERIFIED", full_ab_run)
        self.assertIn("build_execution_metadata(", full_ab_run)
        self.assertIn('mode="full-ab"', full_ab_run)


if __name__ == "__main__":
    unittest.main()
