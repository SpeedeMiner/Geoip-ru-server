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
        self.assertEqual(rows["ipverse-raw"], {"status": "not_isolated"})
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
            parser = loo.b.parse_blocked_base
            mandatory = loo.priority.read_mandatory

            def fake_builder(*, observe):
                self.assertNotEqual(Path.cwd(), root)
                self.assertEqual(os.environ["V42_PIPELINE_MODE"], "v42")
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


if __name__ == "__main__":
    unittest.main()
