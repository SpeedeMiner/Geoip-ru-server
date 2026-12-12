"""Offline P7 integration: real P6 fixtures; no public network or VPN connections."""
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from urllib.error import HTTPError

from test_v42_public_evidence_correlation import NOW, TARGET, auxiliary, extended, gp, ooni, vpn
import v42_public_reachability_review as review
import v42_public_review_history as history

PIN = {"release_commit": "a" * 40, "manifest_sha256": "b" * 64}
ENV = {"V42_APPROVED_PROBE_TARGETS": json.dumps([TARGET])}


def run(env=None, reports=None, past=None, pin=PIN):
    reports = reports or {}
    collect = Mock(side_effect=lambda name, *args: copy.deepcopy(reports.get(name)))
    get_pin = Mock(return_value=pin)
    get_history = Mock(return_value=(past or [], "AVAILABLE"))
    with tempfile.TemporaryDirectory() as directory:
        result, saved = review.review(
            ENV if env is None else env, Path(directory), clock=lambda: NOW,
            pin_loader=get_pin, collector=collect, history_loader=get_history)
    return result, saved, collect, get_pin, get_history


def group(report, kind="TCP_PING"):
    return next(g for g in report["groups"] if g["measurement_type"] == kind)


class ReviewTests(unittest.TestCase):
    def test_empty_allowlist_makes_no_calls(self):
        for raw in ("", "[]", " \n [] \t"):
            report, saved, collect, pin, prior = run({"V42_APPROVED_PROBE_TARGETS": raw})
            self.assertEqual(report["status"], "SKIPPED")
            self.assertIsNone(saved)
            collect.assert_not_called()
            pin.assert_not_called()
            prior.assert_not_called()

    def test_invalid_or_unapproved_target_makes_no_calls(self):
        for env in ({"V42_APPROVED_PROBE_TARGETS": '[{"id":"bad"}]'},
                    {**ENV, "TARGET_ID": "not-approved"}):
            report, _, collect, pin, prior = run(env)
            self.assertIn(report["status"], ("SKIPPED", "UNKNOWN"))
            collect.assert_not_called()
            pin.assert_not_called()
            prior.assert_not_called()

    def test_pin_failure_makes_no_probe_calls(self):
        report, _, collect, _, prior = run(pin=None)
        self.assertEqual(report["status"], "UNKNOWN")
        collect.assert_not_called()
        prior.assert_not_called()

    def test_extended_approval_is_exact_and_optional_sources_are_separate(self):
        wrong = {**TARGET, "ip": "8.8.8.9"}
        env = {**ENV, "V42_APPROVED_GLOBALPING_SERVICE_TARGETS": json.dumps([wrong]),
               "V42_APPROVED_RKN_TEST_TARGETS": json.dumps([{"id": TARGET["id"], "domain": "other.org"}]),
               "V42_RKN_TEST_OPT_IN": "yes"}
        report, _, collect, _, _ = run(env, {"GLOBALPING": gp()})
        self.assertEqual(report["extended_globalping"], "NOT_APPROVED")
        self.assertEqual({c.args[0] for c in collect.call_args_list}, {"GLOBALPING", "VPN_GATE_VOLUNTEER"})
        self.assertFalse(collect.call_args_list[0].args[-1])
        self.assertEqual(report["sources"]["RKN_TEST"]["status"], "SKIPPED")

    def test_globalping_v2_without_opt_in_is_rejected(self):
        report, saved, _, _, _ = run(reports={"GLOBALPING": extended()})
        self.assertEqual(report["sources"]["GLOBALPING"]["status"], "UNKNOWN")
        self.assertFalse(report["groups"])
        self.assertIsNone(saved)

    def test_selected_target_count_is_one_even_at_inventory_limit(self):
        targets = [{**TARGET, "id": f"service-{i}", "ip": f"8.8.8.{i+1}"} for i in range(6)]
        env = {"V42_APPROVED_PROBE_TARGETS": json.dumps(targets)}
        selected, reason = review.select_target(env, NOW)
        self.assertEqual(reason, "APPROVED")
        self.assertIn(selected, targets)
        selected, reason = review.select_target(
            {**env, "V42_APPROVED_PROBE_TARGETS": json.dumps(targets + [
                {**TARGET, "id": "seventh", "ip": "8.8.8.10"}])}, NOW)
        self.assertIsNone(selected)
        self.assertEqual(reason, "INVALID_APPROVED_INVENTORY")

    def test_all_sources_fail_without_leaking_error_or_mutating_production(self):
        env = {**ENV, "V42_APPROVED_EXTERNAL_PUBLIC_TARGETS": json.dumps([
            {"id": "service", "url": "https://example.org/",
             "networks": [{"country": "RU", "asn": 12389}]}]),
            "V42_OONI_NONCOMMERCIAL": "CC-BY-NC-SA-4.0",
            "V42_APPROVED_CHEBURCHECK_TARGETS": json.dumps([{"id": "service", "target": TARGET["ip"]}]),
            "V42_CHEBURCHECK_LIST_OPT_IN": "yes",
            "V42_APPROVED_RKN_TEST_TARGETS": json.dumps([{"id": "service", "domain": TARGET["domain"]}]),
            "V42_RKN_TEST_OPT_IN": "yes"}
        collect = Mock(side_effect=[HTTPError("https://example.org", 429, "secret", {}, None),
                                    TimeoutError("secret"), ValueError("secret"),
                                    OSError("secret"), RuntimeError("secret")])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sentinels = ["signed-rf-inbox.json", "hold.json", "production.json",
                         "proposed_maintenance_actions.json"]
            for name in sentinels:
                (root / name).write_bytes(b"untouched")
            report, saved = review.review(env, root, clock=lambda: NOW,
                                          pin_loader=lambda _: PIN, collector=collect,
                                          history_loader=lambda *a: ([], "AVAILABLE"))
            self.assertEqual(collect.call_count, 5)
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertEqual(report["sources"]["GLOBALPING"]["reason"], "RATE_LIMIT")
            self.assertIsNone(saved)
            self.assertNotIn("secret", json.dumps(report))
            self.assertFalse(report["production_mutation"])
            self.assertEqual(report["routing_verdict"], "UNKNOWN")
            self.assertFalse(report["eligible_for_signed_quorum"])
            for name in sentinels:
                self.assertEqual((root / name).read_bytes(), b"untouched")

    def test_one_failed_source_does_not_discard_other_diagnostics(self):
        report, _, _, _, _ = run(reports={"GLOBALPING": gp()})
        self.assertEqual(group(report)["level"], "L2")
        self.assertEqual(group(report)["subscriber_quorum_status"], "UNKNOWN")
        self.assertEqual(group(report)["effective_independent_count"]["access_asns"], 0)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["sources"]["VPN_GATE_VOLUNTEER"]["status"], "UNKNOWN")

    def test_foreign_control_freshness_repeat_boundaries(self):
        for past, expected in [(gp("early", 7), "L3"),
                               (gp("early", 6, 59), "L2"),
                               (gp("early", 48, 1), "L2")]:
            artifact = history.project_globalping(past, TARGET, False)
            report, _, _, _, _ = run(reports={"GLOBALPING": gp("late", 1)}, past=[artifact])
            self.assertEqual(group(report)["level"], expected)
        no_control = gp("late", 1, control=False)
        foreign = gp("foreign", 1, 31)
        foreign["observations"] = foreign["observations"][-1:]
        report, _, _, _, _ = run(reports={"GLOBALPING": no_control}, past=[
            history.project_globalping(foreign, TARGET, False)])
        self.assertEqual(group(report)["status"], "UNKNOWN")
        self.assertEqual(group(report)["foreign_control"], "UNCONFIRMED")

    def test_auxiliary_and_certificate_error_do_not_promote(self):
        env = {**ENV, "V42_APPROVED_GLOBALPING_SERVICE_TARGETS": json.dumps([TARGET]),
               "V42_APPROVED_CHEBURCHECK_TARGETS": json.dumps([{"id": "service", "target": TARGET["ip"]}]),
               "V42_CHEBURCHECK_LIST_OPT_IN": "yes",
               "V42_APPROVED_RKN_TEST_TARGETS": json.dumps([{"id": "service", "domain": TARGET["domain"]}]),
               "V42_RKN_TEST_OPT_IN": "yes"}
        artifact = extended()
        artifact["service_measurements"][0]["observations"][0].update(
            outcome="CERTIFICATE_ERROR", complete=False,
            certificate_hostname_and_trust_reported=False)
        artifact["service_measurements"][0]["status"] = "UNKNOWN"
        artifact["status"] = "UNKNOWN"
        report, _, _, _, _ = run(env, {"GLOBALPING": artifact, "CHEBURCHECK": auxiliary("chebur"),
                                      "RKN_TEST": auxiliary("rkn")})
        self.assertEqual(report["counts"]["Auxiliary only"]["observations"], 2)
        self.assertEqual(group(report, "HTTPS_HEAD")["status"], "UNKNOWN")
        self.assertIn("CERTIFICATE_ERROR_NOT_HTTP_SUCCESS", group(report, "HTTPS_HEAD")["reasons"])
        self.assertEqual(group(report)["level"], "L2")
        self.assertTrue(all(row["level"] == "L0" and row["observed_at"] is None
                            for row in report["auxiliary"]))

    def test_scope_and_private_data_are_not_mixed_or_published(self):
        env = {**ENV, "V42_APPROVED_GLOBALPING_SERVICE_TARGETS": json.dumps([TARGET]),
               "V42_APPROVED_EXTERNAL_PUBLIC_TARGETS": json.dumps([
                   {"id": "service", "url": "https://example.org/",
                    "networks": [{"country": "RU", "asn": 12389}]}]),
               "V42_OONI_NONCOMMERCIAL": "CC-BY-NC-SA-4.0"}
        vpn_report = vpn(exit_ip="9.9.9.9")
        vpn_report["snapshot"] = PIN.copy()
        vpn_report["attempts"][0]["openvpn"] = ["PRIVATE-CONFIG-DO-NOT-PUBLISH"]
        report, saved, _, _, _ = run(env, {"GLOBALPING": extended("DNS_A"),
                                          "VPN_GATE_VOLUNTEER": vpn_report, "OONI": ooni()})
        self.assertEqual(group(report, "DNS_A")["target_scope"], "DOMAIN_LEVEL")
        self.assertEqual(group(report)["target_scope"], "EXACT_IP")
        self.assertEqual(report["confirmed_access_networks"], 0)
        text = json.dumps([report, saved]) + review.markdown(report)
        self.assertNotIn("9.9.9.9", text)
        self.assertNotIn("PRIVATE-CONFIG-DO-NOT-PUBLISH", text)
        self.assertNotIn("network 12389", text)
        self.assertIn("CC-BY-NC-SA-4.0", text)

    def test_wrong_target_and_snapshot_are_rejected(self):
        wrong = gp()
        wrong["target"]["ip"] = "8.8.8.9"
        v = vpn()
        v["snapshot"] = {**PIN, "release_commit": "c" * 40}
        report, _, _, _, _ = run(reports={"GLOBALPING": wrong, "VPN_GATE_VOLUNTEER": v})
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertFalse(report["groups"])

    def test_history_budget_is_fail_closed(self):
        past = [history.project_globalping(gp(f"prior-{i}", 7), TARGET, False)
                for i in range(history.MAX_RUNS + 1)]
        report, _, _, _, _ = run(reports={"GLOBALPING": gp()}, past=past)
        self.assertEqual(report["history"]["status"], "UNKNOWN")
        self.assertEqual(group(report)["level"], "L2")


class HistoryTests(unittest.TestCase):
    def test_exact_pin_target_and_opt_in_required_for_history(self):
        item = history.history_document(gp("early", 7), TARGET, PIN, False, "123", "c" * 40)
        self.assertIsNotNone(item)
        expected = history.validate_document(item, TARGET, PIN, False, "123", "c" * 40)
        self.assertEqual(expected["measurement_id"], "early")
        for target, pin, run_id, sha in [
            ({**TARGET, "ip": "8.8.8.9"}, PIN, "123", "c" * 40),
            (TARGET, {**PIN, "manifest_sha256": "d" * 64}, "123", "c" * 40),
            (TARGET, PIN, "124", "c" * 40),
            (TARGET, PIN, "123", "d" * 40),
        ]:
            with self.assertRaises(ValueError):
                history.validate_document(item, target, pin, False, run_id, sha)
        ext = history.history_document(extended(), TARGET, PIN, True, "123", "c" * 40)
        with self.assertRaises(ValueError):
            history.validate_document(ext, TARGET, PIN, False, "123", "c" * 40)

    def test_history_rejects_malformed_or_oversize(self):
        item = history.history_document(gp(), TARGET, PIN, False, "123", "c" * 40)
        item["report"]["observations"][0]["network"] = "not-a-pseudonym"
        with self.assertRaises(ValueError):
            history.validate_document(item, TARGET, PIN, False, "123", "c" * 40)
        with self.assertRaises(ValueError):
            history.decode_json(b"x" * (history.MAX_JSON + 1))

    def test_no_history_fetch_for_pr_or_foreign_repo(self):
        rows = [{"id": i, "head_sha": "c" * 40, "created_at": (NOW - timedelta(hours=8)).isoformat(),
                 "head_branch": "main", "event": event, "status": "completed",
                 "conclusion": "success", "head_repository": {"full_name": repo}}
                for i, event, repo in [(1, "pull_request", history.REPO),
                                       (2, "schedule", "other/repo"),
                                       (3, "schedule", history.REPO)]]
        self.assertEqual([r["id"] for r in history.eligible_runs(rows, NOW, "999")], [3])


class HistoryTransportTests(unittest.TestCase):
    ENV = {"GH_TOKEN": "offline-token", "GITHUB_RUN_ID": "999"}
    RUN = {"id": 123, "head_sha": "c" * 40,
           "created_at": (NOW - timedelta(hours=8)).isoformat(),
           "head_branch": "main", "event": "schedule", "status": "completed",
           "conclusion": "success", "head_repository": {"full_name": history.REPO}}

    def load(self):
        return history.load_history(self.ENV, TARGET, PIN, False, NOW)

    def test_history_first_run_empty(self):
        with patch.object(history, "api_json", return_value={"workflow_runs": []}) as api, \
                patch.object(history, "transfer", side_effect=AssertionError("unexpected download")) as download:
            self.assertEqual(self.load(), ([], "NO_COMPATIBLE_HISTORY"))
        api.assert_called_once_with(
            f"/actions/workflows/{history.WORKFLOW}/runs?branch=main&status=success&per_page={history.MAX_RUNS}",
            self.ENV["GH_TOKEN"])
        download.assert_not_called()

    def test_history_expired_artifacts(self):
        expired = {"id": 456, "name": "v42-public-review-history-123",
                   "expired": True, "size_in_bytes": 100}
        with patch.object(history, "api_json", side_effect=[
                {"workflow_runs": [self.RUN]}, {"artifacts": [expired]}]) as api, \
                patch.object(history, "transfer", side_effect=AssertionError("unexpected download")) as download:
            self.assertEqual(self.load(), ([], "NO_COMPATIBLE_HISTORY"))
        self.assertEqual(api.call_count, 2)
        api.assert_called_with("/actions/runs/123/artifacts?per_page=10", self.ENV["GH_TOKEN"])
        download.assert_not_called()

    def test_history_api_failure(self):
        for failure in (HTTPError(history.API, 503, "offline", {}, None),
                        HTTPError(history.API, 429, "rate limit", {}, None),
                        OSError("offline"), TimeoutError("offline")):
            with self.subTest(failure=type(failure).__name__), \
                    patch.object(history, "api_json", side_effect=failure) as api, \
                    patch.object(history, "transfer", side_effect=AssertionError("unexpected download")) as download:
                self.assertEqual(self.load(), ([], "PARTIAL"))
                api.assert_called_once()
                download.assert_not_called()
        # An artifact-list failure also degrades without retrying or downloading.
        with patch.object(history, "api_json", side_effect=[
                {"workflow_runs": [self.RUN]}, HTTPError(history.API, 410, "expired", {}, None)]) as api, \
                patch.object(history, "transfer", side_effect=AssertionError("unexpected download")) as download:
            self.assertEqual(self.load(), ([], "PARTIAL"))
        self.assertEqual(api.call_count, 2)
        download.assert_not_called()

    @staticmethod
    def make_zip(name, payload):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(name, payload)
        return buffer.getvalue()

    def test_zip_path_traversal_rejected(self):
        self.assertEqual(history.read_zip(self.make_zip("history.json", b"{}")), {})
        for name in ("../history.json", "../../history.json", "/history.json",
                     "subdir/history.json", r"..\history.json"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "HISTORY_ZIP_CONTENTS"):
                history.read_zip(self.make_zip(name, b"{}"))

    def test_zip_decompressed_size_limit(self):
        exact = b"{}" + b" " * (history.MAX_JSON - 2)
        self.assertEqual(history.read_zip(self.make_zip("history.json", exact)), {})
        oversized = exact + b" "
        raw = self.make_zip("history.json", oversized)
        self.assertLessEqual(len(raw), history.MAX_ZIP)
        with self.assertRaisesRegex(ValueError, "HISTORY_ZIP_CONTENTS"):
            history.read_zip(raw)
        # Simulate a dishonest size header and a stream yielding MAX_JSON+1
        # bytes: the independent read-time guard must still reject the data.
        entry = Mock(filename="history.json", file_size=history.MAX_JSON)
        entry.is_dir.return_value = False
        archive = MagicMock()
        archive.__enter__.return_value = archive
        archive.infolist.return_value = [entry]
        stream = archive.open.return_value.__enter__.return_value
        stream.read.return_value = oversized
        with patch.object(history.zipfile, "ZipFile", return_value=archive), \
                self.assertRaisesRegex(ValueError, "HISTORY_JSON_SIZE"):
            history.read_zip(b"mock-zip")
        archive.open.assert_called_once_with(entry)
        stream.read.assert_called_once_with(history.MAX_JSON + 1)

    def test_archive_redirect_does_not_forward_token(self):
        origin = history.API + "/actions/artifacts/456/zip"
        storage = "https://test.blob.core.windows.net/artifacts/archive.zip?sig=offline"
        payload = b"offline-archive"
        redirect = HTTPError(origin, 302, "redirect", {"Location": storage}, io.BytesIO())
        first, second = Mock(), MagicMock()
        first.open.side_effect = redirect
        response = second.open.return_value.__enter__.return_value
        response.status = 200
        response.headers = {}
        response.read.return_value = payload
        with patch.object(history.request, "build_opener", side_effect=[first, second]) as build:
            self.assertEqual(history.transfer(origin, "offline-token", history.MAX_ZIP, archive=True), payload)
        self.assertEqual(build.call_count, 2)
        first.open.assert_called_once()
        second.open.assert_called_once()
        initial = first.open.call_args.args[0]
        followup = second.open.call_args.args[0]
        self.assertEqual(initial.full_url, origin)
        self.assertEqual(initial.get_header("Authorization"), "Bearer offline-token")
        self.assertEqual(followup.full_url, storage)
        self.assertIsNone(followup.get_header("Authorization"))
        self.assertIsNone(followup.get_header("Cookie"))
        self.assertNotIn("offline-token", repr(followup.header_items()))
        response.read.assert_called_once_with(history.MAX_ZIP + 1)


class ReviewCLITests(unittest.TestCase):
    def test_empty_inventory_cli_exit_zero(self):
        # Execute the real __main__ entry point in a fresh interpreter. Block
        # networking and child processes so a regression cannot probe or sudo.
        driver = """import runpy, sys
from pathlib import Path
from unittest.mock import patch
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
with patch("socket.socket.connect", side_effect=AssertionError("unexpected network")) as net:
    with patch("subprocess.Popen", side_effect=AssertionError("unexpected child process")) as proc:
        runpy.run_path(sys.argv[0], run_name="__main__")
        net.assert_not_called()
        proc.assert_not_called()
"""
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report"
            script = Path(review.__file__).resolve()
            result = subprocess.run(
                [sys.executable, "-B", "-c", driver, str(script), "--output-dir", str(output)],
                env={"V42_APPROVED_PROBE_TARGETS": "", "RUNNER_TEMP": directory,
                     "GH_TOKEN": "offline-token", "GITHUB_RUN_ID": "999"},
                capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual({p.name for p in output.iterdir()}, {"review.json", "review.md"})
            report = json.loads((output / "review.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "SKIPPED")
            self.assertEqual(report["reason"], "NO_APPROVED_TARGETS")
            self.assertIsNone(report["snapshot"])
            self.assertIsNone(report["target"])
            self.assertEqual(report["history"], {"status": "SKIPPED", "artifacts": 0})
            self.assertTrue(all(item["status"] == "SKIPPED" for item in report["sources"].values()))
            self.assertFalse(report["production_mutation"])
            self.assertIn("SKIPPED", (output / "review.md").read_text(encoding="utf-8"))
