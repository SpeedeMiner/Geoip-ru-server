"""Offline P7 integration: real P6 fixtures; no public network or VPN connections."""
import copy
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock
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
