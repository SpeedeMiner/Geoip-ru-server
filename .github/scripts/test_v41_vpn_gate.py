from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import v41_vpn_gate as gate
from v41_vpn_exact_probe import observation

IDENTITY = {"ipv4": "84.17.50.24", "asn": 12714, "country": "RU", "https_status": 200, "agreeing_sources": 2}
TARGET = {"id": "test", "ip": "8.8.4.4", "port": 443, "domain": "test.example", "prefix": "8.8.4.0/24"}
PROFILE = """client
remote 84.17.50.24 1194
proto udp
up /tmp/never-run
plugin /tmp/not-a-plugin
<ca>
MAA=
invalid
</ca>
""".replace("MAA=\ninvalid", "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----")


def complete_row(target=TARGET):
    return {**observation(target), "dns": "DNS_ANSWER", "dns_a": [target["ip"]],
            "dns_matches_target": True, "tcp": "TCP_OK", "tls": "TLS_OK",
            "http": "HTTP_OK", "http_status": 200}


class Preparation(unittest.TestCase):
    def test_only_reviewed_profile_material_is_used(self):
        addr, port, proto, cfg = gate.parse_profile(PROFILE, mode="ip")
        self.assertEqual((addr, port, proto), ("84.17.50.24", 1194, "udp"))
        self.assertIn("remote-cert-tls server", cfg)
        self.assertNotIn("never-run", cfg)
        self.assertNotIn("not-a-plugin", cfg)
        with self.assertRaises(ValueError):
            gate.parse_profile(PROFILE + "tls-auth /tmp/key\n", mode="ip")
        with self.assertRaises(ValueError):
            gate.parse_profile(PROFILE.replace("84.17.50.24", "169.254.169.254"), mode="ip")
        with self.assertRaises(ValueError):
            gate.parse_profile(PROFILE, mode="ip", transport="tcp")
        with self.assertRaises(ValueError):
            gate.parse_profile(PROFILE.replace("MAA=", "up /tmp/inject"), mode="ip")

    def test_same_origin_links_only(self):
        path = "/servers/vpn12.opengw.net/vpn12.opengw.net_ip_udp.ovpn"
        x = gate.profile_links(f'<a href="{path}">ok</a><a href="https://other.example{path}">no</a>'
                               f'<a href="https://vpnobratno.info{path}?query=1">no</a>')
        self.assertEqual(len(x), 1)
        self.assertEqual(x[0][:3], ("vpn12.opengw.net", "ip", "udp"))

    def test_prepared_ddns_address_requires_no_resolver_in_the_namespace(self):
        hostname = "vpn12.opengw.net"
        profile = PROFILE.replace("84.17.50.24", hostname)
        with patch.object(gate.socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            address, _, _, config = gate.parse_profile(profile, hostname=hostname, mode="ddns",
                                                       resolved_ddns="84.17.50.24")
        self.assertEqual(address, "84.17.50.24")
        self.assertIn("disable-dco\nmark 65", config)

    def test_logs_do_not_export_addresses_paths_profiles_or_keys(self):
        raw = b"AUTH_FAILED user=unsafe IP=84.17.50.24\nVERIFY ERROR /secret.pkcs12\n-----BEGIN SECRET-----"
        self.assertEqual(gate.sanitize_openvpn(raw), ["AUTH_REJECTED", "CERTIFICATE_REJECTED"])


class Controls(unittest.TestCase):
    def test_https_200_and_independent_ru_ip_asn_votes(self):
        response = json.dumps({"ip": IDENTITY["ipv4"], "country": "RU", "org": "AS12714 Example"}).encode()
        transfer = MagicMock(side_effect=[response, response, b""])
        identity = gate.verify_exit(transfer=transfer)
        self.assertEqual({k: identity[k] for k in IDENTITY}, IDENTITY)
        self.assertEqual(identity["access_class"], "VPN_RELAY")
        self.assertIsNone(identity["access_asn"])
        self.assertEqual(identity["independent_metadata_lineages"], 0)
        self.assertEqual(len(identity["metadata_sources"]), 2)
        self.assertEqual(transfer.call_args.kwargs, {"cap": 0, "method": "HEAD"})

    def test_divergent_asn_and_failed_control_are_fail_closed(self):
        first = {"ip": IDENTITY["ipv4"], "country_code": "RU", "asn": 12714}
        second = {**first, "asn": 8359}
        data = lambda p: json.dumps(p).encode()
        with self.assertRaises(gate.ProbeError):
            gate.verify_exit(transfer=MagicMock(side_effect=[data(first), data(second), TimeoutError()]))
        with self.assertRaises(gate.ProbeError):
            gate.verify_exit(transfer=MagicMock(side_effect=[data(first), data(first), gate.ProbeError("non-200")]))

    def test_third_provider_cannot_override_detected_conflict(self):
        first = {"ip": IDENTITY["ipv4"], "country_code": "RU", "asn": 12714}
        for second in ({**first, "asn": 8359}, {**first, "country_code": "KZ"},
                       {**first, "ip": "84.17.50.25"}):
            with self.subTest(second=second):
                transfer = MagicMock(side_effect=[json.dumps(first).encode(), json.dumps(second).encode(),
                                                   json.dumps(first).encode(), b""])
                with self.assertRaises(gate.ProbeError):
                    gate.verify_exit(transfer=transfer)
                self.assertEqual(transfer.call_count, 2)

    def test_third_provider_replaces_unavailable_metadata(self):
        first = json.dumps({"ip": IDENTITY["ipv4"], "country_code": "RU", "asn": 12714}).encode()
        transfer = MagicMock(side_effect=[first, TimeoutError(), first, b""])
        identity = gate.verify_exit(transfer=transfer)
        self.assertEqual({k: identity[k] for k in IDENTITY}, IDENTITY)
        self.assertEqual(identity["metadata_sources"], sorted((gate.METADATA[0], gate.METADATA[2])))
        self.assertEqual(transfer.call_count, 4)

    def series(self, after):
        report = {"status": "NOT_TESTED", "targets": [observation(TARGET)]}
        history = []
        kwargs = dict(control=MagicMock(side_effect=[IDENTITY, after]), measure=MagicMock(return_value=complete_row()),
                      via_tun=lambda *_: True, save=lambda row: history.append(copy.deepcopy(row)))
        verified = gate.run_series([TARGET], report, approved=[TARGET], **kwargs)
        return verified, report, history

    def test_postflight_must_match_the_same_ip_and_asn(self):
        for change in ({"ipv4": "88.210.36.192"}, {"asn": 8359}, {"country": "KZ"}, {"https_status": 403}):
            with self.subTest(change=change):
                verified, report, history = self.series({**IDENTITY, **change})
                self.assertFalse(verified)
                self.assertEqual(report["status"], "POSTFLIGHT_INCONCLUSIVE")
                self.assertEqual(history[0]["targets"][0]["tcp"], "NOT_TESTED")
        self.assertFalse(self.series(TimeoutError())[0])
        self.assertTrue(self.series(IDENTITY)[0])

    def test_no_target_before_good_preflight(self):
        report = {"status": "NOT_TESTED", "targets": [observation(TARGET)]}
        probe = MagicMock()
        with self.assertRaises(gate.ProbeError):
            gate.run_series([TARGET], report, approved=[TARGET], control=MagicMock(side_effect=gate.ProbeError("no exit")),
                            measure=probe, save=MagicMock())
        probe.assert_not_called()
        self.assertEqual(report["targets"][0]["tcp"], "NOT_TESTED")

    def test_route_to_relay_outside_tunnel_never_gets_measured(self):
        report = {"targets": [observation(TARGET)]}
        probe = MagicMock()
        self.assertFalse(gate.run_series([TARGET], report, approved=[TARGET], control=MagicMock(return_value=IDENTITY),
                                         measure=probe, save=MagicMock(), via_tun=lambda *_: False))
        probe.assert_not_called()
        self.assertEqual(report["targets"][0]["errors"]["tcp"], "ROUTE_NOT_TUNNEL")


class MultiASN(unittest.TestCase):
    def test_only_reviewed_catalogs_and_budget_boundaries_are_admitted(self):
        self.assertEqual(set(gate.CATALOGS), {"vpnobratno", "vpngate"})
        for preferred, other in (("vpnobratno", "vpngate"), ("vpngate", "vpnobratno")):
            for budget in (1, 6):
                with self.subTest(preferred=preferred, budget=budget):
                    catalog = MagicMock(return_value=())
                    self.assertEqual(gate.discover_combined(preferred, budget, catalog=catalog), [])
                    self.assertEqual([call.args for call in catalog.call_args_list],
                                     [(preferred, budget), (other, budget)])

    def test_unreviewed_catalogs_and_invalid_budgets_never_fetch(self):
        invalid = [(name, 1) for name in ("muddog", "mudfish", "urbanvpn", "vpnjantit",
                                         "https://example.invalid/catalog", "", "VPNGATE")]
        invalid += [("vpngate", budget) for budget in (0, 7, -1, True, "1", 1.0)]
        for source, budget in invalid:
            with self.subTest(source=source, budget=budget):
                catalog = MagicMock()
                with self.assertRaises(ValueError):
                    gate.discover_combined(source, budget, catalog=catalog)
                catalog.assert_not_called()

    def test_prepare_rejects_unreviewed_source_before_network_even_with_approved_target(self):
        allowed = json.dumps([TARGET])
        for source, budget in (("muddog", "1"), ("https://example.invalid/catalog", "1"),
                               ("vpngate", "0"), ("vpnobratno", "7")):
            with self.subTest(source=source, budget=budget), tempfile.TemporaryDirectory() as tmp:
                args = MagicMock(work=Path(tmp), report=Path(tmp) / "report.json")
                plan = Path(tmp) / "measure.json"
                plan.write_text("stale")
                env = {"V42_APPROVED_PROBE_TARGETS": allowed, "V41_TARGETS_JSON": allowed,
                       "V41_RELEASE_COMMIT": "a" * 40, "V41_MANIFEST_SHA256": "b" * 64,
                       "V41_PROFILE_SOURCE": source, "V41_MAX_ATTEMPTS": budget}
                with patch.dict(os.environ, env, clear=True), patch.object(gate, "fetch") as fetch, \
                        patch.object(gate, "current_release") as release, \
                        patch.object(gate, "discover_combined") as discover:
                    with self.assertRaisesRegex(ValueError, "unsupported provider"):
                        gate.prepare(args)
                    fetch.assert_not_called()
                    release.assert_not_called()
                    discover.assert_not_called()
                self.assertFalse(plan.exists())

    def test_catalogs_are_interleaved_and_server_variants_deduplicated(self):
        first = {"profile": PROFILE, "mode": "ip", "hostname": "vpn12.opengw.net"}
        duplicate = {"profile": PROFILE, "listing_ip": IDENTITY["ipv4"]}
        same_host = {**first, "profile": PROFILE.replace(IDENTITY["ipv4"], "88.210.36.192")}
        other = {"profile": PROFILE.replace(IDENTITY["ipv4"], "84.17.50.25"), "mode": "ip"}
        catalog = MagicMock(side_effect=[iter([first, same_host, other]), iter([duplicate])])
        rows = gate.discover_combined("vpnobratno", 3, catalog=catalog)
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["catalog"] for row in rows], ["vpnobratno", "vpnobratno"])
        self.assertEqual(catalog.call_count, 2)

    def test_catalog_failure_does_not_discard_other_catalog(self):
        def catalog(name, maximum):
            if name == "vpnobratno":
                raise gate.ProbeError("unavailable")
            yield {"profile": PROFILE, "listing_ip": IDENTITY["ipv4"]}
        rows = gate.discover_combined("vpnobratno", 1, catalog=catalog)
        self.assertEqual([row["catalog"] for row in rows], ["vpngate"])

    def collect(self, exits, *, budget=None, clock=lambda: 0):
        report = gate.diagnostic_report(status="UNKNOWN", max_attempts=budget or len(exits))
        probes = []
        def run_attempt(profile, attempt, ips, asns):
            before, after = exits[attempt["attempt"] - 1]
            if isinstance(before, Exception):
                raise before
            probe = MagicMock(return_value=complete_row())
            probes.append(probe)
            return gate.run_series([TARGET], attempt, approved=[TARGET],
                                   control=MagicMock(side_effect=[before, after]), measure=probe,
                                   via_tun=lambda _: True, seen_ips=ips, seen_asns=asns, save=lambda _: None)
        gate.collect_series([{"catalog": "vpngate"} for _ in exits], [TARGET], report,
                            save=lambda _: None, run_attempt=run_attempt, clock=clock)
        return report, probes

    def test_three_distinct_asns_stop_at_target_and_keep_separate_rows(self):
        a = IDENTITY
        b = {**a, "ipv4": "84.17.50.25", "asn": 8359}
        c = {**a, "ipv4": "84.17.50.26", "asn": 12389}
        report, probes = self.collect([(a, a), (b, b), (c, c), (a, a)])
        self.assertEqual(report["distinct_reported_exit_asns"], [8359, 12389, 12714])
        self.assertEqual(report["reason"], "TARGET_REACHED")
        self.assertEqual(report["status"], "COMPLETED")
        self.assertEqual(report["routing_verdict"], "UNKNOWN")
        self.assertFalse(report["eligible_for_signed_quorum"])
        self.assertEqual(len(probes), 3)
        self.assertEqual([row["exit_ip"] for row in report["attempts"]], [x["ipv4"] for x in (a, b, c)])
        self.assertTrue(all(row["status"] == "VERIFIED" for row in report["attempts"]))
        self.assertIsNot(report["attempts"][0]["targets"], report["attempts"][1]["targets"])

    def test_duplicate_asn_and_ip_do_not_repeat_target_measurements(self):
        a = IDENTITY
        b = {**a, "ipv4": "84.17.50.25"}
        c = {**a, "asn": 8359}
        report, probes = self.collect([(a, a), (b, b), (c, c)])
        self.assertEqual(report["distinct_reported_exit_asns"], [12714])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["reason"], "ATTEMPT_BUDGET_EXHAUSTED")
        self.assertEqual([x["status"] for x in report["attempts"]],
                         ["VERIFIED", "DUPLICATE_REPORTED_ASN", "DUPLICATE_EXIT_IP"])
        probes[1].assert_not_called()
        probes[2].assert_not_called()

    def test_changed_exit_and_vpn_failure_do_not_contaminate_later_series(self):
        a = IDENTITY
        b = {**a, "ipv4": "84.17.50.25", "asn": 8359}
        report, _ = self.collect([(a, b), (gate.ProbeError("vpn"), None), (b, b)])
        self.assertEqual(report["distinct_reported_exit_asns"], [8359])
        self.assertEqual([x["status"] for x in report["attempts"]],
                         ["POSTFLIGHT_INCONCLUSIVE", "PROBE_ERROR", "VERIFIED"])

    def test_time_budget_boundary_and_catalog_exhaustion(self):
        a = IDENTITY
        report, _ = self.collect([(a, a), (a, a)], clock=MagicMock(side_effect=[0, 0, 300]))
        self.assertEqual(report["reason"], "TIME_BUDGET_EXHAUSTED")
        self.assertEqual(len(report["attempts"]), 1)
        report, _ = self.collect([(a, a)], budget=6)
        self.assertEqual(report["reason"], "CATALOG_EXHAUSTED")

    def test_incomplete_series_and_post_measure_route_leak(self):
        for result, routes in ((observation(TARGET), [True, True]),
                               ({**observation(TARGET), "tcp": "TCP_OK"}, [True, True]),
                               ({**complete_row(), "http": "NOT_TESTED", "http_status": None}, [True, True]),
                               ({**complete_row(), "id": "other"}, [True, True]),
                               (complete_row(), [True, False])):
            with self.subTest(routes=routes):
                report = {"targets": [observation(TARGET)]}
                self.assertFalse(gate.run_series(
                    [TARGET], report, approved=[TARGET], control=MagicMock(return_value=IDENTITY),
                    measure=MagicMock(return_value=result), via_tun=MagicMock(side_effect=routes),
                    save=MagicMock()))
                self.assertEqual(report["status"], "POSTFLIGHT_INCONCLUSIVE")

    def test_complete_observation_protocol_boundaries(self):
        tcp_target = {**TARGET, "domain": ""}
        tcp_only = {**observation(tcp_target), "tcp": "TCP_OK"}
        timeout = {**observation(TARGET), "dns": "DNS_NO_ANSWER", "tcp": "TCP_TIMEOUT"}
        for row, target in ((complete_row(), TARGET), (tcp_only, tcp_target),
                            (timeout, TARGET), ({**complete_row(), "http": "REDIRECT_REJECTED",
                                                 "http_status": 302}, TARGET)):
            self.assertTrue(gate.complete_observation(row, target))
        for row in ({**complete_row(), "tls": "NOT_TESTED"},
                    {**complete_row(), "dns": "PROBE_ERROR"},
                    {**complete_row(), "http_status": None},
                    {**complete_row(), "http_status": 600},
                    {**complete_row(), "http_status": 302},
                    {**timeout, "tls": "TLS_OK"},
                    {**complete_row(), "ipv6_transport": "TCP_OK"}):
            self.assertFalse(gate.complete_observation(row, TARGET))

    def test_invalid_preflight_never_probes_target(self):
        report = {"targets": [observation(TARGET)]}
        probe = MagicMock()
        with self.assertRaises(gate.ProbeError):
            gate.run_series([TARGET], report, approved=[TARGET],
                            control=MagicMock(return_value={**IDENTITY, "country": "KZ"}),
                            measure=probe, save=MagicMock())
        probe.assert_not_called()

    def test_maximum_six_attempts_and_invalid_budget(self):
        error = gate.ProbeError("vpn unavailable")
        report, probes = self.collect([(error, None)] * 6)
        self.assertEqual(len(report["attempts"]), 6)
        self.assertEqual(report["reason"], "ATTEMPT_BUDGET_EXHAUSTED")
        self.assertFalse(probes)
        with self.assertRaises(ValueError):
            self.collect([(error, None)] * 7)

    def test_no_inventory_or_no_requested_targets_skips_before_network(self):
        allowed = json.dumps([TARGET])
        for inventory, requested in (("", allowed), ("[]", allowed), ("[ \n\t ]", allowed),
                                     (allowed, ""), (allowed, "[ \r\n ]")):
            with self.subTest(inventory=inventory, requested=requested), tempfile.TemporaryDirectory() as tmp:
                args = MagicMock(work=Path(tmp), report=Path(tmp) / "report.json")
                plan = Path(tmp) / "measure.json"
                plan.write_text("stale")
                env = {"V42_APPROVED_PROBE_TARGETS": inventory, "V41_TARGETS_JSON": requested}
                with patch.dict(os.environ, env, clear=True), patch.object(gate, "fetch") as fetch, \
                        patch.object(gate, "current_release") as release:
                    gate.prepare(args)
                    fetch.assert_not_called()
                    release.assert_not_called()
                self.assertEqual(json.loads(args.report.read_text())["status"], "SKIPPED")
                self.assertFalse(plan.exists())

    def test_unapproved_request_skips_even_with_other_approved_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = MagicMock(work=Path(tmp), report=Path(tmp) / "report.json")
            env = {"V42_APPROVED_PROBE_TARGETS": json.dumps([TARGET]),
                   "V41_TARGETS_JSON": json.dumps([{**TARGET, "id": "not-approved"}])}
            with patch.dict(os.environ, env, clear=True), patch.object(gate, "fetch") as fetch, \
                    patch.object(gate, "current_release") as release:
                gate.prepare(args)
                fetch.assert_not_called()
                release.assert_not_called()
            report = json.loads(args.report.read_text())
            self.assertEqual((report["status"], report["reason"]), ("SKIPPED", "TARGETS_NOT_AUTHORIZED"))
            self.assertFalse((Path(tmp) / "measure.json").exists())


class Isolation(unittest.TestCase):
    def test_firewall_rolls_back_partial_setup_and_measurement_failure(self):
        for fail_setup in (False, True):
            events = []

            def run(name, *args, data=None):
                events.append((name, args, data))
                if name.endswith("-save"):
                    return name.encode()
                if fail_setup and name == "iptables-restore" and b"tap0" in data:
                    raise subprocess.CalledProcessError(1, name)

            with self.assertRaises((TimeoutError, subprocess.CalledProcessError)):
                with gate.firewall("84.17.50.24", 1194, "udp", run=run):
                    raise TimeoutError
            self.assertEqual(events[-2:], [("iptables-restore", (), b"iptables-save"),
                                          ("ip6tables-restore", (), b"ip6tables-save")])
            self.assertIn(b":OUTPUT DROP", events[2][2])
            self.assertIn(b"-o tap0 -d 84.17.50.24", events[3][2])
            self.assertIn(b"-m mark --mark 65", events[3][2])

    def test_restore_failure_aborts_the_namespace(self):
        def run(name, *args, data=None):
            if name.endswith("-save"):
                return b"before"
            if data == b"before":
                raise subprocess.CalledProcessError(1, name)
        with self.assertRaises(gate.AbortRun):
            with gate.firewall("84.17.50.24", 1194, "udp", run=run):
                pass

    def test_wrapper_cleanup_on_success_probe_failure_and_slirp_failure(self):
        script = Path(__file__).with_name("v41_vpn_netns_exec.sh").read_text()
        for case, expected in (("success", 0), ("probe", 42), ("slirp", 2)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                run = root / "run"
                run.mkdir()
                (run / "netns").mkdir()
                etc = root / "etc"
                (etc / "netns").mkdir(parents=True)
                mocks = root / "bin"
                mocks.mkdir()
                wrapped = root / "netns.sh"
                wrapped.write_text(script.replace("/etc/netns/", str(etc / "netns") + "/")
                                   .replace("/run/", str(run) + "/"))
                for name, data in {
                    "id": 'echo 0',
                    "ip": '''
                        printf '%s\\n' "$*" >> "$MOCK_LOG"
                        case "$2" in
                          add) touch "$MOCK_RUN/netns/$3";;
                          pids) :;;
                          exec) test "$MOCK_CASE" != probe || exit 42;;
                          del) rm -- "$MOCK_RUN/netns/$3";;
                          *) exit 9;;
                        esac
                    ''',
                    "slirp4netns": '''
                        if [ "$MOCK_CASE" = slirp ]; then printf 0 >&3; else printf 1 >&3; fi
                        exec cat >/dev/null
                    ''',
                }.items():
                    mock = mocks / name
                    mock.write_text("#!/bin/bash\n" + data + "\n")
                    mock.chmod(0o755)
                log = root / "mock.log"
                env = {**os.environ, "PATH": str(mocks) + ":" + os.environ["PATH"], "MOCK_RUN": str(run),
                       "MOCK_CASE": case, "MOCK_LOG": str(log)}
                result = subprocess.run(["bash", str(wrapped), "--", "test-probe"], env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertFalse(list((etc / "netns").iterdir()))
                self.assertFalse(list((run / "netns").iterdir()))
                self.assertEqual(sorted(p.name for p in run.iterdir()), ["netns"])
                self.assertIn("netns del", log.read_text())
                self.assertNotRegex("\n".join(l for l in script.splitlines() if not l.lstrip().startswith("#")), r"\b(sysctl|iptables|ip link)\s")
