#!/usr/bin/env python3
"""Stage A regression tests: persistent state, checkpoints, classification hardening, and PR safety."""
from __future__ import annotations

import ipaddress
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch

from v42_asn_admission import plan_admission_batch
from v42_asn_audit import BoundedHttpClient, discover_candidate_asns
from test_v42_asn_research import bind_fixture_claims
from v42_asn_research import (
    AuditBudgetExpired,
    IntervalSet,
    SourceUnavailableError,
    collect_asn_evidence,
    compute_exact_dat_coverage,
    evaluate_candidate,
    load_research_state,
    save_research_state,
)
from v42_state_sync import merge_research_states, pull_state, push_state


def _coverage_sets(*, covered_net: str | None = None) -> dict[str, IntervalSet]:
    ru = IntervalSet([ipaddress.ip_network(covered_net)]) if covered_net else IntervalSet([])
    return {
        "ru": ru,
        "private": IntervalSet([]),
        "hard": IntervalSet([]),
        "admission": IntervalSet([]),
    }


class ClassificationHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.company_reg = {
            65001: {"group": "Example", "entity": "Example LLC", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
        }
        self.overlay: dict[int, dict[str, str]] = {}
        self.guard = frozenset({714})

    def test_rejects_core_corporate_when_purpose_unconfirmed_or_generic_legal_form(self):
        ev = {
            "asn": 65701,
            "holder": "NEUTRAL-AS JSC Neutral",
            "org_name": "JSC Neutral",
            "as_name": "NEUTRAL-AS",
            "org_handle": "ORG-NEU1-RIPE",
            "registration_country": "RU",
            "announced": True,
            "ipv4_prefixes": ["193.0.10.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
                {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            ],
            "sources": ["ripestat:rir-stats-country", "ripestat:whois", "ripestat:announced-prefixes"],
            "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _coverage_sets())
        res = evaluate_candidate(
            ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard
        )
        self.assertNotEqual(res["recommended_class"], "CORE_CORPORATE")
        self.assertEqual(res["lifecycle_status"], "EVIDENCE_INSUFFICIENT")
        self.assertIn("confirmed_infrastructure_purpose", res["decision_record"]["missing_evidence"])

    def test_rejects_local_cloud_on_bare_cloud_keyword_only(self):
        ev = {
            "asn": 203749,
            "holder": "O2Cloud O2 Cloud, LLC",
            "org_name": "",
            "as_name": "O2Cloud",
            "org_handle": "ORG-OCL37-RIPE",
            "registration_country": "RU",
            "announced": True,
            "ipv4_prefixes": ["193.0.11.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
                {"source": "ripestat:whois-as", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
            ],
            "sources": ["ripestat:rir-stats-country", "ripestat:whois", "ripestat:announced-prefixes"],
            "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _coverage_sets())
        res = evaluate_candidate(
            ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard
        )
        self.assertEqual(res["recommended_class"], "SHARED_INFRA")
        self.assertNotEqual(res["recommended_class"], "LOCAL_CLOUD")
        self.assertEqual(res["lifecycle_status"], "EVIDENCE_INSUFFICIENT")

    def test_retnnet_and_globalonebel_are_not_core_corporate(self):
        for asn, holder in ((199966, 'PROGNOZ-AS JSC "RetnNet"'), (28849, "ASN-GLOBALONEBEL-CORE JSC GLOBALONEBEL")):
            ev = {
                "asn": asn,
                "holder": holder,
                "org_name": holder,
                "as_name": holder.split()[0],
                "org_handle": f"ORG-{asn}-RIPE",
                "registration_country": "RU",
                "announced": True,
                "ipv4_prefixes": ["193.0.12.0/24"],
                "ipv6_prefixes": [],
                "country_signals": [
                    {"source": "ripestat:rir-stats-country", "family": "RIR_DELEGATED_STATS", "country": "RU"},
                    {"source": "ripestat:whois-org", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
                ],
                "sources": ["ripestat:rir-stats-country", "ripestat:whois", "ripestat:announced-prefixes"],
                "independent_families": ["RIR_DELEGATED_STATS", "RIPE_DB_REGISTRATION", "BGP_ROUTING"],
            }
            cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _coverage_sets())
            res = evaluate_candidate(
                ev, coverage=cov, company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard
            )
            self.assertEqual(res["recommended_class"], "SHARED_INFRA")

    def test_unknown_country_independent_org_and_zero_ip_delta_still_approved(self):
        ev = {
            "asn": 65702,
            "holder": "Independent Bank PJSC",
            "org_name": "Independent Bank PJSC",
            "as_name": "INDBANK-AS",
            "org_handle": "ORG-IB1-RIPE",
            "registration_country": "UNKNOWN",
            "announced": True,
            "ipv4_prefixes": ["193.0.13.0/24"],
            "ipv6_prefixes": [],
            "country_signals": [
                {"source": "rdap:ripe-autnum", "family": "RIPE_DB_REGISTRATION", "country": "RU"},
                {"source": "ripestat:prefix-whois:193.0.13.0/24", "family": "PREFIX_WHOIS", "country": "RU"},
            ],
            "prefix_countries": ["RU"],
            "rpki_statuses": ["valid"],
            "sources": ["rdap:ripe-autnum", "ripestat:prefix-whois", "ripestat:announced-prefixes"],
            "independent_families": ["RIPE_DB_REGISTRATION", "PREFIX_WHOIS", "BGP_ROUTING"],
            "discovery_reasons": ["Shared RIPE mnt-by handle MNT-TEST"],
            "presumed_group": "OtherGroup",
        }
        cov = compute_exact_dat_coverage(ev["ipv4_prefixes"], [], _coverage_sets(covered_net="193.0.13.0/24"))
        self.assertTrue(cov["zero_gain_protected_shift"])
        correlated = evaluate_candidate(
            bind_fixture_claims(ev), coverage=cov, company_registry=self.company_reg,
            overlay_registry=self.overlay, global_guard_asns=self.guard
        )
        self.assertNotEqual(correlated["lifecycle_status"], "AUTO_APPROVED")
        res = evaluate_candidate(
            bind_fixture_claims(ev, independent_operator=True), coverage=cov,
            company_registry=self.company_reg, overlay_registry=self.overlay, global_guard_asns=self.guard
        )
        self.assertEqual(res["organization_relationship"], "INDEPENDENT")
        self.assertEqual(res["regional_affiliation"], "RU")
        self.assertEqual(res["recommended_class"], "CORE_CORPORATE")
        self.assertEqual(res["lifecycle_status"], "AUTO_APPROVED")


class PersistentStateAndCheckpointTests(unittest.TestCase):
    def test_state_persisted_on_budget_expiry_and_retry_queue(self):
        reg = {
            65001: {"group": "G1", "entity": "Org1 (ORG-A1-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65001"},
            65002: {"group": "G2", "entity": "Org2 (ORG-B2-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65002"},
            65003: {"group": "G3", "entity": "Org3 (ORG-C3-RIPE)", "evidence": "https://rdap.db.ripe.net/autnum/65003"},
        }
        calls = {"n": 0}

        def fetch(url: str, _timeout: float) -> bytes:
            calls["n"] += 1
            if "ORG-A1-RIPE" in url:
                return json.dumps({
                    "objects": {
                        "object": [{
                            "primary-key": {"attribute": [{"value": "AS65801"}]},
                            "attributes": {"attribute": [{"name": "as-name", "value": "TEST-BANK-AS"}]},
                        }]
                    }
                }).encode("utf-8")
            if "ORG-B2-RIPE" in url:
                raise SourceUnavailableError("transient 503")
            raise AuditBudgetExpired("budget exhausted")

        class FakeClient(BoundedHttpClient):
            def get_json(self, url: str):
                return json.loads(fetch(url, self.timeout).decode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            client = FakeClient(min_interval=0.0, max_retries=0)
            rep = discover_candidate_asns(
                company_registry=reg,
                overlay_registry={},
                global_guard_asns=frozenset({714}),
                client=client,
                research_state_path=state_path,
                max_queries=3,
                max_research=5,
            )
            self.assertEqual(rep["status"], "PARTIAL_BUDGET")
            saved = load_research_state(state_path)
            self.assertIn("65801", saved["candidates"])
            self.assertEqual(saved["discovery_cursor"], 2)  # did NOT advance past ORG-C3-RIPE
            self.assertEqual([h["handle"] for h in saved["retry_handles"]], ["ORG-B2-RIPE"])

    def test_parallel_research_commits_in_selection_order(self):
        self._check_parallel_research(interrupt=False)

    def test_parallel_research_budget_preserves_unprocessed_queue(self):
        self._check_parallel_research(interrupt=True)

    def _check_parallel_research(self, *, interrupt: bool):
        asns = list(range(65100, 65106))
        barrier = Barrier(4, timeout=10)
        later_finished = Event()
        client = BoundedHttpClient(
            min_interval=0.0, max_retries=0, fetcher=lambda _url, _timeout: b'{"data": {}}',
        )

        def collect(asn, **kwargs):
            self.assertIs(kwargs["client"], client)
            if asn in asns[:4]:
                barrier.wait()
            if asn == asns[0]:
                self.assertTrue(later_finished.wait(timeout=10))
            if asn == asns[1]:
                if interrupt:
                    raise AuditBudgetExpired
                raise SourceUnavailableError("fixture source unavailable")
            evidence = collect_asn_evidence(asn, **kwargs)
            if asn == asns[2]:
                later_finished.set()
            return evidence

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            state = load_research_state(state_path)
            for asn in asns:
                state["candidates"][str(asn)] = {
                    "asn": asn, "lifecycle_status": "NEW", "first_seen_at": "2026-12-10T00:00:00+00:00",
                }
            save_research_state(state_path, state)

            checkpoints = []

            def save(path, current):
                save_research_state(path, current)
                saved = load_research_state(path)
                checkpoints.append((saved["research_cursor"], saved["research_cursor_meta"].get("processed_count", 0)))

            with (
                patch("v42_asn_audit.collect_asn_evidence", side_effect=collect),
                patch("v42_asn_audit.save_research_state", side_effect=save),
            ):
                report = discover_candidate_asns(
                    company_registry={}, overlay_registry={}, global_guard_asns=frozenset(),
                    client=client, research_state_path=state_path,
                    max_research=4 if interrupt else 6, checkpoint_interval=1,
                )

            saved = load_research_state(state_path)
            completed = asns[:1] if interrupt else [asns[0], *asns[2:]]
            self.assertEqual([row["asn"] for row in report["candidates"]], completed)
            self.assertEqual(report["status"], "PARTIAL_BUDGET" if interrupt else "PARTIAL_SOURCE_UNAVAILABLE")
            for asn in asns:
                self.assertEqual("last_researched_at" in saved["candidates"][str(asn)], asn in completed)
            count = 1 if interrupt else 6
            self.assertEqual(saved["research_cursor"], count % len(asns))
            self.assertEqual(saved["research_cursor_meta"]["processed_count"], count)
            self.assertEqual(saved["research_cursor_meta"]["index"], count % len(asns))
            self.assertEqual(saved["research_cursor_meta"]["anchor_id"], f"AS{asns[count % len(asns)]}")
            self.assertEqual(saved["research_cursor_meta"]["cycle_generation"], 0 if interrupt else 1)
            self.assertEqual(checkpoints, [(0, 0), *((i % len(asns), i) for i in range(1, count + 1)),
                                           (count % len(asns), count)])

    def test_git_service_branch_sync_survives_cache_loss_and_merges_concurrent_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bare = root / "remote.git"
            subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            repo = root / "work"
            subprocess.run(["git", "clone", str(bare), str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)
            subprocess.run(["git", "push", "origin", "HEAD:main"], cwd=repo, check=True, capture_output=True)

            seed = root / "seed.json"
            seed_data = load_research_state(None)
            seed_data["candidates"]["65901"] = {"asn": 65901, "lifecycle_status": "NEW", "first_seen_at": "2026-12-01T00:00:00+00:00"}
            save_research_state(seed, seed_data)

            # Pull from seed (empty service branch), then push (has_changes=false equivalent)
            s1_dir = root / "s1"
            pull_res = pull_state(repo, s1_dir, seed_research_path=seed)
            self.assertTrue(pull_res["source"].startswith("seed:"))
            st1 = load_research_state(s1_dir / "v42-asn-research-state.json")
            st1["discovery_cursor"] = 7
            save_research_state(s1_dir / "v42-asn-research-state.json", st1)
            push_res = push_state(repo, s1_dir)
            self.assertTrue(push_res["pushed"])

            # Simulate total runner cache loss: fresh s2_dir pulls from remote service branch
            s2_dir = root / "s2"
            pull_res2 = pull_state(repo, s2_dir, seed_research_path=seed)
            self.assertEqual(pull_res2["source"], "origin/v42-maintenance-state")
            st2 = load_research_state(s2_dir / "v42-asn-research-state.json")
            self.assertEqual(st2["discovery_cursor"], 7)
            self.assertIn("65901", st2["candidates"])

            # Concurrent state reconciliation between Quality Audit and Auto-Admission
            merged = merge_research_states(
                {"discovery_cursor": 7, "updated_at": "2026-12-08T03:00:00+00:00", "candidates": {"65901": {"asn": 65901, "lifecycle_status": "NEW", "last_researched_at": "2026-12-08T03:00:00+00:00"}}},
                {"discovery_cursor": 9, "updated_at": "2026-12-08T04:00:00+00:00", "candidates": {"65901": {"asn": 65901, "lifecycle_status": "ADMITTED", "last_researched_at": "2026-12-08T03:00:00+00:00"}, "65902": {"asn": 65902, "lifecycle_status": "NEW"}}},
            )
            self.assertEqual(merged["discovery_cursor"], 9)
            self.assertEqual(merged["candidates"]["65901"]["lifecycle_status"], "ADMITTED")
            self.assertIn("65902", merged["candidates"])


class WorkflowAndBatchSafetyTests(unittest.TestCase):
    def test_auto_admission_workflow_uses_safe_push_and_base_sha_check(self):
        wf = Path(__file__).resolve().parent.parent / "workflows" / "v42-asn-auto-admission.yml"
        text = wf.read_text(encoding="utf-8")
        self.assertIn("persist-credentials: false", text)
        self.assertIn("--force-with-lease", text)
        self.assertNotIn("git push -f", text)
        self.assertIn("baseRefOid", text)
        self.assertIn("--match-head-commit", text)
        self.assertIn("v42_state_sync.py push", text)

    def test_batch_cap_enforced_above_25(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            repo_data = Path(__file__).resolve().parent.parent / "data"
            for name in ("geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv", "v41-global-infrastructure-asns.tsv", "v42-verified-service-overlay.tsv"):
                (data_dir / name).write_text((repo_data / name).read_text(encoding="utf-8"), encoding="utf-8")
            txt = Path(tmp) / "geoip_RU_company_asns.txt"
            txt.write_text((Path(__file__).resolve().parent.parent.parent / "geoip_RU_company_asns.txt").read_text(encoding="utf-8"), encoding="utf-8")
            with self.assertRaises(ValueError):
                plan_admission_batch(
                    {"candidates": {}},
                    data_dir=data_dir,
                    company_txt_path=txt,
                    max_batch_asns=41,
                    now=datetime.now(timezone.utc),
                )


if __name__ == "__main__":
    unittest.main()
