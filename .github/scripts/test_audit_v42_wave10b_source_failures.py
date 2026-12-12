"""Offline tests for the F-044 decision; no network, tokens, or repository writes."""
from datetime import datetime, timedelta, timezone
import unittest

import audit_v42_wave10b_source_failures as audit

SOURCE = "delegated-afrinic-latest"
OTHER = "delegated-lacnic-latest"
START = datetime(2026, 11, 1, tzinfo=timezone.utc)


def fixture(failures=None, days=20):
    failures = failures or {}
    runs = []
    for day in range(days):
        created = START + timedelta(days=day)
        run = {"id": day + 1, "workflow": audit.BUILD, "event": "schedule",
               "created_at": audit.stamp(created), "conclusion": "success", "logs_available": True,
               "download_result": "success", "publication_completed_at": audit.stamp(created + timedelta(hours=1))}
        if day in failures:
            run.update(conclusion="failure", download_result="failure",
                       observations=[{"source": failures[day], "kind": "fetch_failed"}])
            run.pop("publication_completed_at")
        runs.append(run)
    return {"history_complete": True, "runs": runs}, audit.stamp(START + timedelta(days=days - 1, hours=2))


class SourceFailureTests(unittest.TestCase):
    def test_all_categories_and_recovered_mirror(self):
        export, as_of = fixture({3: SOURCE, 4: SOURCE})
        rows = export["runs"]
        rows[1]["observations"] = [{"source": SOURCE, "kind": "recovered_fetch"}]
        rows[6].update(conclusion="failure", observations=[{"source": "RIS", "kind": "semantic_failed"}])
        rows[6].pop("publication_completed_at")
        rows[8]["observations"] = [{"source": "hxehex-ipwhitelist.txt", "kind": "advisory_failed"}]
        rows[10].update(conclusion="failure", other_failure="infra")
        rows[10].pop("publication_completed_at")
        rows[12]["logs_available"] = False
        result = audit.analyze(export, as_of)
        self.assertEqual(set(result["category_counts"]), set(audit.CATEGORIES))
        self.assertTrue(all(result["category_counts"][category] for category in audit.CATEGORIES))
        self.assertEqual(result["sources"][SOURCE]["recovered_runs"], 1)
        self.assertEqual(result["sources"][SOURCE]["blocking_failures"], 2)
        self.assertEqual(result["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_close_at_exact_48_hours(self):
        export, as_of = fixture({5: SOURCE})
        result = audit.analyze(export, as_of)
        self.assertEqual(result["max_publication_gap_seconds"], 48 * 3600)
        self.assertEqual(result["max_consecutive_failed_scheduled_runs"], 1)
        self.assertEqual(result["sources"][SOURCE]["max_consecutive_failed_scheduled_runs"], 1)
        self.assertEqual(result["sources"][SOURCE]["failure_rate"], 1 / 20)
        self.assertEqual(result["recommendation"], "CLOSE_AS_ACCEPTED_RISK")

    def test_two_independent_outages_same_source(self):
        export, as_of = fixture({3: SOURCE, 4: SOURCE, 11: SOURCE, 12: SOURCE})
        result = audit.analyze(export, as_of)
        self.assertEqual(result["max_publication_gap_hours"], 72)
        self.assertEqual(len(result["prolonged_episodes"]), 2)
        self.assertEqual(result["category_counts"][audit.PROLONGED], 4)
        self.assertEqual(result["recommendation"], "RECOMMEND_BOUNDED_CACHE")

    def test_different_sources_do_not_prove_repeated_outage(self):
        export, as_of = fixture({3: SOURCE, 4: SOURCE, 11: OTHER, 12: OTHER})
        self.assertEqual(audit.analyze(export, as_of)["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_infra_breaks_source_attribution(self):
        export, as_of = fixture({3: SOURCE, 4: SOURCE, 11: SOURCE, 12: SOURCE})
        row = export["runs"][4]
        row.pop("observations")
        row.update(other_failure="infra", download_result="success")
        result = audit.analyze(export, as_of)
        self.assertEqual(len(result["prolonged_episodes"]), 1)
        self.assertEqual(result["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_expired_log_never_counts_as_source_failure(self):
        export, as_of = fixture({5: SOURCE})
        export["runs"][5]["logs_available"] = False
        result = audit.analyze(export, as_of)
        self.assertEqual(result["category_counts"][audit.UNKNOWN], 1)
        self.assertEqual(result["sources"][SOURCE]["blocking_failures"], 0)
        self.assertEqual(result["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_short_or_incomplete_window(self):
        export, as_of = fixture(days=10)
        self.assertEqual(audit.analyze(export, as_of)["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")
        export, as_of = fixture()
        export["history_complete"] = False
        self.assertEqual(audit.analyze(export, as_of)["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_leading_censored_gap_cannot_close(self):
        export, as_of = fixture()
        for run in export["runs"][:4]:
            run.pop("publication_completed_at")
        result = audit.analyze(export, as_of)
        self.assertGreater(result["leading_observation_gap_seconds"], 48 * 3600)
        self.assertEqual(result["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_pending_generation_semantic_failure_in_denominator(self):
        export, as_of = fixture()
        row = export["runs"][5]
        row.pop("publication_completed_at")
        row.update(conclusion="failure", download_result="skipped",
                   observations=[{"source": SOURCE, "kind": "semantic_failed"}])
        result = audit.analyze(export, as_of)
        self.assertEqual(result["live_download_runs"], 19)
        self.assertEqual(result["sources"][SOURCE]["analyzed_runs"], 20)
        self.assertEqual(result["sources"][SOURCE]["failure_rate"], 1 / 20)

    def test_contradictory_download_state_rejected(self):
        for invalid in ("failure", "not_applicable"):
            export, as_of = fixture()
            export["runs"][0]["download_result"] = invalid
            with self.assertRaises(ValueError):
                audit.analyze(export, as_of)

    def test_semantic_failure_not_cache_eligible(self):
        export, as_of = fixture({3: SOURCE, 4: SOURCE, 11: SOURCE, 12: SOURCE})
        for run in export["runs"]:
            if run.get("observations"):
                run["observations"][0]["kind"] = "semantic_failed"
                run["download_result"] = "success"
        result = audit.analyze(export, as_of)
        self.assertEqual(result["category_counts"][audit.SEMANTIC], 4)
        self.assertFalse(result["prolonged_episodes"])
        self.assertNotEqual(result["recommendation"], "RECOMMEND_BOUNDED_CACHE")

    def test_invalid_evidence_rejected(self):
        export, as_of = fixture()
        export["runs"].append(dict(export["runs"][0]))
        with self.assertRaises(ValueError):
            audit.analyze(export, as_of)
        with self.assertRaises(ValueError):
            audit.classify(SOURCE, "advisory_failed")
        with self.assertRaises(ValueError):
            audit.utc("2026-11-01T00:00:00")
        export, as_of = fixture()
        export["runs"][0]["publication_completed_at"] = "2026-10-01T00:00:00Z"
        with self.assertRaises(ValueError):
            audit.analyze(export, as_of)

    def test_metadata_only_collection_is_unknown(self):
        def get(repo, path, params=None):
            if path.endswith(audit.BUILD):
                return {"id": 1}
            if path.endswith(audit.HEALTH):
                return {"id": 2}
            if params["event"] == "schedule":
                return {"total_count": 1, "workflow_runs": [{"id": 1, "workflow_id": 1,
                        "created_at": "2026-11-02T00:00:00Z", "conclusion": "failure"}]}
            return {"total_count": 0, "workflow_runs": []}

        as_of = "2026-11-20T00:00:00Z"
        export = audit.collect_metadata("owner/repo", "2026-11-01T00:00:00Z", as_of, get=get)
        result = audit.analyze(export, as_of)
        self.assertEqual(result["logs_unavailable_runs"], 1)
        self.assertEqual(result["category_counts"][audit.UNKNOWN], 1)
        self.assertEqual(result["recommendation"], "INSUFFICIENT_OBSERVATION_WINDOW")

    def test_deterministic_json_and_markdown(self):
        export, as_of = fixture({5: SOURCE})
        a = audit.analyze(export, as_of)
        export["runs"].reverse()
        b = audit.analyze(export, as_of)
        self.assertEqual(audit.render_json(a), audit.render_json(b))
        self.assertEqual(audit.render_markdown(a), audit.render_markdown(b))


if __name__ == "__main__":
    unittest.main()
