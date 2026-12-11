import unittest

from ct_log_consistency_validator.adjudicator import CTValidationPipeline
from ct_log_consistency_validator.scenarios import (
    build_incident_scenarios,
    run_incident,
    run_naive_regional_divergence,
    run_valid_campaign,
)
from ct_log_consistency_validator.world import build_world


class IncidentProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {
            scenario.key: run_incident(scenario)
            for scenario in build_incident_scenarios(seed=82301)
        }

    def test_every_named_case_has_expected_safe_verdict(self):
        for key, result in self.results.items():
            with self.subTest(key=key):
                self.assertTrue(result["region_converged"])
                if key == "key_rotation_recovers_with_current_key":
                    self.assertTrue(result["safe"]["accepted"])
                    self.assertTrue(result["expected_present"])
                else:
                    self.assertFalse(result["safe"]["accepted"])
                    self.assertTrue(result["expected_present"], result)

    def test_duplicate_log_is_not_counted_as_three_distinct_logs(self):
        result = self.results["duplicate_log_counted_twice"]
        verdict = result["safe"]
        self.assertEqual(verdict["distinct_log_ids"], ["ct-alpha", "ct-beta"])
        self.assertEqual(verdict["valid_log_ids"], ["ct-alpha", "ct-beta"])
        self.assertEqual(verdict["duplicate_log_entries"], 1)
        self.assertIn("INSUFFICIENT_DISTINCT_VALID_LOGS", verdict["reasons"][0])
        self.assertTrue(result["naive"]["accepted"])
        self.assertEqual(result["naive"]["counted_entries"], 3)
        self.assertEqual(result["naive"]["unique_log_ids"], 2)

    def test_timestamp_key_rollback_proof_and_mixing_codes(self):
        expected = {
            "sct_timestamp_before_certificate":
                "SCT_TIMESTAMP_BEFORE_CERTIFICATE",
            "retired_signing_key_for_new_certificate":
                "RETIRED_SIGNING_KEY_FOR_NEW_EVIDENCE",
            "tree_head_rollback_split_view":
                "TREE_HEAD_ROLLBACK_OR_FORK",
            "stale_inclusion_proof_after_restart":
                "INCLUSION_PROOF_INVALID",
            "cross_log_evidence_mixing":
                "CROSS_LOG_EVIDENCE_MIXING",
            "incomplete_proof_set":
                "INCLUSION_EVIDENCE_MISSING",
            "unknown_untrusted_log":
                "UNKNOWN_CT_LOG",
        }
        for key, code in expected.items():
            with self.subTest(key=key):
                reasons = self.results[key]["safe"]["reasons"]
                self.assertTrue(any(code in reason for reason in reasons),
                                (code, reasons))

    def test_naive_regional_divergence_is_reproduced_but_safe_converges(self):
        result = run_naive_regional_divergence(82301)
        self.assertTrue(result["naive_conclusion_diverged"])
        self.assertTrue(result["safe_region_converged"])
        self.assertFalse(result["safe_final_accepted"])

    def test_small_valid_campaign_has_full_success(self):
        campaign = run_valid_campaign(load=24, seed=909)
        self.assertEqual(campaign["rejected_count"], 0)
        self.assertEqual(campaign["accepted"], 24)
        self.assertGreaterEqual(campaign["success_rate"], 0.999)
        self.assertEqual(campaign["unsafe_acceptance_count"], 0)
        self.assertTrue(all(
            len(verdict["valid_log_ids"]) == 3
            for verdict in campaign["first_verdicts"]
        ))


class DirectPipelineTests(unittest.TestCase):
    def test_three_distinct_fresh_logs_accept(self):
        world = build_world(seed=7, clock_start_ms=1_000)
        pipeline = CTValidationPipeline(world)
        certificate = world.make_certificate(
            0, cert_id="unit-valid-cert", created_at_ms=1_000
        )
        log_ids = ["ct-alpha", "ct-beta", "ct-gamma"]
        for log_id in log_ids:
            world.log(log_id).issue_sct(certificate, at_ms=1_000)
        verdict = pipeline.collect_and_verify_safe(
            certificate, log_ids, region="region-a", now_ms=1_000
        )
        self.assertTrue(verdict.accepted, verdict.reasons)
        self.assertEqual(verdict.valid_log_ids, log_ids)
        self.assertEqual(verdict.status, "ACCEPTED")

    def test_one_log_proof_cannot_fill_missing_distinct_log(self):
        world = build_world(seed=8, clock_start_ms=2_000)
        pipeline = CTValidationPipeline(world)
        certificate = world.make_certificate(
            1, cert_id="unit-two-logs", created_at_ms=2_000
        )
        for log_id in ["ct-alpha", "ct-beta"]:
            world.log(log_id).issue_sct(certificate, at_ms=2_000)
        verdict = pipeline.collect_and_verify_safe(
            certificate, ["ct-alpha", "ct-beta"], region="region-a",
            now_ms=2_000,
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.status, "REJECTED")
        self.assertEqual(len(verdict.valid_log_ids), 2)


if __name__ == "__main__":
    unittest.main()
