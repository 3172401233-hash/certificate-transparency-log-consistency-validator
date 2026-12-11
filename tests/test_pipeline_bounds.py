import unittest

from ct_log_consistency_validator.adjudicator import Adjudicator, CTValidationPipeline
from ct_log_consistency_validator.bounded import BoundedMap
from ct_log_consistency_validator.config import ResourceLimits
from ct_log_consistency_validator.errors import CapacityExceeded
from ct_log_consistency_validator.models import LogEvidence, SCT
from ct_log_consistency_validator.scenarios import (
    run_memory_pressure_checks,
    run_unaffected_and_recovery,
)
from ct_log_consistency_validator.world import build_world


class MemoryAndRecoveryTests(unittest.TestCase):
    def test_memory_pressure_probes_all_pass(self):
        report = run_memory_pressure_checks()
        self.assertTrue(report["all_passed"], report["checks"])
        self.assertGreaterEqual(len(report["checks"]), 6)

    def test_pending_proof_registry_fails_closed_at_capacity(self):
        limits = ResourceLimits(
            max_pending_proofs=1, max_pending_proof_bytes=10**6
        )
        world = build_world(seed=11, limits=limits)
        adjudicator = Adjudicator(
            limits=limits,
            key_rings={
                log_id: log.key_ring for log_id, log in world.logs.items()
            },
            history_logs=dict(world.logs),
            clock=world.clock,
        )
        certificate = world.make_certificate(0, created_at_ms=100)
        first_evidence = LogEvidence(
            evidence_id="e-1",
            cert_id=certificate.cert_id,
            log_id="ct-alpha",
            sct=SCT(
                "s1", "ct-alpha", "ct-alpha-k1", 100,
                certificate.cert_id, certificate.fingerprint, "00" * 32,
            ),
            proof=None,
            head=None,
        )
        second_evidence = LogEvidence(
            evidence_id="e-2",
            cert_id=certificate.cert_id,
            log_id="ct-alpha",
            sct=first_evidence.sct,
            proof=None,
            head=None,
        )
        with self.assertRaises(CapacityExceeded):
            adjudicator.adjudicate(
                certificate, [first_evidence, second_evidence], now_ms=100
            )

    def test_transient_network_failure_is_retried_and_state_cleared(self):
        world = build_world(seed=12, clock_start_ms=3_000)
        pipeline = CTValidationPipeline(world)
        certificate = world.make_certificate(
            0, cert_id="retry-unit", created_at_ms=3_000
        )
        log_ids = ["ct-alpha", "ct-beta", "ct-gamma"]
        for log_id in log_ids:
            world.log(log_id).issue_sct(certificate, at_ms=3_000)
        world.network.script_failure(
            "region-a", "ct-alpha", "NETWORK_PARTITION", times=1
        )
        verdict = pipeline.collect_and_verify_safe(
            certificate, log_ids, region="region-a", now_ms=3_000
        )
        self.assertTrue(verdict.accepted, verdict.reasons)
        self.assertGreaterEqual(world.network.failure_count, 1)
        self.assertEqual(
            pipeline.collector.retry_states.stats()["entries"], 0
        )
        self.assertEqual(pipeline.network.inflight.stats()["entries"], 0)

    def test_partition_outage_rejection_then_recovery_converges(self):
        report = run_unaffected_and_recovery(seed=82301)
        self.assertEqual(
            report["unaffected_accepted"],
            report["unaffected_certificates"],
        )
        self.assertEqual(
            report["affected_rejection_during_outage"]["status"], "REJECTED"
        )
        self.assertTrue(report["recovery_accepted"])
        self.assertEqual(report["recovery_verdict"]["status"], "ACCEPTED")

    def test_bounded_map_can_be_used_directly_for_retry_state(self):
        store = BoundedMap("retry", max_entries=1, max_bytes=1024)
        store.put("one", {"attempts": 1})
        with self.assertRaises(CapacityExceeded):
            store.put("two", {"attempts": 2})


if __name__ == "__main__":
    unittest.main()
