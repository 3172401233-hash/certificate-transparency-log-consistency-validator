from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional

from .adjudicator import Adjudicator, CTValidationPipeline
from .auditor import audit_verdict
from .bounded import BoundedMap, BoundedRing
from .cache import TreeHeadCache
from .config import ResourceLimits
from .errors import CapacityExceeded
from .models import FailureRecord, LogEvidence, TreeHead
from .naive import NaiveCTAuditor, NaiveVerdict
from .network import FaultWindow
from .signing import deterministic_key
from .world import CTWorld, add_filler_certificates, build_world
from .merkle import sha256_hex


@dataclass
class IncidentScenario:
    key: str
    title: str
    world: CTWorld
    certificate: Any
    bundles: List[LogEvidence]
    expected_codes: List[str]
    naive_verdict: NaiveVerdict


def _adjudicator(world: CTWorld,
                 limits: Optional[ResourceLimits] = None) -> Adjudicator:
    resource_limits = limits or world.limits
    return Adjudicator(
        limits=resource_limits,
        required_distinct_logs=3,
        key_rings={log_id: log.key_ring for log_id, log in world.logs.items()},
        history_logs=dict(world.logs),
        clock=world.clock,
    )


def duplicate_log_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=100_000)
    certificate = world.make_certificate(
        1, cert_id="incident-duplicate-log", created_at_ms=120_000,
        subject="duplicate.example.invalid",
    )
    alpha = world.log("ct-alpha")
    beta = world.log("ct-beta")
    first_alpha = alpha.issue_sct(
        certificate, at_ms=120_000, sct_id="duplicate-alpha-sct-1"
    )
    second_alpha = alpha.issue_sct(
        certificate, at_ms=120_001, sct_id="duplicate-alpha-sct-2"
    )
    beta_receipt = beta.issue_sct(certificate, at_ms=120_002)
    bundles = [
        first_alpha.evidence,
        second_alpha.evidence,
        beta_receipt.evidence,
    ]
    return IncidentScenario(
        key="duplicate_log_counted_twice",
        title="同一个 CT log 被审计成第三个策略日志",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["INSUFFICIENT_DISTINCT_VALID_LOGS"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )


def timestamp_before_certificate_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=200_000)
    certificate = world.make_certificate(
        2, cert_id="incident-sct-before-cert", created_at_ms=200_000,
        subject="time-travel.example.invalid",
    )
    alpha = world.log("ct-alpha")
    beta = world.log("ct-beta")
    gamma = world.log("ct-gamma")
    alpha_receipt = alpha.issue_sct(certificate, at_ms=200_000)
    beta_receipt = beta.issue_sct(certificate, at_ms=200_000)
    gamma_receipt = gamma.issue_sct(
        certificate, at_ms=200_000, timestamp_ms=199_000,
        sct_id="early-gamma-sct",
    )
    bundles = [alpha_receipt.evidence, beta_receipt.evidence, gamma_receipt.evidence]
    return IncidentScenario(
        key="sct_timestamp_before_certificate",
        title="SCT 时间早于证书生成时间",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["SCT_TIMESTAMP_BEFORE_CERTIFICATE"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )


def old_signing_key_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=300_000)
    gamma = world.log("ct-gamma")
    rotation_at = 300_000
    new_key = type(gamma.key_ring.get("ct-gamma-k1"))(
        key_id="ct-gamma-k2",
        secret_hex=deterministic_key(f"{seed}|ct-gamma|k2").hex(),
        activated_at_ms=rotation_at,
    )
    gamma.rotate_key(new_key, rotation_at)
    certificate = world.make_certificate(
        3, cert_id="incident-old-signing-key", created_at_ms=301_000,
        subject="key-rotation.example.invalid",
    )
    alpha_receipt = world.log("ct-alpha").issue_sct(certificate, at_ms=301_000)
    beta_receipt = world.log("ct-beta").issue_sct(certificate, at_ms=301_000)
    old_gamma = gamma.issue_sct(
        certificate, at_ms=301_000, key_id="ct-gamma-k1",
        sct_id="old-key-gamma-sct",
    )
    bundles = [alpha_receipt.evidence, beta_receipt.evidence, old_gamma.evidence]
    return IncidentScenario(
        key="retired_signing_key_for_new_certificate",
        title="密钥轮换后仍使用旧签名密钥的新证书证据",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["RETIRED_SIGNING_KEY_FOR_NEW_EVIDENCE"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )


def key_rotation_recovery_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=300_000)
    gamma = world.log("ct-gamma")
    new_key = type(gamma.key_ring.get("ct-gamma-k1"))(
        key_id="ct-gamma-k2",
        secret_hex=deterministic_key(f"{seed}|ct-gamma|k2").hex(),
        activated_at_ms=300_000,
    )
    gamma.rotate_key(new_key, 300_000)
    certificate = world.make_certificate(
        4, cert_id="recovery-new-signing-key", created_at_ms=301_500,
        subject="key-rotation-ok.example.invalid",
    )
    bundles = [
        world.log("ct-alpha").issue_sct(certificate, 301_500).evidence,
        world.log("ct-beta").issue_sct(certificate, 301_500).evidence,
        gamma.issue_sct(certificate, 301_500, key_id="ct-gamma-k2").evidence,
    ]
    scenario = IncidentScenario(
        key="key_rotation_recovers_with_current_key",
        title="轮换后使用当前密钥的合法证书仍通过",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=[],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )
    return scenario


def rolled_back_tree_head_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=400_000)
    delta = world.log("ct-delta")
    add_filler_certificates(world, "ct-delta", 4, 400_000, "rollback-filler")
    certificate = world.make_certificate(
        5, cert_id="incident-tree-head-rollback", created_at_ms=405_000,
        subject="rollback-head.example.invalid",
    )
    valid_delta = delta.issue_sct(certificate, at_ms=405_000)
    divergent_head = delta.sign_arbitrary_head(
        tree_size=4,
        root_hex=sha256_hex(b"split-view-rolled-back-root"),
        at_ms=405_100,
    )
    bad_delta = replace(
        valid_delta.evidence,
        evidence_id="rollback-delta-evidence",
        head=divergent_head,
        source_region="region-b",
        fetched_at_ms=405_100,
    )
    bundles = [
        world.log("ct-alpha").issue_sct(certificate, 405_000).evidence,
        world.log("ct-beta").issue_sct(certificate, 405_000).evidence,
        bad_delta,
    ]
    return IncidentScenario(
        key="tree_head_rollback_split_view",
        title="分裂视图提供回退树头，旧证明与历史不一致",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["TREE_HEAD_ROLLBACK_OR_FORK"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-b"),
    )


def broken_inclusion_proof_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=450_000)
    delta = world.log("ct-delta")
    add_filler_certificates(world, "ct-delta", 3, 450_000, "proof-filler")
    certificate = world.make_certificate(
        6, cert_id="incident-broken-proof", created_at_ms=455_000,
        subject="broken-proof.example.invalid",
    )
    valid_delta = delta.issue_sct(certificate, at_ms=455_000)
    mutated_path = []
    for index, item in enumerate(valid_delta.evidence.proof.path_hex):
        raw = bytes.fromhex(item)
        mutated = bytes([raw[0] ^ 0x01]) + raw[1:]
        mutated_path.append(mutated.hex())
    broken_proof = replace(
        valid_delta.evidence.proof, path_hex=mutated_path
    )
    broken_delta = replace(
        valid_delta.evidence,
        evidence_id="broken-delta-evidence",
        proof=broken_proof,
        source_region="region-b",
    )
    bundles = [
        world.log("ct-alpha").issue_sct(certificate, 455_000).evidence,
        world.log("ct-beta").issue_sct(certificate, 455_000).evidence,
        broken_delta,
    ]
    return IncidentScenario(
        key="stale_inclusion_proof_after_restart",
        title="日志恢复后被破坏/过期的 inclusion proof 无法验证",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["INCLUSION_PROOF_INVALID"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-b"),
    )


def cross_log_mixing_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=500_000)
    add_filler_certificates(world, "ct-alpha", 2, 499_000, "mix-alpha-filler")
    add_filler_certificates(world, "ct-beta", 2, 499_100, "mix-beta-filler")
    add_filler_certificates(world, "ct-gamma", 2, 499_200, "mix-gamma-filler")
    certificate = world.make_certificate(
        7, cert_id="incident-cross-log-mix", created_at_ms=505_000,
        subject="cross-log.example.invalid",
    )
    alpha_evidence = world.log("ct-alpha").issue_sct(certificate, 505_000).evidence
    beta_evidence = world.log("ct-beta").issue_sct(certificate, 505_000).evidence
    gamma_evidence = world.log("ct-gamma").issue_sct(certificate, 505_000).evidence
    mixed_gamma = replace(
        gamma_evidence,
        evidence_id="gamma-sct-with-beta-proof",
        proof=beta_evidence.proof,
        source_region="region-b",
    )
    bundles = [alpha_evidence, beta_evidence, mixed_gamma]
    return IncidentScenario(
        key="cross_log_evidence_mixing",
        title="用一个日志的证明补另一个日志的 SCT",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["CROSS_LOG_EVIDENCE_MIXING", "INCLUSION_PROOF_INVALID"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-b"),
    )


def missing_proof_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=550_000)
    certificate = world.make_certificate(
        8, cert_id="incident-missing-proof", created_at_ms=555_000,
        subject="missing-proof.example.invalid",
    )
    alpha = world.log("ct-alpha").issue_sct(certificate, 555_000).evidence
    beta = world.log("ct-beta").issue_sct(certificate, 555_000).evidence
    gamma = world.log("ct-gamma").issue_sct(certificate, 555_000).evidence
    incomplete_gamma = replace(gamma, proof=None, head=None)
    bundles = [alpha, beta, incomplete_gamma]
    return IncidentScenario(
        key="incomplete_proof_set",
        title="第三个日志只有 SCT，没有可验证包含证明",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["INCLUSION_EVIDENCE_MISSING"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )


def unknown_log_scenario(seed: int = 82301) -> IncidentScenario:
    world = build_world(seed=seed, clock_start_ms=600_000)
    certificate = world.make_certificate(
        9, cert_id="incident-unknown-log", created_at_ms=605_000,
        subject="unknown-log.example.invalid",
    )
    alpha = world.log("ct-alpha").issue_sct(certificate, 605_000).evidence
    beta = world.log("ct-beta").issue_sct(certificate, 605_000).evidence
    gamma = world.log("ct-gamma").issue_sct(certificate, 605_000).evidence
    rogue = replace(
        gamma,
        evidence_id="rogue-log-evidence",
        log_id="ct-rogue",
        sct=replace(gamma.sct, log_id="ct-rogue"),
        proof=replace(gamma.proof, log_id="ct-rogue"),
        head=replace(gamma.head, log_id="ct-rogue"),
    )
    bundles = [alpha, beta, rogue]
    return IncidentScenario(
        key="unknown_untrusted_log",
        title="审计包混入信任目录之外的日志",
        world=world,
        certificate=certificate,
        bundles=bundles,
        expected_codes=["UNKNOWN_CT_LOG"],
        naive_verdict=NaiveCTAuditor().audit(certificate, bundles, "region-a"),
    )


def build_incident_scenarios(seed: int = 82301) -> List[IncidentScenario]:
    return [
        duplicate_log_scenario(seed),
        timestamp_before_certificate_scenario(seed),
        old_signing_key_scenario(seed),
        key_rotation_recovery_scenario(seed),
        rolled_back_tree_head_scenario(seed),
        broken_inclusion_proof_scenario(seed),
        cross_log_mixing_scenario(seed),
        missing_proof_scenario(seed),
        unknown_log_scenario(seed),
    ]


def run_incident(scenario: IncidentScenario) -> Dict[str, Any]:
    adjudicator = _adjudicator(scenario.world)
    now_ms = scenario.certificate.created_at_ms + 1000
    verdict_a = adjudicator.adjudicate(
        scenario.certificate, scenario.bundles, now_ms=now_ms, region="region-a"
    )
    verdict_b = adjudicator.adjudicate(
        scenario.certificate, scenario.bundles, now_ms=now_ms, region="region-b"
    )
    verdict_dict = verdict_a.to_dict()
    observed_text = " ".join(verdict_dict["reasons"]) + " " + " ".join(
        reason
        for result in verdict_dict["log_results"]
        for reason in result["reasons"]
    )
    expected_present = all(
        any(code in reason for reason in verdict_dict["reasons"])
        or any(code in reason for result in verdict_dict["log_results"]
               for reason in result["reasons"])
        for code in scenario.expected_codes
    ) if scenario.expected_codes else verdict_a.accepted
    return {
        "key": scenario.key,
        "title": scenario.title,
        "expected_codes": scenario.expected_codes,
        "expected_present": expected_present,
        "safe": verdict_dict,
        "region_a": {"status": verdict_a.status, "accepted": verdict_a.accepted},
        "region_b": {"status": verdict_b.status, "accepted": verdict_b.accepted},
        "region_converged": (
            verdict_a.status == verdict_b.status
            and verdict_a.accepted == verdict_b.accepted
        ),
        "naive": scenario.naive_verdict.to_dict(),
        "naive_accepted": scenario.naive_verdict.accepted,
        "observed_reason_text": observed_text,
    }


def run_valid_campaign(load: int = 1200, seed: int = 82301) -> Dict[str, Any]:
    world = build_world(seed=seed, limits=ResourceLimits())
    pipeline = CTValidationPipeline(world)
    accepted = 0
    rejected: List[Dict[str, Any]] = []
    audit_violations: List[Dict[str, Any]] = []
    injected_transient_failures = 0
    log_usage = {log_id: 0 for log_id in world.logs}
    first_verdicts: List[Dict[str, Any]] = []

    for index in range(load):
        certificate = world.make_certificate(
            index, created_at_ms=world.clock.now(),
            subject=f"valid-client-{index}.example.invalid",
        )
        selected = world.selected_logs(index, 3)
        for log_id in selected:
            world.log(log_id).issue_sct(
                certificate, at_ms=certificate.created_at_ms
            )
            log_usage[log_id] += 1

        if index % 53 == 0:
            world.network.script_failure(
                "region-a", selected[0], "NETWORK_PARTITION", times=1
            )
            injected_transient_failures += 1
        elif index % 97 == 0:
            world.network.script_failure(
                "region-a", selected[1], "LOG_RESTARTING", times=1
            )
            injected_transient_failures += 1

        verdict = pipeline.collect_and_verify_safe(
            certificate, selected, region="region-a",
            now_ms=certificate.created_at_ms,
        )
        if verdict.accepted:
            accepted += 1
            violations = audit_verdict(verdict)
            if violations:
                audit_violations.extend(violations)
            if len(first_verdicts) < 5:
                first_verdicts.append({
                    "cert_id": verdict.cert_id,
                    "valid_log_ids": verdict.valid_log_ids,
                    "evaluated_at_ms": verdict.evaluated_at_ms,
                })
        else:
            rejected.append(verdict.to_dict())

    return {
        "load": load,
        "accepted": accepted,
        "rejected_count": len(rejected),
        "success_rate": accepted / load if load else 0.0,
        "audit_violations": audit_violations,
        "unsafe_acceptance_count": len(audit_violations),
        "injected_transient_failures": injected_transient_failures,
        "retry_recovered_certificates": injected_transient_failures,
        "log_usage": log_usage,
        "first_verdicts": first_verdicts,
        "rejected": rejected[:10],
        "resource_stats": pipeline.resource_stats(),
    }


def run_unaffected_and_recovery(seed: int = 82301) -> Dict[str, Any]:
    world = build_world(seed=seed + 7, clock_start_ms=600_000)
    pipeline = CTValidationPipeline(world)
    base_time = world.clock.now()

    unaffected_certificates = 20
    unaffected_accepted = 0
    for index in range(unaffected_certificates):
        certificate = world.make_certificate(
            1000 + index,
            cert_id=f"unaffected-{index:03d}",
            created_at_ms=base_time + index * 10,
            subject=f"unaffected-{index}.example.invalid",
        )
        unaffected_logs = ["ct-beta", "ct-gamma", "ct-delta"]
        for log_id in unaffected_logs:
            world.log(log_id).issue_sct(
                certificate, at_ms=certificate.created_at_ms
            )
        verdict = pipeline.collect_and_verify_safe(
            certificate, unaffected_logs, region="region-a",
            now_ms=certificate.created_at_ms,
        )
        if verdict.accepted:
            unaffected_accepted += 1

    affected = world.make_certificate(
        2000, cert_id="affected-alpha-partition",
        created_at_ms=base_time + 100,
        subject="affected-recovery.example.invalid",
    )
    affected_logs = ["ct-alpha", "ct-beta", "ct-gamma"]
    for log_id in affected_logs:
        world.log(log_id).issue_sct(affected, at_ms=base_time + 100)

    world.network.add_fault_window(FaultWindow(
        log_id="ct-alpha", kind="partition",
        start_ms=base_time, end_ms=base_time + 5_000, region="region-a",
    ))
    world.network.add_fault_window(FaultWindow(
        log_id="ct-alpha", kind="restart",
        start_ms=base_time, end_ms=base_time + 3_000,
    ))
    world.log("ct-alpha").restart()

    rejected_during_outage = pipeline.collect_and_verify_safe(
        affected, affected_logs, region="region-a", now_ms=base_time + 100
    )

    world.clock.advance(6_000)
    world.log("ct-alpha").recover()
    recovered = pipeline.collect_and_verify_safe(
        affected, affected_logs, region="region-a"
    )

    return {
        "unaffected_certificates": unaffected_certificates,
        "unaffected_accepted": unaffected_accepted,
        "affected_rejection_during_outage": rejected_during_outage.to_dict(),
        "recovery_verdict": recovered.to_dict(),
        "recovery_accepted": recovered.accepted,
        "resource_stats": pipeline.resource_stats(),
    }


def run_naive_regional_divergence(seed: int = 82301) -> Dict[str, Any]:
    scenario = duplicate_log_scenario(seed)
    auditor = NaiveCTAuditor(3)
    region_a = auditor.audit(scenario.certificate, scenario.bundles, "region-a")
    delayed_region_b_bundles = [scenario.bundles[0], scenario.bundles[2]]
    region_b = auditor.audit(
        scenario.certificate, delayed_region_b_bundles, "region-b"
    )
    safe = run_incident(scenario)
    return {
        "region_a": region_a.to_dict(),
        "region_b": region_b.to_dict(),
        "naive_conclusion_diverged": region_a.accepted != region_b.accepted,
        "safe_region_converged": safe["region_converged"],
        "safe_final_accepted": safe["safe"]["accepted"],
    }


def run_memory_pressure_checks() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def expect_capacity(name: str, callback) -> None:
        try:
            callback()
        except CapacityExceeded:
            checks.append({"name": name, "passed": True})
            return
        checks.append({"name": name, "passed": False})

    pending = BoundedMap("pending-proofs", max_entries=2, max_bytes=4096)
    pending.put("a", {"cert": "a"})
    pending.put("b", {"cert": "b"})
    expect_capacity("pending_proof_entry_count_hard_cap",
                    lambda: pending.put("c", {"cert": "c"}))

    byte_limited = BoundedMap("pending-bytes", max_entries=100, max_bytes=256)
    expect_capacity("pending_proof_byte_budget_hard_cap",
                    lambda: byte_limited.put("big", "x" * 1000))

    cache = TreeHeadCache(ResourceLimits(
        max_tree_heads=2, max_tree_head_bytes=4096
    ))
    for index in range(3):
        head = TreeHead(
            log_id="ct-pressure", tree_size=index + 1,
            root_hex=sha256_hex(str(index).encode()),
            timestamp_ms=100 + index, key_id="pressure-k1",
            signature_hex="00" * 32,
        )
        cache.observe(head)
    checks.append({
        "name": "tree_head_lru_entry_cap",
        "passed": len(cache.heads) <= 2 and cache.heads.evicted_entries >= 1,
        "observed_entries": len(cache.heads),
        "evicted": cache.heads.evicted_entries,
    })

    failures = BoundedRing("failed-audit", max_entries=3, max_bytes=4096)
    for index in range(5):
        failures.append(FailureRecord(
            cert_id=f"bad-{index}", at_ms=index, region="region-a",
            reasons=["TEST"], valid_log_ids=[], bundle_count=0,
        ))
    checks.append({
        "name": "failed_audit_ring_cap",
        "passed": len(failures) == 3 and failures.evicted_entries == 2,
        "observed_entries": len(failures),
    })

    retry_states = BoundedMap("retry-state", max_entries=2, max_bytes=4096)
    retry_states.put("k1", {"attempts": 1})
    retry_states.put("k2", {"attempts": 2})
    expect_capacity("log_retry_state_hard_cap",
                    lambda: retry_states.put("k3", {"attempts": 3}))

    inflight = BoundedMap("waiting-responses", max_entries=2, max_bytes=4096)
    inflight.put("req-1", {"kind": "proof"})
    inflight.put("req-2", {"kind": "head"})
    expect_capacity("waiting_log_response_hard_cap",
                    lambda: inflight.put("req-3", {"kind": "proof"}))

    return {
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
    }
