import json
import os
import time
from typing import Any, Dict, List, Optional

from .scenarios import (
    build_incident_scenarios,
    run_incident,
    run_memory_pressure_checks,
    run_naive_regional_divergence,
    run_unaffected_and_recovery,
    run_valid_campaign,
)


FORBIDDEN_CODES = {
    "SCT_TIMESTAMP_BEFORE_CERTIFICATE",
    "TREE_HEAD_ROLLBACK",
    "TREE_HEAD_DIVERGENCE",
    "TREE_HEAD_ROLLBACK_OR_FORK",
    "CROSS_LOG_EVIDENCE_MIXING",
    "INCLUSION_PROOF_INVALID",
    "INCLUSION_EVIDENCE_MISSING",
    "RETIRED_SIGNING_KEY_FOR_NEW_EVIDENCE",
    "UNKNOWN_CT_LOG",
}


def _gate(name: str, passed: bool, expected: Any, observed: Any,
          details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "expected": expected,
        "observed": observed,
        "details": details or {},
    }


def _iter_cap_stats(value: Any, path: str = "root"):
    if isinstance(value, dict):
        if "max_entries" in value and "entries" in value:
            yield path, value
        if "max_bytes" in value and "used_bytes_estimate" in value:
            yield path, value
        for key, child in value.items():
            yield from _iter_cap_stats(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _iter_cap_stats(child, f"{path}[{index}]")


def _resource_cap_gates(resource_stats: Dict[str, Any]) -> List[Dict[str, Any]]:
    gates = []
    violations = []
    checked_stores = 0
    for path, stats in _iter_cap_stats(resource_stats):
        checked_stores += 1
        entry_ok = stats.get("entries", 0) <= stats.get("max_entries", 10**18)
        byte_ok = stats.get("used_bytes_estimate", 0) <= stats.get("max_bytes", 10**18)
        if not entry_ok or not byte_ok:
            violations.append({
                "path": path,
                "entries": stats.get("entries"),
                "max_entries": stats.get("max_entries"),
                "used_bytes_estimate": stats.get("used_bytes_estimate"),
                "max_bytes": stats.get("max_bytes"),
            })
    gates.append(_gate(
        "all_bounded_stores_respect_count_and_byte_limits",
        not violations and checked_stores > 0,
        "every BoundedMap/BoundedRing/TreeHeadCache within limits",
        {"checked_stat_records": checked_stores, "violations": violations},
    ))
    return gates


def run_acceptance(load: int = 1200, seed: int = 82301,
                   output_path: Optional[str] = None,
                   result_path: Optional[str] = None,
                   write_reports: bool = True) -> Dict[str, Any]:
    started = time.perf_counter()
    scenarios = build_incident_scenarios(seed)
    incidents = [run_incident(scenario) for scenario in scenarios]
    campaign = run_valid_campaign(load=load, seed=seed)
    recovery = run_unaffected_and_recovery(seed)
    regional_naive = run_naive_regional_divergence(seed)
    pressure = run_memory_pressure_checks()
    elapsed = time.perf_counter() - started

    gates: List[Dict[str, Any]] = []
    negative_incidents = [
        item for item in incidents
        if item["key"] != "key_rotation_recovers_with_current_key"
    ]
    recovery_incident = next(
        item for item in incidents
        if item["key"] == "key_rotation_recovers_with_current_key"
    )

    bad_safe_accepts = [
        item["key"] for item in negative_incidents if item["safe"]["accepted"]
    ]
    gates.append(_gate(
        "all_malicious_and_faulty_evidence_sets_are_rejected",
        not bad_safe_accepts,
        "0 accepted negative cases",
        {"accepted_negative_keys": bad_safe_accepts,
         "negative_case_count": len(negative_incidents)},
    ))

    missing_codes = [
        {"key": item["key"], "expected": item["expected_codes"]}
        for item in negative_incidents
        if not item["expected_present"]
    ]
    gates.append(_gate(
        "each_incident_emits_its_specific_rejection_code",
        not missing_codes,
        "all expected stable codes present",
        missing_codes,
    ))

    gates.append(_gate(
        "current_key_after_rotation_accepts_valid_certificate",
        recovery_incident["safe"]["accepted"] and recovery_incident["expected_present"],
        "ACCEPTED",
        recovery_incident["safe"]["status"],
    ))

    region_mismatches = [
        item["key"] for item in incidents if not item["region_converged"]
    ]
    gates.append(_gate(
        "safe_regions_return_same_final_verdict_for_each_case",
        not region_mismatches and regional_naive["safe_region_converged"],
        "0 regional verdict mismatches",
        {"mismatched_keys": region_mismatches,
         "naive_divergence_reproduced": regional_naive["naive_conclusion_diverged"]},
    ))

    naive_accepted_negative = [
        item["key"] for item in negative_incidents if item["naive_accepted"]
    ]
    gates.append(_gate(
        "naive_auditor_reproduces_unsafe_acceptance_pathologies",
        len(naive_accepted_negative) >= 7
        and regional_naive["naive_conclusion_diverged"],
        "at least 7 negative controls accepted by naive auditor and regional divergence",
        {"naive_accepted_keys": naive_accepted_negative,
         "regional_divergence": regional_naive["naive_conclusion_diverged"]},
    ))

    success_rate = campaign["success_rate"]
    gates.append(_gate(
        "valid_certificate_success_rate_above_99_9_percent",
        success_rate >= 0.999 and campaign["rejected_count"] == 0,
        ">= 0.999",
        {"success_rate": success_rate, "accepted": campaign["accepted"],
         "load": load, "rejected": campaign["rejected_count"]},
    ))

    forbidden_acceptance_count = len(bad_safe_accepts)
    gates.append(_gate(
        "zero_un_tree_rollback_or_cross_log_acceptances",
        forbidden_acceptance_count == 0
        and not campaign.get("audit_violations"),
        0,
        {
            "negative_case_accepts": forbidden_acceptance_count,
            "campaign_audit_violations": campaign.get("audit_violations", []),
        },
        {"forbidden_codes": sorted(FORBIDDEN_CODES)},
    ))

    gates.append(_gate(
        "unaffected_logs_keep_verifying_during_alpha_outage",
        recovery["unaffected_accepted"] == recovery["unaffected_certificates"]
        and recovery["recovery_accepted"],
        {"unaffected_accepted": recovery["unaffected_certificates"],
         "recovery_accepted": True},
        {"unaffected_accepted": recovery["unaffected_accepted"],
         "unaffected_total": recovery["unaffected_certificates"],
         "outage_verdict": recovery["affected_rejection_during_outage"]["status"],
         "recovery_status": recovery["recovery_verdict"]["status"]},
    ))

    pressure_passed = pressure["all_passed"]
    failed_pressure = [check for check in pressure["checks"] if not check["passed"]]
    gates.append(_gate(
        "memory_caps_are_real_and_enforced",
        pressure_passed,
        "all capacity probes pass",
        {"failed_checks": failed_pressure,
         "check_count": len(pressure["checks"])},
    ))
    gates.extend(_resource_cap_gates(campaign["resource_stats"]))

    transient_recovered = campaign["retry_recovered_certificates"]
    gates.append(_gate(
        "transient_log_failures_are_retried_and_recovered",
        transient_recovered > 0 and campaign["rejected_count"] == 0,
        "at least one injected transient recovery",
        {"injected": campaign["injected_transient_failures"],
         "recovered": transient_recovered},
    ))

    passed_gates = sum(1 for gate in gates if gate["passed"])
    overall_passed = passed_gates == len(gates)
    report = {
        "task": "certificate-transparency-log-consistency-validator",
        "schema_version": "1.0",
        "status": "PASS" if overall_passed else "FAIL",
        "seed": seed,
        "load": load,
        "elapsed_seconds": round(elapsed, 6),
        "thresholds": {
            "valid_success_rate_min": 0.999,
            "forbidden_acceptance_count_max": 0,
            "region_verdict_mismatch_count_max": 0,
        },
        "summary": {
            "gates_passed": passed_gates,
            "gates_total": len(gates),
            "valid_success_rate": success_rate,
            "valid_accepted": campaign["accepted"],
            "valid_load": load,
            "forbidden_acceptance_count": forbidden_acceptance_count,
            "independent_audit_violations": len(campaign.get("audit_violations", [])),
            "region_mismatch_count": len(region_mismatches),
            "negative_incident_count": len(negative_incidents),
            "naive_unsafe_accept_count": len(naive_accepted_negative),
            "transient_recovered": transient_recovered,
            "unaffected_accepted": recovery["unaffected_accepted"],
            "memory_pressure_passed": pressure_passed,
        },
        "gates": gates,
        "incidents": incidents,
        "campaign": campaign,
        "partition_recovery": recovery,
        "naive_regional_divergence": regional_naive,
        "memory_pressure": pressure,
    }

    if write_reports:
        if output_path:
            output = os.path.abspath(output_path)
            os.makedirs(os.path.dirname(output), exist_ok=True)
            with open(output, "w", encoding="utf-8") as handle:
                json.dump(report, handle, ensure_ascii=False, indent=2, sort_keys=False)
                handle.write("\n")
        if result_path:
            result = {
                "task": report["task"],
                "passed": overall_passed,
                "status": report["status"],
                "gates_passed": passed_gates,
                "gates_total": len(gates),
                "seed": seed,
                "load": load,
                "valid_success_rate": success_rate,
                "valid_accepted": campaign["accepted"],
                "forbidden_acceptance_count": forbidden_acceptance_count,
                "region_mismatch_count": len(region_mismatches),
                "naive_unsafe_accept_count": len(naive_accepted_negative),
                "memory_pressure_passed": pressure_passed,
                "report": output_path or "artifacts/ct-log-consistency-report.json",
            }
            result_file = os.path.abspath(result_path)
            os.makedirs(os.path.dirname(result_file), exist_ok=True)
            with open(result_file, "w", encoding="utf-8") as handle:
                json.dump(result, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
    return report


def print_summary(report: Dict[str, Any]) -> None:
    summary = report["summary"]
    print("Certificate Transparency log consistency validation")
    print(f"  status: {report['status']}")
    print(f"  gates: {summary['gates_passed']}/{summary['gates_total']} passed")
    print(f"  seed: {report['seed']} load: {report['load']}")
    print(f"  valid success rate: {summary['valid_success_rate']:.6f} "
          f"({summary['valid_accepted']}/{summary['valid_load']})")
    print(f"  forbidden accepts: {summary['forbidden_acceptance_count']}")
    print(f"  regional mismatches: {summary['region_mismatch_count']}")
    print(f"  naive unsafe negative controls: {summary['naive_unsafe_accept_count']}")
    print(f"  transient recoveries: {summary['transient_recovered']}")
    print(f"  unaffected log certificates: {summary['unaffected_accepted']}")
    print(f"  memory caps: {summary['memory_pressure_passed']}")
    for gate in report["gates"]:
        marker = "[PASS]" if gate["passed"] else "[FAIL]"
        print(f"  {marker} {gate['name']}")
