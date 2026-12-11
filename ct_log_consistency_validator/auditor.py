from typing import Any, Dict, List, Optional

from .config import DEFAULT_POLICY_REQUIRED_LOGS
from .models import Verdict


FORBIDDEN_VERDICT_CODES = {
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


def audit_verdict(verdict: Verdict,
                  required_distinct_logs: Optional[int] = None) -> List[Dict[str, Any]]:
    """Independently audit an accepted verdict's counting and proof chain."""
    violations: List[Dict[str, Any]] = []
    required = required_distinct_logs or verdict.required_distinct_logs or DEFAULT_POLICY_REQUIRED_LOGS

    if not verdict.accepted:
        return violations

    if len(verdict.valid_log_ids) < required:
        violations.append({
            "code": "ACCEPTED_WITHOUT_ENOUGH_DISTINCT_LOGS",
            "cert_id": verdict.cert_id,
            "observed": len(verdict.valid_log_ids),
            "required": required,
        })

    if len(set(verdict.valid_log_ids)) != len(verdict.valid_log_ids):
        violations.append({
            "code": "DUPLICATE_LOG_ID_IN_VALID_SET",
            "cert_id": verdict.cert_id,
            "valid_log_ids": verdict.valid_log_ids,
        })

    successful_results = {}
    for result in verdict.log_results:
        if result.ok:
            successful_results.setdefault(result.log_id, result)

    for log_id in verdict.valid_log_ids:
        result = successful_results.get(log_id)
        if result is None:
            violations.append({
                "code": "ACCEPTED_LOG_WITHOUT_VALID_RESULT",
                "cert_id": verdict.cert_id,
                "log_id": log_id,
            })
            continue
        required_checks = ("sct_signature", "sct_key_epoch",
                           "sct_not_before_certificate", "head_signature",
                           "inclusion_proof", "append_only_history",
                           "log_id_binding")
        missing = [name for name in required_checks
                   if not result.checks.get(name, False)]
        if missing:
            violations.append({
                "code": "ACCEPTED_LOG_MISSING_PROOF_CHECKS",
                "cert_id": verdict.cert_id,
                "log_id": log_id,
                "missing_checks": missing,
                "reasons": result.reasons,
            })

    return violations


def audit_verdicts(verdicts: List[Verdict]) -> List[Dict[str, Any]]:
    violations = []
    for verdict in verdicts:
        violations.extend(audit_verdict(verdict))
    return violations
