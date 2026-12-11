from dataclasses import dataclass, field
from typing import List, Optional

from .models import Certificate, LogEvidence


@dataclass
class NaiveVerdict:
    cert_id: str
    accepted: bool
    required_distinct_logs: int
    counted_entries: int
    unique_log_ids: int
    region: str = "naive"
    pathologies: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cert_id": self.cert_id,
            "accepted": self.accepted,
            "required_distinct_logs": self.required_distinct_logs,
            "counted_entries": self.counted_entries,
            "unique_log_ids": self.unique_log_ids,
            "region": self.region,
            "pathologies": self.pathologies,
            "reasons": self.reasons,
        }


class NaiveCTAuditor:
    """Buggy baseline that models the incident's region-local audit logic.

    It counts evidence rows instead of distinct logs and does not verify
    Merkle inclusion, certificate timestamps, key epochs or head monotonicity.
    It is intentionally not used by the safe acceptance path.
    """

    def __init__(self, required_distinct_logs: int = 3) -> None:
        self.required = required_distinct_logs

    def audit(self, certificate: Certificate,
              bundles: List[LogEvidence],
              region: str = "naive") -> NaiveVerdict:
        pathologies: List[str] = []
        reasons: List[str] = []
        log_ids = [bundle.log_id for bundle in bundles]
        unique_logs = sorted(set(log_ids))

        if len(log_ids) != len(unique_logs):
            pathologies.append("DUPLICATE_LOG_COUNTED_AS_SEPARATE_POLICY_LOG")

        for bundle in bundles:
            sct = bundle.sct
            if sct.cert_fingerprint != certificate.fingerprint:
                pathologies.append("CERTIFICATE_BINDING_NOT_CHECKED")
            if sct.timestamp_ms < certificate.created_at_ms:
                pathologies.append("SCT_TIMESTAMP_BEFORE_CERTIFICATE_IGNORED")
            if bundle.proof is None or bundle.head is None:
                pathologies.append("INCLUSION_PROOF_NOT_VERIFIED")
            elif (bundle.proof.log_id != bundle.log_id or
                  bundle.head.log_id != bundle.log_id or
                  bundle.proof.log_id != bundle.head.log_id):
                pathologies.append("CROSS_LOG_EVIDENCE_MIXING_IGNORED")
            if bundle.head is not None and bundle.head.tree_size < 1:
                pathologies.append("TREE_HEAD_ROLLBACK_IGNORED")

        has_proof_anyway = any(bundle.proof is not None for bundle in bundles)
        if has_proof_anyway:
            pathologies.append("MERKLE_INCLUSION_PROOF_NOT_VERIFIED")
        else:
            pathologies.append("NO_INCLUSION_PROOF_REQUIRED")

        accepted = len(bundles) >= self.required
        if not accepted:
            reasons.append(
                f"NAIVE_ROW_COUNT={len(bundles)} below {self.required}"
            )
        return NaiveVerdict(
            cert_id=certificate.cert_id,
            accepted=accepted,
            required_distinct_logs=self.required,
            counted_entries=len(bundles),
            unique_log_ids=len(unique_logs),
            region=region,
            pathologies=sorted(set(pathologies)),
            reasons=reasons,
        )
