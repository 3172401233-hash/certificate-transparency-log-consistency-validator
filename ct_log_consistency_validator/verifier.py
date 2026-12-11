from typing import Dict, Mapping, Optional

from .bounded import BoundedMap  # noqa: F401  (kept for API symmetry)
from .cache import TreeHeadCache
from .logs import CTLog, KeyRing
from .merkle import parse_hex_path, verify_inclusion
from .models import Certificate, LogEvidence, LogVerification
from .signing import canonical_json, verify_hmac


def verify_log_evidence(
    certificate: Certificate,
    evidence: LogEvidence,
    key_rings: Mapping[str, KeyRing],
    now_ms: int,
    clock_skew_ms: int = 1000,
    head_cache: Optional[TreeHeadCache] = None,
    history_logs: Optional[Mapping[str, CTLog]] = None,
) -> LogVerification:
    """Verify one SCT and its inclusion proof against one specific log."""
    result = LogVerification(
        log_id=evidence.log_id, evidence_id=evidence.evidence_id
    )
    sct = evidence.sct
    proof = evidence.proof
    head = evidence.head

    if proof is None or head is None:
        result.fail("INCLUSION_EVIDENCE_MISSING", "evidence_present")
        return result.finalize()
    result.pass_check("evidence_present")

    binding_ok = (
        sct.log_id == evidence.log_id == proof.log_id == head.log_id
    )
    if binding_ok:
        result.pass_check("log_id_binding")
    else:
        result.fail("CROSS_LOG_EVIDENCE_MIXING", "log_id_binding")

    certificate_binding_ok = (
        evidence.cert_id == certificate.cert_id
        and sct.cert_id == certificate.cert_id
        and sct.cert_fingerprint == certificate.fingerprint
    )
    if certificate_binding_ok:
        result.pass_check("certificate_binding")
    else:
        result.fail("SCT_CERTIFICATE_MISMATCH", "certificate_binding")

    leaf_binding_ok = proof.leaf_hash_hex == certificate.leaf_hash_hex()
    if leaf_binding_ok:
        result.pass_check("leaf_hash_binding")
    else:
        result.fail("PROOF_LEAF_MISMATCH", "leaf_hash_binding")

    key_ring = key_rings.get(evidence.log_id)
    if key_ring is None:
        result.fail("UNKNOWN_CT_LOG", "trusted_log_directory")
    else:
        result.pass_check("trusted_log_directory")

    sct_key = key_ring.get(sct.key_id) if key_ring else None
    if sct_key is None:
        result.fail("UNKNOWN_SIGNING_KEY", "sct_signature")
    else:
        try:
            signature_bytes = bytes.fromhex(sct.signature_hex)
            signature_ok = verify_hmac(
                sct_key.secret,
                canonical_json(sct.unsigned_payload()),
                signature_bytes,
            )
        except ValueError:
            signature_ok = False
        if signature_ok:
            result.pass_check("sct_signature")
        else:
            result.fail("SCT_SIGNATURE_INVALID", "sct_signature")

        if sct_key.is_active_at(sct.timestamp_ms):
            result.pass_check("sct_key_epoch")
        else:
            result.fail("RETIRED_SIGNING_KEY_FOR_NEW_EVIDENCE", "sct_key_epoch")

    time_ok = sct.timestamp_ms >= certificate.created_at_ms
    if time_ok:
        result.pass_check("sct_not_before_certificate")
    else:
        result.fail("SCT_TIMESTAMP_BEFORE_CERTIFICATE",
                    "sct_not_before_certificate")

    future_ok = sct.timestamp_ms <= now_ms + clock_skew_ms
    if future_ok:
        result.pass_check("sct_not_in_future")
    else:
        result.fail("SCT_TIMESTAMP_IN_FUTURE", "sct_not_in_future")

    head_key = key_ring.get(head.key_id) if key_ring else None
    if head_key is None:
        result.fail("UNKNOWN_HEAD_SIGNING_KEY", "head_signature")
    else:
        try:
            head_signature_ok = verify_hmac(
                head_key.secret,
                canonical_json(head.unsigned_payload()),
                bytes.fromhex(head.signature_hex),
            )
        except ValueError:
            head_signature_ok = False
        if head_signature_ok:
            result.pass_check("head_signature")
        else:
            result.fail("TREE_HEAD_SIGNATURE_INVALID", "head_signature")
        if head_key.is_active_at(head.timestamp_ms):
            result.pass_check("head_key_epoch")
        else:
            result.fail("RETIRED_HEAD_KEY", "head_key_epoch")

    size_consistent = (
        proof.tree_size == head.tree_size
        and 0 <= proof.leaf_index < proof.tree_size
        and len(proof.leaf_hash_hex) == 64
        and len(head.root_hex) == 64
    )
    if size_consistent:
        result.pass_check("proof_head_size")
    else:
        result.fail("PROOF_HEAD_SIZE_MISMATCH", "proof_head_size")

    inclusion_ok = False
    try:
        inclusion_ok = verify_inclusion(
            bytes.fromhex(proof.leaf_hash_hex),
            parse_hex_path(proof.path_hex),
            proof.leaf_index,
            proof.tree_size,
            bytes.fromhex(head.root_hex),
        )
    except (ValueError, TypeError):
        inclusion_ok = False
    if inclusion_ok:
        result.pass_check("inclusion_proof")
        result.leaf_index = proof.leaf_index
        result.root_hex = head.root_hex
    else:
        result.fail("INCLUSION_PROOF_INVALID", "inclusion_proof")

    if head_cache is not None:
        monotonic_violation = head_cache.observe(head, evidence.head_current)
        if monotonic_violation is None:
            result.pass_check("tree_head_monotonic_cache")
        else:
            result.fail(monotonic_violation, "tree_head_monotonic_cache")

    if history_logs is not None:
        authoritative_log = history_logs.get(evidence.log_id)
        if authoritative_log is None:
            result.fail("UNKNOWN_CT_LOG", "append_history")
        else:
            try:
                recomputed_root = authoritative_log.root_at(head.tree_size).hex()
                authoritative_head = authoritative_log.head_for_size(head.tree_size)
                history_ok = (
                    recomputed_root == head.root_hex
                    and authoritative_head is not None
                    and authoritative_head.root_hex == head.root_hex
                )
            except IndexError:
                history_ok = False
            if history_ok:
                result.pass_check("append_only_history")
            else:
                result.fail("TREE_HEAD_ROLLBACK_OR_FORK", "append_only_history")

    return result.finalize()
