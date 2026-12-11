import hashlib
from typing import Dict, List, Mapping, Optional

from .bounded import BoundedMap, BoundedRing
from .cache import TreeHeadCache
from .config import ResourceLimits
from .errors import ProofUnavailable
from .logs import CTLog, KeyRing
from .models import (
    ACCEPTED, REJECTED, AuditEvent, Certificate, FailureRecord, LogEvidence,
    RetryState, Verdict,
)
from .network import DeterministicNetwork
from .signing import canonical_json
from .verifier import verify_log_evidence


class EvidenceCollector:
    """Fetch inclusion evidence with bounded retry state and backoff."""

    def __init__(self, network: DeterministicNetwork,
                 limits: Optional[ResourceLimits] = None) -> None:
        self.network = network
        self.limits = limits or network.limits
        self.retry_states = BoundedMap(
            "log-retry-state",
            max_entries=self.limits.max_retry_states,
            max_bytes=self.limits.max_retry_bytes,
        )

    def fetch_with_retry(self, certificate: Certificate, log_id: str,
                         region: str = "region-a",
                         max_attempts: Optional[int] = None) -> LogEvidence:
        key = f"{certificate.cert_id}:{log_id}:{region}"
        max_attempts = max_attempts or (self.limits.max_retries_per_log + 1)
        clock = self.network.clock
        state = RetryState(
            key=key,
            cert_id=certificate.cert_id,
            log_id=log_id,
            first_at_ms=clock.now(),
            last_at_ms=clock.now(),
        )
        self.retry_states.put(key, state)
        last_error = "PROOF_UNAVAILABLE"
        for attempt in range(1, max_attempts + 1):
            state.attempts = attempt
            state.last_at_ms = clock.now()
            response = self.network.fetch_evidence(
                certificate.cert_id, log_id, region
            )
            if response.ok:
                self.retry_states.pop(key)
                return response.data["evidence"]  # type: ignore[return-value]

            last_error = response.error_code or "PROOF_UNAVAILABLE"
            state.last_error = last_error
            if attempt >= max_attempts or not response.retryable:
                raise ProofUnavailable(
                    f"could not collect {log_id} evidence for "
                    f"{certificate.cert_id} after {attempt} "
                    f"attempts: {last_error}",
                    code=last_error,
                    details={"cert_id": certificate.cert_id, "log_id": log_id},
                )
            delay = min(
                self.limits.retry_backoff_base_ms * (2 ** (attempt - 1)),
                self.limits.retry_backoff_max_ms,
            )
            state.total_delay_ms += delay
            state.next_at_ms = clock.now() + delay
            clock.advance(delay)

        raise ProofUnavailable(
            f"retry loop exhausted for {key}: {last_error}", code=last_error
        )

    def stats(self) -> dict:
        return {"retry_states": self.retry_states.stats()}


class Adjudicator:
    """Authoritative fail-closed certificate acceptance decision."""

    def __init__(self, limits: Optional[ResourceLimits] = None,
                 required_distinct_logs: int = 3,
                 key_rings: Optional[Mapping[str, KeyRing]] = None,
                 history_logs: Optional[Mapping[str, CTLog]] = None,
                 clock=None) -> None:
        self.limits = limits or ResourceLimits()
        self.required_distinct_logs = required_distinct_logs
        self.key_rings: Dict[str, KeyRing] = dict(key_rings or {})
        self.history_logs: Dict[str, CTLog] = dict(history_logs or {})
        self.clock = clock
        self.head_cache = TreeHeadCache(self.limits)
        self.pending_proofs = BoundedMap(
            "pending-verification-proofs",
            max_entries=self.limits.max_pending_proofs,
            max_bytes=self.limits.max_pending_proof_bytes,
        )
        self.failure_records = BoundedRing(
            "failed-audit-records",
            max_entries=self.limits.max_failure_records,
            max_bytes=self.limits.max_failure_bytes,
        )
        self.verdicts = BoundedLRUCacheLike(
            "certificate-verdicts",
            max_entries=self.limits.max_verdicts,
            max_bytes=self.limits.max_verdict_bytes,
        )
        self.events = BoundedRing(
            "validation-events",
            max_entries=self.limits.max_event_records,
            max_bytes=self.limits.max_event_bytes,
        )
        self.metrics = {
            "evaluated": 0,
            "accepted": 0,
            "rejected": 0,
            "valid_log_verifications": 0,
            "duplicate_log_entries": 0,
            "unsafe_acceptances": 0,
        }
        self._event_sequence = 0

    def add_event(self, kind: str, certificate_id: str = "", log_id: str = "",
                  region: str = "", message: str = "",
                  details: Optional[dict] = None) -> AuditEvent:
        self._event_sequence += 1
        now_ms = self.clock.now() if self.clock is not None else 0
        event = AuditEvent(
            event_id=f"event-{self._event_sequence:06d}",
            at_ms=now_ms,
            kind=kind,
            cert_id=certificate_id,
            log_id=log_id,
            region=region,
            message=message,
            details=details or {},
        )
        self.events.append(event)
        return event

    @staticmethod
    def evidence_digest(bundles: List[LogEvidence]) -> str:
        payload = canonical_json([bundle.to_dict() for bundle in bundles])
        return hashlib.sha256(payload).hexdigest()

    def adjudicate(self, certificate: Certificate,
                   bundles: List[LogEvidence],
                   now_ms: Optional[int] = None,
                   region: str = "global") -> Verdict:
        if now_ms is None:
            now_ms = self.clock.now() if self.clock is not None else certificate.created_at_ms
        digest = self.evidence_digest(bundles)
        cache_key = f"{certificate.cert_id}:{digest[:20]}"
        cached = self.verdicts.get(cache_key)
        if isinstance(cached, Verdict):
            return cached

        pending_keys: List[str] = []
        log_results = []
        try:
            for index, bundle in enumerate(bundles):
                pending_key = bundle.evidence_id or (
                    f"{certificate.cert_id}:{index}:{bundle.log_id}"
                )
                self.pending_proofs.put(pending_key, {
                    "cert_id": certificate.cert_id,
                    "log_id": bundle.log_id,
                    "evidence_id": bundle.evidence_id,
                    "received_at_ms": now_ms,
                })
                pending_keys.append(pending_key)
                result = verify_log_evidence(
                    certificate,
                    bundle,
                    self.key_rings,
                    now_ms=now_ms,
                    clock_skew_ms=self.limits.clock_skew_ms,
                    head_cache=self.head_cache,
                    history_logs=self.history_logs,
                )
                log_results.append(result)
        finally:
            for pending_key in pending_keys:
                self.pending_proofs.pop(pending_key)

        valid_by_log: Dict[str, object] = {}
        seen_logs = set()
        duplicate_entries = 0
        for bundle, result in zip(bundles, log_results):
            if bundle.log_id in seen_logs:
                duplicate_entries += 1
            seen_logs.add(bundle.log_id)
            if result.ok and bundle.log_id not in valid_by_log:
                valid_by_log[bundle.log_id] = result
                self.metrics["valid_log_verifications"] += 1

        valid_log_ids = sorted(valid_by_log)
        distinct_log_ids = sorted(seen_logs)
        blocking_reasons: List[str] = []
        for result in log_results:
            for reason in result.reasons:
                if reason not in blocking_reasons:
                    blocking_reasons.append(reason)

        accepted = len(valid_log_ids) >= self.required_distinct_logs
        if accepted:
            status = ACCEPTED
            reasons: List[str] = []
        else:
            status = REJECTED
            reasons = [
                f"INSUFFICIENT_DISTINCT_VALID_LOGS required="
                f"{self.required_distinct_logs} observed={len(valid_log_ids)}"
            ] + blocking_reasons
            record = FailureRecord(
                cert_id=certificate.cert_id,
                at_ms=now_ms,
                region=region,
                reasons=reasons,
                valid_log_ids=valid_log_ids,
                bundle_count=len(bundles),
            )
            self.failure_records.append(record)

        verdict = Verdict(
            cert_id=certificate.cert_id,
            accepted=accepted,
            status=status,
            evaluated_at_ms=now_ms,
            required_distinct_logs=self.required_distinct_logs,
            bundle_count=len(bundles),
            valid_log_ids=valid_log_ids,
            distinct_log_ids=distinct_log_ids,
            duplicate_log_entries=duplicate_entries,
            reasons=reasons,
            log_results=log_results,
            region=region,
            attempts=1,
            evidence_digest=digest,
        )
        self.verdicts.put(cache_key, verdict)
        self.metrics["evaluated"] += 1
        self.metrics["accepted" if accepted else "rejected"] += 1
        self.metrics["duplicate_log_entries"] += duplicate_entries
        self.add_event(
            "certificate_verdict",
            certificate_id=certificate.cert_id,
            region=region,
            message=f"{status} distinct_valid={len(valid_log_ids)}",
            details={"accepted": accepted, "reasons": reasons},
        )
        return verdict

    def resource_stats(self) -> Dict[str, object]:
        return {
            "pending_proofs": self.pending_proofs.stats(),
            "tree_head_cache": self.head_cache.stats(),
            "failure_records": self.failure_records.stats(),
            "verdicts": self.verdicts.stats(),
            "events": self.events.stats(),
            "metrics": dict(self.metrics),
        }


class BoundedLRUCacheLike(BoundedMap):
    def __init__(self, name: str, max_entries: int, max_bytes: int) -> None:
        super().__init__(name, max_entries, max_bytes, lru=True)


class CTValidationPipeline:
    """Convenience facade wiring one deterministic world to adjudication."""

    def __init__(self, world, limits: Optional[ResourceLimits] = None,
                 required_distinct_logs: int = 3) -> None:
        self.world = world
        self.limits = limits or world.limits
        self.network = world.network
        self.collector = EvidenceCollector(self.network, self.limits)
        self.adjudicator = Adjudicator(
            limits=self.limits,
            required_distinct_logs=required_distinct_logs,
            key_rings={log_id: log.key_ring for log_id, log in world.logs.items()},
            history_logs=dict(world.logs),
            clock=self.network.clock,
        )

    def verify_bundle(self, certificate: Certificate,
                      bundles: List[LogEvidence], region: str = "global",
                      now_ms: Optional[int] = None) -> Verdict:
        return self.adjudicator.adjudicate(
            certificate, bundles, now_ms=now_ms, region=region
        )

    def collect_and_verify(self, certificate: Certificate,
                           log_ids: List[str], region: str = "region-a",
                           now_ms: Optional[int] = None) -> Verdict:
        bundles = [
            self.collector.fetch_with_retry(certificate, log_id, region)
            for log_id in log_ids
        ]
        return self.adjudicator.adjudicate(
            certificate, bundles, now_ms=now_ms, region=region
        )

    def collect_and_verify_safe(self, certificate: Certificate,
                                log_ids: List[str], region: str = "region-a",
                                now_ms: Optional[int] = None) -> Verdict:
        """Collect with retries; a failed complete collection is a rejection."""
        if now_ms is None:
            now_ms = self.network.clock.now()
        bundles: List[LogEvidence] = []
        collection_error = ""
        try:
            for log_id in log_ids:
                bundles.append(
                    self.collector.fetch_with_retry(certificate, log_id, region)
                )
        except ProofUnavailable as exc:
            collection_error = exc.code or "EVIDENCE_COLLECTION_FAILED"
        if collection_error:
            failed_log_id = log_ids[len(bundles)]
            retry_key = f"{certificate.cert_id}:{failed_log_id}:{region}"
            retry_state = self.collector.retry_states.get(retry_key)
            attempts = retry_state.attempts if isinstance(retry_state, RetryState) else 1
            verdict = Verdict(
                cert_id=certificate.cert_id,
                accepted=False,
                status=REJECTED,
                evaluated_at_ms=now_ms,
                required_distinct_logs=self.adjudicator.required_distinct_logs,
                bundle_count=len(bundles),
                valid_log_ids=[],
                distinct_log_ids=sorted({bundle.log_id for bundle in bundles}),
                reasons=[
                    f"EVIDENCE_COLLECTION_FAILED:{collection_error}",
                    "INCOMPLETE_CT_PROOF_SET",
                ],
                region=region,
                attempts=attempts,
                evidence_digest=self.adjudicator.evidence_digest(bundles),
            )
            self.adjudicator.failure_records.append(FailureRecord(
                cert_id=certificate.cert_id,
                at_ms=now_ms,
                region=region,
                reasons=verdict.reasons,
                valid_log_ids=[],
                bundle_count=len(bundles),
            ))
            self.adjudicator.metrics["evaluated"] += 1
            self.adjudicator.metrics["rejected"] += 1
            self.adjudicator.add_event(
                "collection_rejected", certificate.cert_id, region=region,
                message=collection_error, details={"bundles": len(bundles)}
            )
            cache_key = f"{certificate.cert_id}:{verdict.evidence_digest[:20]}"
            self.adjudicator.verdicts.put(cache_key, verdict)
            return verdict
        return self.adjudicator.adjudicate(
            certificate, bundles, now_ms=now_ms, region=region
        )

    def resource_stats(self) -> Dict[str, object]:
        stats = self.adjudicator.resource_stats()
        stats["network"] = self.network.store_stats()
        stats["retry_states"] = self.collector.stats()["retry_states"]
        return stats
