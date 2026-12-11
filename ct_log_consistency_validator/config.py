from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceLimits:
    """Hard limits for every stateful structure named by the task."""

    max_pending_proofs: int = 256
    max_pending_proof_bytes: int = 2 * 1024 * 1024
    max_tree_heads: int = 160
    max_tree_head_bytes: int = 512 * 1024
    max_inflight_requests: int = 128
    max_inflight_bytes: int = 512 * 1024
    max_failure_records: int = 256
    max_failure_bytes: int = 512 * 1024
    max_retry_states: int = 512
    max_retry_bytes: int = 512 * 1024
    max_verdicts: int = 8192
    max_verdict_bytes: int = 4 * 1024 * 1024
    max_event_records: int = 2000
    max_event_bytes: int = 2 * 1024 * 1024
    max_retries_per_log: int = 4
    request_timeout_ms: int = 250
    retry_backoff_base_ms: int = 25
    retry_backoff_max_ms: int = 400
    clock_skew_ms: int = 1000


DEFAULT_POLICY_REQUIRED_LOGS = 3
DEFAULT_LOG_IDS = ("ct-alpha", "ct-beta", "ct-gamma", "ct-delta")
