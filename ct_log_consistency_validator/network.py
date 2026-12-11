from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .bounded import BoundedMap
from .cache import TreeHeadCache
from .config import ResourceLimits
from .errors import CapacityExceeded
from .logs import CTLog
from .models import LogEvidence, TreeHead


class VirtualClock:
    def __init__(self, start_ms: int = 0) -> None:
        self.now_ms = start_ms

    def now(self) -> int:
        return self.now_ms

    def advance(self, milliseconds: int) -> int:
        if milliseconds < 0:
            raise ValueError("logical clock cannot move backwards")
        self.now_ms += milliseconds
        return self.now_ms


@dataclass
class FaultWindow:
    log_id: str
    kind: str
    start_ms: int = 0
    end_ms: int = 0
    region: Optional[str] = None
    latency_ms: int = 0
    error_code: Optional[str] = None

    def active_at(self, now_ms: int, region: str, log_id: str) -> bool:
        if self.log_id != log_id or self.kind not in ("restart", "partition", "latency"):
            return False
        if self.region is not None and self.region != region:
            return False
        return self.start_ms <= now_ms < self.end_ms


@dataclass
class LogRequest:
    request_id: str
    log_id: str
    kind: str
    region: str
    created_at_ms: int
    deadline_ms: int

    def encoded_size(self) -> int:
        return len(self.request_id) + len(self.log_id) + len(self.kind) + len(self.region) + 128


@dataclass
class LogResponse:
    request_id: str
    ok: bool
    data: Dict[str, object] = field(default_factory=dict)
    error_code: str = ""
    retryable: bool = False
    fetched_at_ms: int = 0
    cache_hit: bool = False
    source: str = "authoritative"


class RegionNode:
    def __init__(self, name: str, limits: ResourceLimits) -> None:
        self.name = name
        self.head_cache = TreeHeadCache(limits)


class DeterministicNetwork:
    """In-process deterministic transport and regional cache topology."""

    def __init__(self, logs: Dict[str, CTLog], limits: ResourceLimits,
                 clock: Optional[VirtualClock] = None) -> None:
        self.logs = logs
        self.limits = limits
        self.clock = clock or VirtualClock(0)
        self.regions = {
            "region-a": RegionNode("region-a", limits),
            "region-b": RegionNode("region-b", limits),
            "region-c": RegionNode("region-c", limits),
        }
        self.fault_windows: List[FaultWindow] = []
        self.scripted_failures: Dict[Tuple[str, str], List[str]] = {}
        self.inflight = BoundedMap(
            "waiting-log-responses",
            max_entries=limits.max_inflight_requests,
            max_bytes=limits.max_inflight_bytes,
        )
        self.request_count = 0
        self.failure_count = 0
        self.latency_total_ms = 0

    def add_fault_window(self, fault: FaultWindow) -> None:
        self.fault_windows.append(fault)

    def script_failure(self, region: str, log_id: str,
                       error_code: str = "NETWORK_PARTITION", times: int = 1) -> None:
        key = (region, log_id)
        self.scripted_failures.setdefault(key, []).extend([error_code] * times)

    def seed_region_head(self, region: str, head: TreeHead) -> None:
        self.regions[region].head_cache.observe(head, current_view=True)

    def _active_fault(self, region: str, log_id: str, now_ms: int,
                      kinds: Tuple[str, ...]) -> Optional[FaultWindow]:
        for fault in self.fault_windows:
            if fault.kind in kinds and fault.active_at(now_ms, region, log_id):
                return fault
        return None

    def _begin_request(self, log_id: str, kind: str, region: str) -> LogRequest:
        self.request_count += 1
        request_id = f"req-{self.request_count:06d}-{log_id}-{kind}"
        request = LogRequest(
            request_id=request_id,
            log_id=log_id,
            kind=kind,
            region=region,
            created_at_ms=self.clock.now(),
            deadline_ms=self.clock.now() + self.limits.request_timeout_ms,
        )
        self.inflight.put(request_id, request)
        return request

    def _finish(self, request: LogRequest, response: LogResponse) -> LogResponse:
        self.inflight.pop(request.request_id)
        if not response.ok:
            self.failure_count += 1
        return response

    def _failure_response(self, request: LogRequest, code: str,
                          delay_ms: Optional[int] = None) -> LogResponse:
        delay = self.limits.request_timeout_ms if delay_ms is None else delay_ms
        self.clock.advance(delay)
        self.latency_total_ms += delay
        return LogResponse(
            request_id=request.request_id,
            ok=False,
            error_code=code,
            retryable=code in ("LOG_RESTARTING", "NETWORK_PARTITION",
                               "REQUEST_TIMEOUT", "PROOF_UNAVAILABLE"),
            fetched_at_ms=self.clock.now(),
            source="network-fault",
        )

    def fetch_head(self, region: str, log_id: str,
                   use_cache: bool = True) -> LogResponse:
        if region not in self.regions:
            raise KeyError(f"unknown region {region}")
        request = self._begin_request(log_id, "tree-head", region)
        now_ms = self.clock.now()
        scripted = self.scripted_failures.get((region, log_id))
        if scripted:
            return self._finish(
                request, self._failure_response(request, scripted.pop(0))
            )

        blocking = self._active_fault(region, log_id, now_ms, ("restart", "partition"))
        cache = self.regions[region].head_cache
        cached_head = cache.watermark(log_id) if use_cache else None
        if cached_head is not None and blocking is None:
            latency = 2 + self._active_latency(region, log_id, now_ms)
            self.clock.advance(latency)
            self.latency_total_ms += latency
            return self._finish(request, LogResponse(
                request_id=request.request_id, ok=True,
                data={"head": cached_head}, fetched_at_ms=self.clock.now(),
                cache_hit=True, source=f"region-cache:{region}",
            ))
        if blocking is not None:
            code = "LOG_RESTARTING" if blocking.kind == "restart" else "NETWORK_PARTITION"
            return self._finish(request, self._failure_response(
                request, blocking.error_code or code,
                delay_ms=max(self.limits.request_timeout_ms, blocking.latency_ms),
            ))

        log = self.logs[log_id]
        if log.status != "running":
            return self._finish(request, self._failure_response(
                request, "LOG_RESTARTING"
            ))
        latency = 5 + self._active_latency(region, log_id, now_ms)
        self.clock.advance(latency)
        self.latency_total_ms += latency
        head = log.heads[-1]
        return self._finish(request, LogResponse(
            request_id=request.request_id, ok=True, data={"head": head},
            fetched_at_ms=self.clock.now(), source="authoritative-log",
        ))

    def _active_latency(self, region: str, log_id: str, now_ms: int) -> int:
        fault = self._active_fault(region, log_id, now_ms, ("latency",))
        return fault.latency_ms if fault else 0

    def fetch_evidence(self, cert_id: str, log_id: str, region: str) -> LogResponse:
        if region not in self.regions:
            raise KeyError(f"unknown region {region}")
        request = self._begin_request(log_id, "inclusion-evidence", region)
        now_ms = self.clock.now()
        scripted = self.scripted_failures.get((region, log_id))
        if scripted:
            return self._finish(
                request, self._failure_response(request, scripted.pop(0))
            )
        blocking = self._active_fault(region, log_id, now_ms, ("restart", "partition"))
        if blocking is not None:
            code = "LOG_RESTARTING" if blocking.kind == "restart" else "NETWORK_PARTITION"
            return self._finish(request, self._failure_response(
                request, blocking.error_code or code,
                delay_ms=max(self.limits.request_timeout_ms, blocking.latency_ms),
            ))
        log = self.logs[log_id]
        if log.status != "running":
            return self._finish(request, self._failure_response(request, "LOG_RESTARTING"))
        try:
            evidence = log.evidence_for_cert(
                cert_id, region=region, at_ms=self.clock.now()
            )
        except KeyError as exc:
            return self._finish(request, self._failure_response(
                request, "CERTIFICATE_NOT_IN_LOG", delay_ms=5
            ))
        latency = 8 + self._active_latency(region, log_id, now_ms)
        self.clock.advance(latency)
        self.latency_total_ms += latency
        return self._finish(request, LogResponse(
            request_id=request.request_id, ok=True,
            data={"evidence": evidence}, fetched_at_ms=self.clock.now(),
            source="authoritative-log",
        ))

    def store_stats(self) -> Dict[str, object]:
        return {
            "inflight_requests": self.inflight.stats(),
            "region_head_caches": {
                name: node.head_cache.stats() for name, node in self.regions.items()
            },
            "request_count": self.request_count,
            "failure_count": self.failure_count,
            "latency_total_ms": self.latency_total_ms,
        }
