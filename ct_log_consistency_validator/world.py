import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .config import DEFAULT_LOG_IDS, ResourceLimits
from .logs import CTLog
from .models import Certificate, SigningKey
from .network import DeterministicNetwork, VirtualClock
from .signing import deterministic_key


LOG_CATALOG: Tuple[Tuple[str, str], ...] = (
    ("ct-alpha", "Alpha CT Log"),
    ("ct-beta", "Beta CT Log"),
    ("ct-gamma", "Gamma CT Log"),
    ("ct-delta", "Delta CT Log"),
)


@dataclass
class CTWorld:
    seed: int
    limits: ResourceLimits
    clock: VirtualClock
    logs: Dict[str, CTLog]
    network: DeterministicNetwork

    def log(self, log_id: str) -> CTLog:
        return self.logs[log_id]

    def make_certificate(self, index: int, cert_id: Optional[str] = None,
                         created_at_ms: Optional[int] = None,
                         subject: Optional[str] = None) -> Certificate:
        certificate_id = cert_id or f"cert-{self.seed}-{index:05d}"
        created = self.clock.now() if created_at_ms is None else created_at_ms
        seed_material = f"{self.seed}|{certificate_id}|{index}".encode("utf-8")
        der = hashlib.sha256(seed_material).digest() * 4
        der = der[:256]
        return Certificate(
            cert_id=certificate_id,
            created_at_ms=created,
            der_hex=der.hex(),
            subject=subject or f"client-{index}.example.invalid",
            issuer="simulated-ca",
        )

    def selected_logs(self, index: int, count: int = 3) -> List[str]:
        return [DEFAULT_LOG_IDS[(index + offset) % len(DEFAULT_LOG_IDS)]
                for offset in range(count)]


def build_world(seed: int = 82301,
                limits: Optional[ResourceLimits] = None,
                clock_start_ms: int = 200_000) -> CTWorld:
    resource_limits = limits or ResourceLimits()
    clock = VirtualClock(clock_start_ms)
    logs: Dict[str, CTLog] = {}
    for log_id, display_name in LOG_CATALOG:
        key = SigningKey(
            key_id=f"{log_id}-k1",
            secret_hex=deterministic_key(f"{seed}|{log_id}|signing-key-v1").hex(),
            activated_at_ms=0,
        )
        log = CTLog(log_id, display_name)
        log.add_key(key, make_current=True)
        logs[log_id] = log
    network = DeterministicNetwork(logs, resource_limits, clock)
    return CTWorld(
        seed=seed,
        limits=resource_limits,
        clock=clock,
        logs=logs,
        network=network,
    )


def add_filler_certificates(world: CTWorld, log_id: str, count: int,
                           start_at_ms: int, prefix: str = "filler") -> List[Certificate]:
    log = world.log(log_id)
    certificates = []
    for index in range(count):
        cert = world.make_certificate(
            index,
            cert_id=f"{prefix}-{log_id}-{index:03d}",
            created_at_ms=start_at_ms + index * 100,
            subject=f"{prefix}-{index}.example.invalid",
        )
        log.issue_sct(cert, at_ms=start_at_ms + index * 100)
        certificates.append(cert)
    return certificates
