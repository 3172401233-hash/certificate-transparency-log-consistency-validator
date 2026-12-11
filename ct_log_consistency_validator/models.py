from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .merkle import leaf_hash, sha256_hex


ACCEPTED = "ACCEPTED"
REJECTED = "REJECTED"
PENDING = "PENDING"


@dataclass
class Certificate:
    cert_id: str
    created_at_ms: int
    der_hex: str
    subject: str = "example.invalid"
    issuer: str = "simulated-ca"

    @property
    def der_bytes(self) -> bytes:
        return bytes.fromhex(self.der_hex)

    @property
    def fingerprint(self) -> str:
        return sha256_hex(self.der_bytes)

    def leaf_input(self) -> bytes:
        return b"ct-certificate-leaf-v1\n" + self.der_bytes

    def leaf_hash_hex(self) -> str:
        return leaf_hash(self.leaf_input()).hex()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SigningKey:
    key_id: str
    secret_hex: str
    activated_at_ms: int
    retired_at_ms: Optional[int] = None
    algorithm: str = "HMAC-SHA256-CT-SIM"

    @property
    def secret(self) -> bytes:
        return bytes.fromhex(self.secret_hex)

    def is_active_at(self, timestamp_ms: int) -> bool:
        if timestamp_ms < self.activated_at_ms:
            return False
        if self.retired_at_ms is not None and timestamp_ms >= self.retired_at_ms:
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SCT:
    sct_id: str
    log_id: str
    key_id: str
    timestamp_ms: int
    cert_id: str
    cert_fingerprint: str
    signature_hex: str
    scheme: str = "HMAC-SHA256-CT-SIM"

    def unsigned_payload(self) -> Dict[str, Any]:
        return {
            "type": "sct",
            "sct_id": self.sct_id,
            "log_id": self.log_id,
            "key_id": self.key_id,
            "timestamp_ms": self.timestamp_ms,
            "cert_id": self.cert_id,
            "cert_fingerprint": self.cert_fingerprint,
            "scheme": self.scheme,
        }

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TreeHead:
    log_id: str
    tree_size: int
    root_hex: str
    timestamp_ms: int
    key_id: str
    signature_hex: str
    scheme: str = "HMAC-SHA256-CT-SIM"

    def unsigned_payload(self) -> Dict[str, Any]:
        return {
            "type": "tree_head",
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hex": self.root_hex,
            "timestamp_ms": self.timestamp_ms,
            "key_id": self.key_id,
            "scheme": self.scheme,
        }

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class InclusionProof:
    log_id: str
    leaf_index: int
    tree_size: int
    leaf_hash_hex: str
    path_hex: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LogEvidence:
    evidence_id: str
    cert_id: str
    log_id: str
    sct: SCT
    proof: Optional[InclusionProof] = None
    head: Optional[TreeHead] = None
    source_region: str = "global"
    fetched_at_ms: int = 0
    cache_hit: bool = False
    head_current: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LogVerification:
    log_id: str
    ok: bool = False
    reasons: List[str] = field(default_factory=list)
    checks: Dict[str, bool] = field(default_factory=dict)
    leaf_index: Optional[int] = None
    root_hex: Optional[str] = None
    evidence_id: Optional[str] = None

    def fail(self, code: str, check: str = "invalid") -> None:
        self.checks[check] = False
        if code not in self.reasons:
            self.reasons.append(code)

    def pass_check(self, name: str) -> None:
        self.checks[name] = True

    def finalize(self) -> "LogVerification":
        self.ok = not self.reasons and all(self.checks.values())
        return self

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Verdict:
    cert_id: str
    accepted: bool
    status: str
    evaluated_at_ms: int
    required_distinct_logs: int
    bundle_count: int
    valid_log_ids: List[str] = field(default_factory=list)
    distinct_log_ids: List[str] = field(default_factory=list)
    duplicate_log_entries: int = 0
    reasons: List[str] = field(default_factory=list)
    log_results: List[LogVerification] = field(default_factory=list)
    region: str = "global"
    attempts: int = 1
    evidence_digest: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FailureRecord:
    cert_id: str
    at_ms: int
    region: str
    reasons: List[str]
    valid_log_ids: List[str]
    bundle_count: int

    def encoded_size(self) -> int:
        return len(asdict(self).__repr__().encode("utf-8")) + 128


@dataclass
class RetryState:
    key: str
    cert_id: str
    log_id: str
    attempts: int = 0
    first_at_ms: int = 0
    last_at_ms: int = 0
    next_at_ms: int = 0
    last_error: str = ""
    total_delay_ms: int = 0

    def encoded_size(self) -> int:
        return len(self.key.encode()) + len(self.cert_id.encode()) + len(self.log_id.encode()) + 128


@dataclass
class AuditEvent:
    event_id: str
    at_ms: int
    kind: str
    cert_id: str = ""
    log_id: str = ""
    region: str = ""
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def encoded_size(self) -> int:
        return len(self.message.encode()) + len(self.event_id.encode()) + 128
