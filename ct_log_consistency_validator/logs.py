from dataclasses import dataclass
from typing import Dict, List, Optional

from .errors import CTValidatorError
from .merkle import inclusion_path, leaf_hash, merkle_root, hex_path
from .models import (
    Certificate, InclusionProof, LogEvidence, SCT, SigningKey, TreeHead,
)
from .signing import canonical_json, sign_hmac


class KeyRing:
    def __init__(self, log_id: str) -> None:
        self.log_id = log_id
        self._keys: Dict[str, SigningKey] = {}

    def add(self, key: SigningKey) -> None:
        if key.key_id in self._keys:
            raise CTValidatorError(
                f"duplicate signing key {key.key_id}", code="DUPLICATE_KEY"
            )
        self._keys[key.key_id] = key

    def get(self, key_id: str) -> Optional[SigningKey]:
        return self._keys.get(key_id)

    def require(self, key_id: str) -> SigningKey:
        key = self.get(key_id)
        if key is None:
            raise CTValidatorError(
                f"unknown signing key {key_id} for {self.log_id}",
                code="UNKNOWN_SIGNING_KEY",
                details={"log_id": self.log_id, "key_id": key_id},
            )
        return key

    def key_ids(self) -> List[str]:
        return sorted(self._keys)


@dataclass
class LogEntry:
    sequence: int
    cert_id: str
    leaf_data: bytes
    leaf_hash_value: bytes
    submitted_at_ms: int
    sct: SCT


@dataclass
class IssuanceReceipt:
    sct: SCT
    entry: LogEntry
    head: TreeHead
    evidence: LogEvidence


class CTLog:
    """An append-only simulated Certificate Transparency log."""

    def __init__(self, log_id: str, display_name: str = "") -> None:
        self.log_id = log_id
        self.display_name = display_name or log_id
        self.key_ring = KeyRing(log_id)
        self.current_key_id: Optional[str] = None
        self.entries: List[LogEntry] = []
        self.heads: List[TreeHead] = []
        self.status = "running"
        self.restart_count = 0

    def add_key(self, key: SigningKey, make_current: bool = False) -> SigningKey:
        self.key_ring.add(key)
        if make_current or self.current_key_id is None:
            self.current_key_id = key.key_id
        return key

    def rotate_key(self, new_key: SigningKey, rotation_at_ms: int,
                   retire_current: bool = True) -> SigningKey:
        old_key_id = self.current_key_id
        self.add_key(new_key, make_current=True)
        if retire_current and old_key_id is not None:
            old_key = self.key_ring.get(old_key_id)
            if old_key is not None:
                old_key.retired_at_ms = rotation_at_ms
        return new_key

    def _sign_payload(self, key: SigningKey, payload: dict) -> str:
        signature = sign_hmac(key.secret, canonical_json(payload))
        return signature.hex()

    def root_at(self, tree_size: int) -> bytes:
        if tree_size < 0 or tree_size > len(self.entries):
            raise IndexError("tree size is outside the append-only history")
        return merkle_root([entry.leaf_hash_value for entry in self.entries[:tree_size]])

    def head_for_size(self, tree_size: int) -> Optional[TreeHead]:
        for head in reversed(self.heads):
            if head.tree_size == tree_size:
                return head
        return None

    def publish_head(self, at_ms: Optional[int] = None,
                     key_id: Optional[str] = None,
                     tree_size: Optional[int] = None) -> TreeHead:
        size = len(self.entries) if tree_size is None else tree_size
        timestamp = len(self.entries) and at_ms if at_ms is not None else (at_ms or 0)
        if at_ms is None:
            timestamp = self.entries[-1].submitted_at_ms if self.entries else 0
        chosen_key_id = key_id or self.current_key_id
        if chosen_key_id is None:
            raise CTValidatorError("log has no signing key", code="NO_SIGNING_KEY")
        key = self.key_ring.require(chosen_key_id)
        root = self.root_at(size)
        head = TreeHead(
            log_id=self.log_id,
            tree_size=size,
            root_hex=root.hex(),
            timestamp_ms=timestamp,
            key_id=key.key_id,
            signature_hex="",
        )
        head.signature_hex = self._sign_payload(key, head.unsigned_payload())
        self.heads.append(head)
        return head

    def sign_arbitrary_head(self, tree_size: int, root_hex: str,
                            at_ms: int, key_id: Optional[str] = None) -> TreeHead:
        chosen_key_id = key_id or self.current_key_id
        if chosen_key_id is None:
            raise CTValidatorError("log has no signing key", code="NO_SIGNING_KEY")
        key = self.key_ring.require(chosen_key_id)
        head = TreeHead(
            log_id=self.log_id,
            tree_size=tree_size,
            root_hex=root_hex,
            timestamp_ms=at_ms,
            key_id=key.key_id,
            signature_hex="",
        )
        head.signature_hex = self._sign_payload(key, head.unsigned_payload())
        return head

    def issue_sct(self, certificate: Certificate, at_ms: int,
                  key_id: Optional[str] = None,
                  sct_id: Optional[str] = None,
                  timestamp_ms: Optional[int] = None,
                  publish_head: bool = True) -> IssuanceReceipt:
        chosen_key_id = key_id or self.current_key_id
        if chosen_key_id is None:
            raise CTValidatorError("log has no signing key", code="NO_SIGNING_KEY")
        key = self.key_ring.require(chosen_key_id)
        sct_timestamp = at_ms if timestamp_ms is None else timestamp_ms
        sequence = len(self.entries)
        if sct_id is None:
            sct_id = f"{self.log_id}-sct-{sequence + 1:06d}-{certificate.cert_id}"
        sct = SCT(
            sct_id=sct_id,
            log_id=self.log_id,
            key_id=key.key_id,
            timestamp_ms=sct_timestamp,
            cert_id=certificate.cert_id,
            cert_fingerprint=certificate.fingerprint,
            signature_hex="",
        )
        sct.signature_hex = self._sign_payload(key, sct.unsigned_payload())
        leaf_data = certificate.leaf_input()
        entry = LogEntry(
            sequence=sequence,
            cert_id=certificate.cert_id,
            leaf_data=leaf_data,
            leaf_hash_value=leaf_hash(leaf_data),
            submitted_at_ms=at_ms,
            sct=sct,
        )
        self.entries.append(entry)
        head = self.publish_head(at_ms=at_ms) if publish_head else None
        evidence = self.evidence_for_entry(entry, at_ms=at_ms)
        return IssuanceReceipt(sct=sct, entry=entry, head=head, evidence=evidence)

    def inclusion_proof_for_entry(self, entry: LogEntry,
                                  tree_size: Optional[int] = None) -> InclusionProof:
        size = len(self.entries) if tree_size is None else tree_size
        if entry.sequence >= size:
            raise IndexError("entry is not inside requested tree size")
        hashes = [item.leaf_hash_value for item in self.entries[:size]]
        path = inclusion_path(hashes, entry.sequence)
        return InclusionProof(
            log_id=self.log_id,
            leaf_index=entry.sequence,
            tree_size=size,
            leaf_hash_hex=entry.leaf_hash_value.hex(),
            path_hex=hex_path(path),
        )

    def evidence_for_entry(self, entry: LogEntry, at_ms: Optional[int] = None,
                           region: str = "authoritative",
                           head_current: bool = True) -> LogEvidence:
        proof = self.inclusion_proof_for_entry(entry)
        head = self.head_for_size(proof.tree_size)
        if head is None:
            head = self.publish_head(at_ms=at_ms)
        return LogEvidence(
            evidence_id=f"{self.log_id}-evidence-{entry.sequence:06d}-{entry.cert_id}",
            cert_id=entry.cert_id,
            log_id=self.log_id,
            sct=entry.sct,
            proof=proof,
            head=head,
            source_region=region,
            fetched_at_ms=at_ms if at_ms is not None else entry.submitted_at_ms,
            cache_hit=False,
            head_current=head_current,
        )

    def evidence_for_cert(self, cert_id: str, region: str = "authoritative",
                          at_ms: Optional[int] = None) -> LogEvidence:
        matches = [entry for entry in self.entries if entry.cert_id == cert_id]
        if not matches:
            raise KeyError(f"log {self.log_id} has no certificate {cert_id}")
        return self.evidence_for_entry(matches[-1], at_ms=at_ms, region=region)

    def restart(self) -> None:
        self.status = "restarting"
        self.restart_count += 1

    def recover(self) -> None:
        self.status = "running"
