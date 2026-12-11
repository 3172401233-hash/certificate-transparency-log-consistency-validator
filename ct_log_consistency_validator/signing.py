import hashlib
import hmac
import json
from typing import Any, Dict, Optional


def canonical_json(payload: Dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_hmac(key: bytes, payload: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def verify_hmac(key: bytes, payload: bytes, signature: bytes) -> bool:
    if not key or len(signature) != 32:
        return False
    expected = sign_hmac(key, payload)
    return hmac.compare_digest(expected, signature)


def signature_payload(payload: Dict[str, Any]) -> bytes:
    """Canonical signed bytes for SCT and signed tree head objects."""
    return canonical_json(payload)


def deterministic_key(seed_text: str) -> bytes:
    return hashlib.sha256(("ct-log-key-v1|" + seed_text).encode("utf-8")).digest()
