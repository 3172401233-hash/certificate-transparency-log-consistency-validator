import hashlib
import hmac
from typing import Iterable, List, Sequence


SHA256_HEX_LENGTH = 64


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def empty_root() -> bytes:
    return sha256_bytes(b"")


def leaf_hash(leaf_data: bytes) -> bytes:
    return sha256_bytes(b"\x00" + leaf_data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256_bytes(b"\x01" + left + right)


def merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    """Return the RFC 6962 Merkle Tree Hash for already-prefixed leaves."""
    count = len(leaf_hashes)
    if count == 0:
        return empty_root()
    if count == 1:
        return leaf_hashes[0]

    split = 1 << ((count - 1).bit_length() - 1)
    left_root = merkle_root(leaf_hashes[:split])
    right_root = merkle_root(leaf_hashes[split:])
    return node_hash(left_root, right_root)


def inclusion_path(leaf_hashes: Sequence[bytes], index: int) -> List[bytes]:
    """Build a bottom-up inclusion path using RFC 6962's largest-power split."""
    count = len(leaf_hashes)
    if count == 0 or not 0 <= index < count:
        raise IndexError("leaf index is outside the Merkle tree")
    if count == 1:
        return []

    split = 1 << ((count - 1).bit_length() - 1)

    if index < split:
        path = inclusion_path(leaf_hashes[:split], index)
        path.append(merkle_root(leaf_hashes[split:]))
    else:
        path = inclusion_path(leaf_hashes[split:], index - split)
        path.append(merkle_root(leaf_hashes[:split]))
    return path


def verify_inclusion(leaf_hash_value: bytes, proof: Sequence[bytes],
                     leaf_index: int, tree_size: int,
                     expected_root: bytes) -> bool:
    """Verify an inclusion proof with the RFC 6962 path orientation rules."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if len(leaf_hash_value) != 32 or len(expected_root) != 32:
        return False

    current = leaf_hash_value
    index = leaf_index
    size = tree_size
    for sibling in proof:
        if len(sibling) != 32:
            return False
        if index % 2 == 1 or index == size - 1:
            current = node_hash(sibling, current)
        else:
            current = node_hash(current, sibling)
        index //= 2
        size = (size + 1) // 2

    return hmac.compare_digest(current, expected_root)


def hex_path(path: Iterable[bytes]) -> List[str]:
    return [item.hex() for item in path]


def parse_hex_path(path: Sequence[str]) -> List[bytes]:
    return [bytes.fromhex(item) for item in path]
