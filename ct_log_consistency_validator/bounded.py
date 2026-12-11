from collections import OrderedDict, deque
from dataclasses import fields, is_dataclass
import sys
from typing import Any, Iterator, List, Optional, Tuple

from .errors import CapacityExceeded


def estimate_bytes(value: Any) -> int:
    """Estimate the in-memory size of a deterministic simulator object.

    The accounting is intentionally conservative and recursive.  It is used
    for hard budgets rather than as a replacement for Python's allocator.
    """
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, bool):
        return 8
    if isinstance(value, int):
        return sys.getsizeof(value)
    if isinstance(value, float):
        return 24
    if value is None:
        return 0
    if is_dataclass(value) and not isinstance(value, type):
        total = sys.getsizeof(value)
        for field in fields(value):
            total += estimate_bytes(getattr(value, field.name))
        return total
    if isinstance(value, dict):
        return sys.getsizeof(value) + sum(
            estimate_bytes(key) + estimate_bytes(item) for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return sys.getsizeof(value) + sum(estimate_bytes(item) for item in value)
    encoded_size = getattr(value, "encoded_size", None)
    if callable(encoded_size):
        try:
            return int(encoded_size())
        except Exception:
            pass
    return len(repr(value).encode("utf-8"))


class BoundedMap:
    """An insertion-ordered map with entry-count and byte budgets."""

    def __init__(self, name: str, max_entries: int, max_bytes: int,
                 lru: bool = False) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("capacity limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.lru = lru
        self._items: "OrderedDict[str, Any]" = OrderedDict()
        self._sizes = {}
        self.used_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.evicted_entries = 0
        self.rejected_writes = 0

    @staticmethod
    def _entry_size(key: str, value: Any) -> int:
        return estimate_bytes(key) + estimate_bytes(value) + 64

    def _record_peak(self) -> None:
        self.peak_entries = max(self.peak_entries, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)

    def put(self, key: str, value: Any) -> Any:
        size = self._entry_size(key, value)
        if size > self.max_bytes:
            self.rejected_writes += 1
            raise CapacityExceeded(
                f"{self.name}: single entry needs {size} bytes; budget is {self.max_bytes}",
                code="CAPACITY_EXCEEDED",
                details={"store": self.name, "required_bytes": size,
                         "max_bytes": self.max_bytes},
            )

        old_size = 0
        if key in self._items:
            old_value = self._items[key]
            old_size = self._sizes.pop(key, self._entry_size(key, old_value))
            self.used_bytes -= old_size
            del self._items[key]

        while (len(self._items) >= self.max_entries or
               self.used_bytes + size > self.max_bytes):
            if not self._items:
                break
            if self.lru:
                old_key, old_value = self._items.popitem(last=False)
                old_size = self._sizes.pop(
                    old_key, self._entry_size(old_key, old_value)
                )
                self.used_bytes -= old_size
                self.evicted_entries += 1
            else:
                self.rejected_writes += 1
                raise CapacityExceeded(
                    f"{self.name}: capacity exhausted at "
                    f"{len(self._items)} entries / {self.used_bytes} bytes",
                    code="CAPACITY_EXCEEDED",
                    details={"store": self.name, "max_entries": self.max_entries,
                             "max_bytes": self.max_bytes,
                             "entries": len(self._items),
                             "used_bytes": self.used_bytes},
                )

        self._items[key] = value
        self._sizes[key] = size
        self.used_bytes += size
        if self.lru:
            self._items.move_to_end(key)
        self._record_peak()
        return value

    def get(self, key: str, default: Any = None) -> Any:
        value = self._items.get(key, default)
        if key in self._items and self.lru:
            self._items.move_to_end(key)
        return value

    def pop(self, key: str, default: Any = None) -> Any:
        if key not in self._items:
            return default
        value = self._items.pop(key)
        size = self._sizes.pop(key, self._entry_size(key, value))
        self.used_bytes -= size
        return value

    def remove(self, key: str) -> None:
        self.pop(key)

    def clear(self) -> None:
        self._items.clear()
        self._sizes.clear()
        self.used_bytes = 0

    def __getitem__(self, key: str) -> Any:
        return self._items[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.put(key, value)

    def __contains__(self, key: object) -> bool:
        return key in self._items

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[str]:
        return iter(self._items)

    def keys(self) -> List[str]:
        return list(self._items.keys())

    def values(self) -> List[Any]:
        return list(self._items.values())

    def items(self) -> List[Tuple[str, Any]]:
        return list(self._items.items())

    def stats(self) -> dict:
        return {
            "name": self.name,
            "entries": len(self._items),
            "used_bytes_estimate": self.used_bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes_estimate": self.peak_bytes,
            "evicted_entries": self.evicted_entries,
            "rejected_writes": self.rejected_writes,
            "lru": self.lru,
        }


class BoundedLRUCache(BoundedMap):
    def __init__(self, name: str, max_entries: int, max_bytes: int) -> None:
        super().__init__(name, max_entries, max_bytes, lru=True)


class BoundedRing:
    """A bounded FIFO record ring with entry-count and byte budgets."""

    def __init__(self, name: str, max_entries: int, max_bytes: int) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("capacity limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._items: "deque[Any]" = deque()
        self.used_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.evicted_entries = 0
        self.rejected_writes = 0

    def append(self, item: Any) -> Any:
        size = estimate_bytes(item) + 64
        if size > self.max_bytes:
            self.rejected_writes += 1
            raise CapacityExceeded(
                f"{self.name}: record needs {size} bytes; budget is {self.max_bytes}",
                code="CAPACITY_EXCEEDED",
            )
        while (len(self._items) >= self.max_entries or
               self.used_bytes + size > self.max_bytes):
            old = self._items.popleft()
            self.used_bytes -= estimate_bytes(old) + 64
            self.evicted_entries += 1
        self._items.append(item)
        self.used_bytes += size
        self.peak_entries = max(self.peak_entries, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)
        return item

    def clear(self) -> None:
        self._items.clear()
        self.used_bytes = 0

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._items)

    def list(self) -> List[Any]:
        return list(self._items)

    def stats(self) -> dict:
        return {
            "name": self.name,
            "entries": len(self._items),
            "used_bytes_estimate": self.used_bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes_estimate": self.peak_bytes,
            "evicted_entries": self.evicted_entries,
            "rejected_writes": self.rejected_writes,
        }
