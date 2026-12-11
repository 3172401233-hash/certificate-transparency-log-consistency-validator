from typing import Optional

from .bounded import BoundedLRUCache, BoundedMap
from .config import ResourceLimits
from .models import TreeHead


class TreeHeadCache:
    """Bounded cache for signed tree heads plus per-log monotonic watermarks."""

    WATERMARK_PREFIX = "watermark:"

    def __init__(self, limits: ResourceLimits) -> None:
        self.heads = BoundedLRUCache(
            "tree-head-cache",
            max_entries=limits.max_tree_heads,
            max_bytes=limits.max_tree_head_bytes,
        )
        self.watermarks = BoundedMap(
            "tree-head-watermarks",
            max_entries=64,
            max_bytes=64 * 1024,
            lru=True,
        )

    @staticmethod
    def head_key(head: TreeHead) -> str:
        return f"{head.log_id}:{head.tree_size}:{head.root_hex[:16]}"

    @classmethod
    def watermark_key(cls, log_id: str) -> str:
        return f"{cls.WATERMARK_PREFIX}{log_id}"

    def watermark(self, log_id: str) -> Optional[TreeHead]:
        return self.watermarks.get(self.watermark_key(log_id))

    def check_monotonic(self, head: TreeHead, current_view: bool = True) -> Optional[str]:
        if not current_view:
            return None
        previous = self.watermark(head.log_id)
        if previous is None:
            return None
        if head.tree_size < previous.tree_size:
            return "TREE_HEAD_ROLLBACK"
        if head.tree_size == previous.tree_size and head.root_hex != previous.root_hex:
            return "TREE_HEAD_DIVERGENCE"
        return None

    def observe(self, head: TreeHead, current_view: bool = True) -> Optional[str]:
        violation = self.check_monotonic(head, current_view)
        self.heads.put(self.head_key(head), head)
        if current_view:
            previous = self.watermark(head.log_id)
            if (previous is None or head.tree_size > previous.tree_size or
                    (head.tree_size == previous.tree_size and
                     head.root_hex == previous.root_hex)):
                self.watermarks.put(self.watermark_key(head.log_id), head)
        return violation

    def stats(self) -> dict:
        return {"heads": self.heads.stats(), "watermarks": self.watermarks.stats()}
