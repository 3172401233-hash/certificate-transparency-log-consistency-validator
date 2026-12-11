import unittest

from ct_log_consistency_validator.bounded import BoundedMap, BoundedRing
from ct_log_consistency_validator.errors import CapacityExceeded
from ct_log_consistency_validator.models import RetryState


class BoundedMapTests(unittest.TestCase):
    def test_entry_count_is_hard_limited(self):
        store = BoundedMap("test", max_entries=2, max_bytes=10_000)
        store.put("a", {"value": 1})
        store.put("b", {"value": 2})
        with self.assertRaises(CapacityExceeded):
            store.put("c", {"value": 3})
        self.assertEqual(len(store), 2)
        self.assertEqual(store.rejected_writes, 1)

    def test_byte_budget_is_hard_limited(self):
        store = BoundedMap("test-bytes", max_entries=100, max_bytes=128)
        with self.assertRaises(CapacityExceeded):
            store.put("large", "x" * 1000)
        self.assertEqual(len(store), 0)

    def test_lru_evicts_oldest_entry(self):
        cache = BoundedMap("lru", max_entries=2, max_bytes=10_000, lru=True)
        cache.put("a", 1)
        cache.put("b", 2)
        cache.get("a")
        cache.put("c", 3)
        self.assertNotIn("b", cache)
        self.assertIn("a", cache)
        self.assertIn("c", cache)
        self.assertEqual(cache.evicted_entries, 1)

    def test_update_keeps_accounting_non_negative_for_mutated_state(self):
        store = BoundedMap("retry", max_entries=10, max_bytes=10_000)
        state = RetryState(key="k", cert_id="c", log_id="l")
        store.put("k", state)
        state.attempts = 5
        state.last_error = "NETWORK_PARTITION"
        state.total_delay_ms = 1234
        store.put("k", state)
        store.pop("k")
        self.assertEqual(store.used_bytes, 0)
        self.assertEqual(len(store), 0)


class BoundedRingTests(unittest.TestCase):
    def test_ring_evicts_oldest_and_enforces_bytes(self):
        ring = BoundedRing("ring", max_entries=3, max_bytes=10_000)
        for index in range(5):
            ring.append({"index": index})
        self.assertEqual(len(ring), 3)
        self.assertEqual([item["index"] for item in ring.list()], [2, 3, 4])
        self.assertEqual(ring.evicted_entries, 2)

    def test_oversized_record_rejected(self):
        ring = BoundedRing("small-ring", max_entries=2, max_bytes=64)
        with self.assertRaises(CapacityExceeded):
            ring.append("y" * 1000)


if __name__ == "__main__":
    unittest.main()
