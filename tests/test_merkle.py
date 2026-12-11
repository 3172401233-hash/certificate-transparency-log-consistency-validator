import unittest

from ct_log_consistency_validator.merkle import (
    empty_root,
    inclusion_path,
    leaf_hash,
    merkle_root,
    verify_inclusion,
)


class MerkleTests(unittest.TestCase):
    def test_empty_root_is_sha256_empty(self):
        self.assertEqual(
            empty_root().hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_leaf_uses_domain_separation_prefix(self):
        data = b"certificate-bytes"
        expected = __import__("hashlib").sha256(b"\x00" + data).digest()
        self.assertEqual(leaf_hash(data), expected)

    def test_inclusion_paths_verify_for_every_index_and_shape(self):
        for size in range(1, 97):
            leaves = [leaf_hash(f"leaf-{size}-{index}".encode())
                      for index in range(size)]
            root = merkle_root(leaves)
            for index in range(size):
                path = inclusion_path(leaves, index)
                with self.subTest(size=size, index=index):
                    self.assertTrue(
                        verify_inclusion(leaves[index], path, index, size, root)
                    )

    def test_tampered_sibling_and_wrong_root_are_rejected(self):
        leaves = [leaf_hash(f"leaf-{index}".encode()) for index in range(12)]
        root = merkle_root(leaves)
        path = inclusion_path(leaves, 9)
        tampered = [bytes(item) for item in path]
        tampered[0] = bytes([tampered[0][0] ^ 0x01]) + tampered[0][1:]
        self.assertFalse(
            verify_inclusion(leaves[9], tampered, 9, 12, root)
        )
        self.assertFalse(
            verify_inclusion(leaves[9], path, 9, 12, b"\x00" * 32)
        )

    def test_proof_from_another_tree_does_not_verify(self):
        first = [leaf_hash(b"first")]
        second = [leaf_hash(b"second"), leaf_hash(b"other")]
        first_root = merkle_root(first)
        second_root = merkle_root(second)
        path = inclusion_path(second, 0)
        self.assertFalse(
            verify_inclusion(leaf_hash(b"first"), path, 0, len(second), second_root)
        )
        self.assertTrue(
            verify_inclusion(second[0], path, 0, len(second), second_root)
        )
        self.assertNotEqual(first_root, second_root)

    def test_proof_rejects_invalid_index_or_size(self):
        leaves = [leaf_hash(b"a"), leaf_hash(b"b")]
        root = merkle_root(leaves)
        path = inclusion_path(leaves, 0)
        self.assertFalse(verify_inclusion(leaves[0], path, 2, 2, root))
        self.assertFalse(verify_inclusion(leaves[0], path, 0, 0, root))


if __name__ == "__main__":
    unittest.main()
