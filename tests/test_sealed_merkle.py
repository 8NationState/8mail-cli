"""Merkle tree self-consistency: path_for → verify_path round-trips for every slot."""
import os
import pytest
from eightmail.sealed import merkle


def test_leaf_derivation_deterministic():
    pk = os.urandom(32); salt = os.urandom(32)
    assert merkle.leaf_for(pk, salt) == merkle.leaf_for(pk, salt)
    # different salt → different leaf
    assert merkle.leaf_for(pk, os.urandom(32)) != merkle.leaf_for(pk, salt)


def test_empty_tree_root_is_deterministic():
    t1 = merkle.MerkleTree(depth=4)
    t2 = merkle.MerkleTree(depth=4)
    assert t1.root() == t2.root()


def test_tree_append_and_root_changes():
    t = merkle.MerkleTree(depth=4)
    r0 = t.root()
    t.append(os.urandom(32))
    r1 = t.root()
    assert r0 != r1


def test_path_verify_roundtrip_small():
    """For a small tree, every inserted slot's path must verify against the current root."""
    t = merkle.MerkleTree(depth=4)
    leaves = [os.urandom(32) for _ in range(10)]
    for leaf in leaves:
        t.append(leaf)
    root = t.root()
    for i, leaf in enumerate(leaves):
        siblings, dir_bits = t.path_for(i)
        assert len(siblings) == 4
        assert merkle.verify_path(leaf, siblings, dir_bits, root), f"slot {i} path failed"


def test_path_verify_rejects_wrong_leaf():
    t = merkle.MerkleTree(depth=4)
    for _ in range(5):
        t.append(os.urandom(32))
    root = t.root()
    siblings, dir_bits = t.path_for(0)
    wrong = os.urandom(32)
    assert not merkle.verify_path(wrong, siblings, dir_bits, root)


def test_path_verify_rejects_wrong_root():
    t = merkle.MerkleTree(depth=4)
    leaves = [os.urandom(32) for _ in range(3)]
    for leaf in leaves:
        t.append(leaf)
    siblings, dir_bits = t.path_for(0)
    assert not merkle.verify_path(leaves[0], siblings, dir_bits, os.urandom(32))


def test_depth_16_slot_0_and_last():
    """Performance-ish smoke test: depth-16 with 100 leaves, verify first + last."""
    t = merkle.MerkleTree(depth=16)
    leaves = [os.urandom(32) for _ in range(100)]
    for leaf in leaves:
        t.append(leaf)
    root = t.root()
    for i in (0, 50, 99):
        siblings, dir_bits = t.path_for(i)
        assert merkle.verify_path(leaves[i], siblings, dir_bits, root)


def test_save_load_mirror(tmp_path):
    t = merkle.MerkleTree(depth=4)
    leaves = [os.urandom(32) for _ in range(5)]
    for leaf in leaves:
        t.append(leaf)
    original_root = t.root()
    merkle.save_mirror(t, tmp_path)
    t2 = merkle.load_mirror(tmp_path)
    assert t2.depth == 4
    assert t2.size == 5
    assert t2.root() == original_root
