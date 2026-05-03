"""Merkle tree self-consistency (hex-native API) + contract-parity fold check."""
import os

from Crypto.Hash import keccak
import pytest

from eightmail.sealed import merkle


def _rand_hex() -> str:
    return os.urandom(32).hex()


def _keccak_hex(data: bytes) -> str:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest().hex()


# ─── parity with the on-chain fold (contract line 199/201) ──────────────

def test_keccak_pair_matches_contract_rule():
    """The contract computes keccak256(concat(sib, acc)) on hex-text operands.
    Our `keccak_pair_hex` must hash exactly the 128-ASCII-byte concatenation.
    """
    sib = "a" * 64
    acc = "b" * 64
    expected = _keccak_hex((sib + acc).encode("ascii"))
    assert merkle.keccak_pair_hex(sib, acc) == expected
    # not-equal to the wrong (byte-domain) hash
    wrong = _keccak_hex(bytes.fromhex(sib) + bytes.fromhex(acc))
    assert merkle.keccak_pair_hex(sib, acc) != wrong


def test_leaf_for_hex_deterministic():
    pk = _rand_hex()
    salt = _rand_hex()
    assert merkle.leaf_for_hex(pk, salt) == merkle.leaf_for_hex(pk, salt)
    assert merkle.leaf_for_hex(pk, _rand_hex()) != merkle.leaf_for_hex(pk, salt)


def test_leaf_for_bytes_equals_hex():
    pk = os.urandom(32)
    salt = os.urandom(32)
    assert merkle.leaf_for_bytes(pk, salt) == merkle.leaf_for_hex(pk.hex(), salt.hex())


def test_validate_hex_rejects_bad_input():
    with pytest.raises(ValueError):
        merkle.keccak_pair_hex("notahex", "b" * 64)
    with pytest.raises(ValueError):
        merkle.leaf_for_hex("A" * 64, "b" * 64)  # uppercase rejected


# ─── tree invariants ──────────────────────────────────────────────────────

def test_empty_tree_root_is_deterministic():
    t1 = merkle.MerkleTree(depth=4)
    t2 = merkle.MerkleTree(depth=4)
    assert t1.root() == t2.root()
    assert len(t1.root()) == 64


def test_tree_append_and_root_changes():
    t = merkle.MerkleTree(depth=4)
    r0 = t.root()
    t.append(_rand_hex())
    r1 = t.root()
    assert r0 != r1


def test_path_verify_roundtrip_small():
    t = merkle.MerkleTree(depth=4)
    leaves = [_rand_hex() for _ in range(10)]
    for leaf in leaves:
        t.append(leaf)
    root = t.root()
    for i, leaf in enumerate(leaves):
        siblings, dir_bits = t.path_for(i)
        assert len(siblings) == 4
        assert merkle.verify_path_hex(leaf, siblings, dir_bits, root), f"slot {i}"


def test_path_verify_rejects_wrong_leaf():
    t = merkle.MerkleTree(depth=4)
    for _ in range(5):
        t.append(_rand_hex())
    root = t.root()
    siblings, dir_bits = t.path_for(0)
    assert not merkle.verify_path_hex(_rand_hex(), siblings, dir_bits, root)


def test_path_verify_rejects_wrong_root():
    t = merkle.MerkleTree(depth=4)
    leaves = [_rand_hex() for _ in range(3)]
    for leaf in leaves:
        t.append(leaf)
    siblings, dir_bits = t.path_for(0)
    assert not merkle.verify_path_hex(leaves[0], siblings, dir_bits, _rand_hex())


def test_depth_16_some_slots():
    t = merkle.MerkleTree(depth=16)
    leaves = [_rand_hex() for _ in range(100)]
    for leaf in leaves:
        t.append(leaf)
    root = t.root()
    for i in (0, 50, 99):
        siblings, dir_bits = t.path_for(i)
        assert merkle.verify_path_hex(leaves[i], siblings, dir_bits, root)


# ─── contract-parity: fold a proof the same way the AML does ────────────

def test_path_fold_matches_contract_semantics():
    """Manually walk the proof using the contract's exact rule and compare."""
    t = merkle.MerkleTree(depth=4)
    leaves = [_rand_hex() for _ in range(7)]
    for leaf in leaves:
        t.append(leaf)
    root = t.root()
    slot = 3
    siblings, dir_bits = t.path_for(slot)
    # Contract-equivalent Python:
    acc = leaves[slot]
    dirs = dir_bits
    path_flat = "".join(siblings)  # path_flat is a plain concatenation of hex strings
    for i in range(len(siblings)):
        sib = path_flat[i * 64 : (i + 1) * 64]
        d = dirs % 2
        if d == 1:
            acc = _keccak_hex((sib + acc).encode("ascii"))
        else:
            acc = _keccak_hex((acc + sib).encode("ascii"))
        dirs //= 2
    assert acc == root


def test_path_flat_hex_concat():
    sibs = [_rand_hex() for _ in range(4)]
    flat = merkle.path_flat_hex(sibs)
    assert len(flat) == 4 * 64
    assert flat == "".join(sibs)


def test_save_load_mirror(tmp_path):
    t = merkle.MerkleTree(depth=4)
    leaves = [_rand_hex() for _ in range(5)]
    for leaf in leaves:
        t.append(leaf)
    original_root = t.root()
    merkle.save_mirror(t, tmp_path)
    t2 = merkle.load_mirror(tmp_path)
    assert t2.depth == 4
    assert t2.size == 5
    assert t2.root() == original_root
