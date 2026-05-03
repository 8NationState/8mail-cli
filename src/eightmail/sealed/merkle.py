"""Keccak256 Merkle tree — local mirror of the `mail_sealed` registry.

This module maintains a local keccak256 binary Merkle tree whose root matches
the on-chain `merkle_root` state variable of `mail_sealed.aml`.

Tree convention (matches the contract's `recompute_root` loop):
- Leaf = keccak256(pubkey || salt)
- Internal node = keccak256(left || right)
- Path is ordered bottom (leaf's sibling) to top (root's direct child sibling)
- Direction bitfield: bit i = 1 means sibling[i] is on the LEFT of acc at that level,
  so the contract hashes `sibling || acc`; bit i = 0 means sibling is on the RIGHT,
  so the contract hashes `acc || sibling`.

Tree depth `D` is fixed at construction. For the beta target of ≤ 1024 members,
D=10 is sufficient. D=16 leaves headroom for 65k leaves. The spec targets D=16.

Empty slots are filled with a deterministic zero hash (`keccak256(b"")`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from Crypto.Hash import keccak


def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def keccak_pair(left: bytes, right: bytes) -> bytes:
    """Hash two 32-byte siblings using the contract's rule: keccak256(left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError(f"keccak_pair expects 32-byte inputs, got {len(left)}/{len(right)}")
    return keccak256(left + right)


def leaf_for(pubkey: bytes, salt: bytes) -> bytes:
    """Canonical leaf derivation: keccak256(pubkey || salt).

    `pubkey` is the 32-byte Ed25519 verify key; `salt` is 32 bytes of per-tester
    randomness used to break linkability between the tester's chain identity
    (derivable from pubkey) and the registry leaf.
    """
    if len(pubkey) != 32:
        raise ValueError(f"pubkey must be 32 bytes, got {len(pubkey)}")
    if len(salt) != 32:
        raise ValueError(f"salt must be 32 bytes, got {len(salt)}")
    return keccak256(pubkey + salt)


class MerkleTree:
    """Fixed-depth keccak256 binary Merkle tree with insert-in-order semantics.

    Leaves occupy slots 0..2^D - 1. Empty slots are filled with `zero_hash`.
    """

    def __init__(self, depth: int = 16) -> None:
        if not 1 <= depth <= 32:
            raise ValueError(f"depth must be 1..32, got {depth}")
        self.depth = depth
        self.capacity = 1 << depth
        self._leaves: list[bytes] = []
        # zero_hashes[i] = hash at level i of an all-zero subtree
        self._zero_hashes: list[bytes] = [keccak256(b"")]
        for _ in range(depth):
            z = self._zero_hashes[-1]
            self._zero_hashes.append(keccak_pair(z, z))

    @property
    def zero_hash_at_level(self) -> list[bytes]:
        return list(self._zero_hashes)

    @property
    def size(self) -> int:
        return len(self._leaves)

    def append(self, leaf: bytes) -> int:
        """Insert a leaf at the next empty slot. Returns the slot index."""
        if len(leaf) != 32:
            raise ValueError(f"leaf must be 32 bytes, got {len(leaf)}")
        if len(self._leaves) >= self.capacity:
            raise ValueError(f"tree full (capacity={self.capacity})")
        self._leaves.append(leaf)
        return len(self._leaves) - 1

    def leaf_at(self, slot: int) -> bytes:
        if slot < len(self._leaves):
            return self._leaves[slot]
        return self._zero_hashes[0]

    def root(self) -> bytes:
        """Compute the current root by folding leaves + zero-padding up to depth."""
        level = [self._leaves[i] if i < len(self._leaves) else self._zero_hashes[0]
                 for i in range(self.capacity)]
        for lvl in range(self.depth):
            next_level = []
            for i in range(0, len(level), 2):
                next_level.append(keccak_pair(level[i], level[i + 1]))
            level = next_level
        assert len(level) == 1
        return level[0]

    def path_for(self, slot: int) -> tuple[list[bytes], int]:
        """Return (siblings, dir_bits) for the Merkle proof of `slot`.

        siblings: list of `depth` sibling hashes, bottom-up.
        dir_bits: little-endian int; bit i = 1 means sibling[i] is LEFT of acc.
        """
        if not 0 <= slot < self.capacity:
            raise ValueError(f"slot out of range: {slot}")

        # Materialize all levels so we can grab siblings.
        level = [self._leaves[i] if i < len(self._leaves) else self._zero_hashes[0]
                 for i in range(self.capacity)]
        siblings: list[bytes] = []
        dir_bits = 0
        idx = slot
        for lvl in range(self.depth):
            is_right_child = idx & 1
            sibling_idx = idx - 1 if is_right_child else idx + 1
            siblings.append(level[sibling_idx])
            if is_right_child:
                # acc is on the right, sibling is on the LEFT → bit = 1
                dir_bits |= (1 << lvl)
            # advance to next level
            next_level = [keccak_pair(level[i], level[i + 1])
                          for i in range(0, len(level), 2)]
            level = next_level
            idx >>= 1
        return siblings, dir_bits


def verify_path(leaf: bytes, siblings: list[bytes], dir_bits: int, root: bytes) -> bool:
    """Verify a Merkle proof using the contract's exact folding rule.

    This MUST match the contract's `send_sealed` inner loop:
        d = dirs % 2
        if d == 1: acc = keccak256(sib || acc)
        else:      acc = keccak256(acc || sib)
        dirs = dirs / 2
    """
    if len(leaf) != 32 or len(root) != 32:
        return False
    acc = leaf
    dirs = dir_bits
    for sib in siblings:
        if len(sib) != 32:
            return False
        d = dirs & 1
        if d == 1:
            acc = keccak_pair(sib, acc)
        else:
            acc = keccak_pair(acc, sib)
        dirs >>= 1
    return acc == root


def path_flat(siblings: Iterable[bytes]) -> bytes:
    """Concatenate sibling hashes into the `path_flat` bytes parameter."""
    out = bytearray()
    for s in siblings:
        if len(s) != 32:
            raise ValueError("all siblings must be 32 bytes")
        out.extend(s)
    return bytes(out)


# ─── Persistence ──────────────────────────────────────────────────────────

def save_mirror(tree: MerkleTree, dir_path: Path) -> None:
    """Dump leaves + metadata to disk so we can reload without a full rebuild."""
    dir_path.mkdir(parents=True, exist_ok=True)
    leaves_path = dir_path / "leaves.bin"
    with leaves_path.open("wb") as f:
        for leaf in tree._leaves:
            f.write(leaf)
    (dir_path / "depth.txt").write_text(str(tree.depth))
    (dir_path / "root.bin").write_bytes(tree.root())


def load_mirror(dir_path: Path) -> MerkleTree:
    """Reload a tree saved by `save_mirror`."""
    depth = int((dir_path / "depth.txt").read_text().strip())
    tree = MerkleTree(depth=depth)
    data = (dir_path / "leaves.bin").read_bytes()
    if len(data) % 32 != 0:
        raise ValueError(f"leaves.bin not a multiple of 32 bytes: {len(data)}")
    for i in range(0, len(data), 32):
        tree.append(data[i:i + 32])
    return tree
