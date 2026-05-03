"""Keccak256 Merkle tree — local mirror of the `mail_sealed` registry.

WIRE-FORMAT INVARIANT (spec §5.2, enforced by contract at lines 11-34):
  All 32-byte identifiers — merkle_root, leaf, nullifier, recipient_alias_hash,
  msg_hash, and the siblings in path_flat — are transmitted as 64-character
  lowercase hex strings end-to-end. The contract's `keccak256` is applied to
  the *hex text*, not the decoded bytes. Concretely, the fold loop at line
  199/201 is:
      acc = keccak256(concat(sib, acc))   # sib, acc are 64-char hex strings
      acc = keccak256(concat(acc, sib))   # hashing 128 ASCII bytes

  This module mirrors that rule exactly. Every hash is computed as
  `keccak256((left_hex + right_hex).encode("ascii"))`. Leaves are derived the
  same way: `keccak256((pubkey_hex + salt_hex).encode("ascii"))`.

Tree convention:
- Leaf = keccak256((pubkey_hex || salt_hex).encode()), represented as 64-char hex
- Internal node = keccak256((left_hex || right_hex).encode()), 64-char hex
- Path is ordered bottom (leaf's sibling) to top (root's direct child sibling)
- Direction bitfield: bit i = 1 means sibling[i] is on the LEFT of acc at that
  level, so the contract hashes `sibling || acc`; bit i = 0 means sibling is
  on the RIGHT, so the contract hashes `acc || sibling`.

Tree depth `D` is fixed at construction. D=16 leaves headroom for 65k leaves.

Empty slots are filled with a deterministic zero hash (`keccak256(b"")`).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from Crypto.Hash import keccak


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _validate_hex(h: str, name: str = "value") -> None:
    if not isinstance(h, str) or not _HEX64.match(h):
        raise ValueError(f"{name} must be 64 lowercase hex chars, got {h!r}")


def keccak256_bytes(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def keccak256_hex(data: bytes) -> str:
    """keccak256 of `data`, returned as 64-char lowercase hex."""
    return keccak256_bytes(data).hex()


def keccak_pair_hex(left_hex: str, right_hex: str) -> str:
    """Contract-matching pair hash: keccak256((left_hex || right_hex).encode()).

    Both inputs MUST be 64-char lowercase hex. Output is 64-char lowercase hex.
    This mirrors `keccak256(concat(sib, acc))` in the AML contract, where the
    operands are treated as text and the hash consumes 128 ASCII bytes.
    """
    _validate_hex(left_hex, "left")
    _validate_hex(right_hex, "right")
    return keccak256_hex((left_hex + right_hex).encode("ascii"))


def leaf_for_hex(pubkey_hex: str, salt_hex: str) -> str:
    """Canonical leaf derivation: keccak256((pubkey_hex || salt_hex).encode()).

    Hex-text domain, mirroring the fold rule. `pubkey` is the 32-byte Ed25519
    verify key (64 hex chars); `salt` is 32 bytes (64 hex chars) of per-tester
    randomness used to break linkability between chain identity and leaf.
    """
    _validate_hex(pubkey_hex, "pubkey_hex")
    _validate_hex(salt_hex, "salt_hex")
    return keccak256_hex((pubkey_hex + salt_hex).encode("ascii"))


def leaf_for_bytes(pubkey: bytes, salt: bytes) -> str:
    """Convenience wrapper when caller has raw bytes. Returns 64-char hex."""
    if len(pubkey) != 32:
        raise ValueError(f"pubkey must be 32 bytes, got {len(pubkey)}")
    if len(salt) != 32:
        raise ValueError(f"salt must be 32 bytes, got {len(salt)}")
    return leaf_for_hex(pubkey.hex(), salt.hex())


# The deterministic empty-slot leaf. keccak256 of the empty byte string,
# as hex. This matches `keccak256(b"")` which is a well-known constant.
ZERO_LEAF_HEX = keccak256_hex(b"")


class MerkleTree:
    """Fixed-depth keccak256 binary Merkle tree with insert-in-order semantics.

    Leaves occupy slots 0..2^D - 1. Empty slots are filled with ZERO_LEAF_HEX.
    All internal state is stored as 64-char lowercase hex strings to match the
    contract's on-wire representation byte-for-byte.
    """

    def __init__(self, depth: int = 16) -> None:
        if not 1 <= depth <= 32:
            raise ValueError(f"depth must be 1..32, got {depth}")
        self.depth = depth
        self.capacity = 1 << depth
        self._leaves: list[str] = []
        # zero_hashes[i] = hash at level i of an all-zero subtree (hex)
        self._zero_hashes: list[str] = [ZERO_LEAF_HEX]
        for _ in range(depth):
            z = self._zero_hashes[-1]
            self._zero_hashes.append(keccak_pair_hex(z, z))

    @property
    def zero_hash_at_level(self) -> list[str]:
        return list(self._zero_hashes)

    @property
    def size(self) -> int:
        return len(self._leaves)

    def append(self, leaf_hex: str) -> int:
        """Insert a leaf (64-char hex) at the next empty slot. Returns the slot index."""
        _validate_hex(leaf_hex, "leaf_hex")
        if len(self._leaves) >= self.capacity:
            raise ValueError(f"tree full (capacity={self.capacity})")
        self._leaves.append(leaf_hex)
        return len(self._leaves) - 1

    def leaf_at(self, slot: int) -> str:
        if slot < len(self._leaves):
            return self._leaves[slot]
        return self._zero_hashes[0]

    def root(self) -> str:
        """Compute the current root by folding leaves + zero-padding up to depth."""
        level = [self._leaves[i] if i < len(self._leaves) else self._zero_hashes[0]
                 for i in range(self.capacity)]
        for _ in range(self.depth):
            next_level = []
            for i in range(0, len(level), 2):
                next_level.append(keccak_pair_hex(level[i], level[i + 1]))
            level = next_level
        assert len(level) == 1
        return level[0]

    def path_for(self, slot: int) -> tuple[list[str], int]:
        """Return (siblings_hex, dir_bits) for the Merkle proof of `slot`.

        siblings_hex: list of `depth` sibling hashes (each 64-char hex), bottom-up.
        dir_bits: little-endian int; bit i = 1 means sibling[i] is LEFT of acc.
        """
        if not 0 <= slot < self.capacity:
            raise ValueError(f"slot out of range: {slot}")

        level = [self._leaves[i] if i < len(self._leaves) else self._zero_hashes[0]
                 for i in range(self.capacity)]
        siblings: list[str] = []
        dir_bits = 0
        idx = slot
        for lvl in range(self.depth):
            is_right_child = idx & 1
            sibling_idx = idx - 1 if is_right_child else idx + 1
            siblings.append(level[sibling_idx])
            if is_right_child:
                dir_bits |= (1 << lvl)
            next_level = [keccak_pair_hex(level[i], level[i + 1])
                          for i in range(0, len(level), 2)]
            level = next_level
            idx >>= 1
        return siblings, dir_bits


def verify_path_hex(leaf_hex: str, siblings_hex: list[str], dir_bits: int, root_hex: str) -> bool:
    """Verify a Merkle proof using the contract's exact folding rule.

    Mirrors `send_sealed` lines 192-206:
        d = dirs % 2
        if d == 1: acc = keccak256(concat(sib, acc))
        else:      acc = keccak256(concat(acc, sib))
        dirs = dirs / 2

    All inputs are 64-char lowercase hex strings.
    """
    try:
        _validate_hex(leaf_hex, "leaf_hex")
        _validate_hex(root_hex, "root_hex")
        for s in siblings_hex:
            _validate_hex(s, "sibling")
    except ValueError:
        return False
    acc = leaf_hex
    dirs = dir_bits
    for sib in siblings_hex:
        d = dirs & 1
        if d == 1:
            acc = keccak_pair_hex(sib, acc)
        else:
            acc = keccak_pair_hex(acc, sib)
        dirs >>= 1
    return acc == root_hex


def path_flat_hex(siblings_hex: Iterable[str]) -> str:
    """Concatenate sibling hex strings into the `path_flat` string parameter.

    The contract uses `substr(path_flat, i*64, 64)` to slice siblings, so
    path_flat MUST be a plain concatenation of 64-char hex strings.
    """
    parts: list[str] = []
    for s in siblings_hex:
        _validate_hex(s, "sibling")
        parts.append(s)
    return "".join(parts)


# ─── Persistence ──────────────────────────────────────────────────────────

def save_mirror(tree: MerkleTree, dir_path: Path) -> None:
    """Dump leaves + metadata to disk so we can reload without a full rebuild.

    Leaves are stored one per line, 64-char hex, in `leaves.txt`.
    Legacy `leaves.bin` (raw 32-byte entries) is also readable by load_mirror
    for backward compatibility.
    """
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "leaves.txt").write_text(
        "\n".join(tree._leaves) + ("\n" if tree._leaves else "")
    )
    (dir_path / "depth.txt").write_text(str(tree.depth))
    (dir_path / "root.hex").write_text(tree.root())


def load_mirror(dir_path: Path) -> MerkleTree:
    """Reload a tree saved by `save_mirror`. Accepts leaves.txt (hex) or leaves.bin (raw)."""
    depth = int((dir_path / "depth.txt").read_text().strip())
    tree = MerkleTree(depth=depth)
    txt = dir_path / "leaves.txt"
    if txt.exists():
        for line in txt.read_text().splitlines():
            line = line.strip()
            if line:
                tree.append(line)
        return tree
    # Legacy bytes format
    bin_path = dir_path / "leaves.bin"
    if bin_path.exists():
        data = bin_path.read_bytes()
        if len(data) % 32 != 0:
            raise ValueError(f"leaves.bin not a multiple of 32 bytes: {len(data)}")
        for i in range(0, len(data), 32):
            tree.append(data[i:i + 32].hex())
        return tree
    # Empty tree is valid
    return tree


# ─── Legacy byte-domain API (deprecated) ─────────────────────────────────
# Kept only for import compatibility during the transition. DO NOT USE for
# any new code — these DO NOT match the contract's hashing rule.

def keccak256(data: bytes) -> bytes:
    """Deprecated. Use keccak256_hex / keccak256_bytes."""
    return keccak256_bytes(data)
