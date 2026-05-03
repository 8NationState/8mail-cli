"""Registry client: fetch on-chain state from mail_sealed, detect drift, rebuild mirror.

This module is the bridge between the on-chain `mail_sealed` contract and the
client's local `MerkleTree` mirror. It performs:

- `current_root()` fetch (potentially over multiple Tor circuits per spec R2)
- `current_member_count()` fetch
- leaf enumeration via `get_leaf(slot)` loop
- local root recomputation and equality check
- fallback to a secondary RPC endpoint (spec R3)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from . import merkle as _merkle


class DriftDetectedError(RuntimeError):
    """Raised when root fetched across circuits/endpoints disagrees,
    or when the locally computed root from fetched leaves does not match
    the on-chain root. Indicates an integrity violation or MITM."""


@dataclass
class RegistrySnapshot:
    root: bytes
    member_count: int
    leaves: list[bytes]


# ─── Single-endpoint queries ─────────────────────────────────────────────

def fetch_current_root(rpc_call_view: Callable[[str, list], bytes | None]) -> bytes:
    """Call `current_root()` via a view call and return 32-byte root.

    `rpc_call_view(method, args)` is an injected callable so this module stays
    transport-agnostic. It should return the raw decoded bytes (the RPC layer
    handles hex/base64 decoding).
    """
    raw = rpc_call_view("current_root", [])
    if raw is None:
        raise RuntimeError("current_root() returned None")
    if isinstance(raw, str):
        raw = _decode_bytes_field(raw)
    if len(raw) != 32:
        raise RuntimeError(f"current_root() returned {len(raw)} bytes, expected 32")
    return raw


def fetch_member_count(rpc_call_view: Callable[[str, list], int]) -> int:
    raw = rpc_call_view("current_member_count", [])
    return int(raw)


def fetch_leaves(
    rpc_call_view: Callable[[str, list], bytes],
    member_count: int,
) -> list[bytes]:
    """Enumerate leaves via `get_leaf(slot)` for slot in [0, member_count).

    The contract's `leaves` map is keyed by slot index. Slot == msg_id for the
    slot that was written via `record_leaf`. For the initial leaves written by
    the constructor, slots correspond to order-of-registration.
    """
    leaves: list[bytes] = []
    for i in range(member_count):
        raw = rpc_call_view("get_leaf", [i])
        if isinstance(raw, str):
            raw = _decode_bytes_field(raw)
        if len(raw) != 32:
            raise RuntimeError(
                f"get_leaf({i}) returned {len(raw)} bytes, expected 32"
            )
        leaves.append(raw)
    return leaves


def _decode_bytes_field(s: str) -> bytes:
    """Accept hex (with or without 0x) or base64 encoding from the RPC layer."""
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return bytes.fromhex(s[2:])
    # try hex first
    try:
        return bytes.fromhex(s)
    except ValueError:
        pass
    import base64
    return base64.b64decode(s)


# ─── Multi-source verification (spec R2 + R3) ─────────────────────────────

def verify_root_across_sources(
    fetchers: Iterable[Callable[[], bytes]],
) -> bytes:
    """Fetch root from multiple sources; require all returned values to agree."""
    roots = [fetch() for fetch in fetchers]
    if not roots:
        raise DriftDetectedError("no root sources configured")
    first = roots[0]
    for i, r in enumerate(roots[1:], start=1):
        if r != first:
            raise DriftDetectedError(
                f"root drift detected: source[0]={first.hex()} != source[{i}]={r.hex()}"
            )
    return first


# ─── Full sync: rebuild local mirror and verify ─────────────────────────────

def sync_registry(
    rpc_call_view: Callable[[str, list], object],
    mirror_dir: Path,
    depth: int = 16,
) -> RegistrySnapshot:
    """Pull root + member_count + leaves from chain, rebuild local tree,
    verify the locally computed root matches the on-chain root, and persist."""

    root = fetch_current_root(rpc_call_view)  # type: ignore[arg-type]
    member_count = fetch_member_count(rpc_call_view)  # type: ignore[arg-type]
    leaves = fetch_leaves(rpc_call_view, member_count)  # type: ignore[arg-type]

    tree = _merkle.MerkleTree(depth=depth)
    for leaf in leaves:
        tree.append(leaf)

    local_root = tree.root()
    if local_root != root:
        raise DriftDetectedError(
            f"local root recomputation mismatch: on-chain={root.hex()} "
            f"local={local_root.hex()} — the `leaves` map may not contain all members, "
            f"or the owner rotated the root without updating the leaves map"
        )

    _merkle.save_mirror(tree, mirror_dir)
    return RegistrySnapshot(root=root, member_count=member_count, leaves=leaves)
