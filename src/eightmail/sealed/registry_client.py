"""Registry client: fetch on-chain state from mail_sealed, detect drift, rebuild mirror.

Bridge between the on-chain `mail_sealed` contract and the client's local
`MerkleTree` mirror. All values flow as 64-char lowercase hex strings — the
contract's wire format — with no byte↔hex conversion in the middle.

View functions used (all hex strings for 32-byte fields):
- `current_root() -> string`           (64-char hex)
- `current_member_count() -> int`
- `get_leaf(slot: int) -> string`      (64-char hex)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from . import merkle as _merkle


class DriftDetectedError(RuntimeError):
    """Raised when root fetched across circuits/endpoints disagrees, or when
    the locally computed root from fetched leaves does not match the on-chain
    root. Indicates an integrity violation or MITM."""


@dataclass
class RegistrySnapshot:
    root_hex: str
    member_count: int
    leaves_hex: list[str]


# ─── Single-endpoint queries ─────────────────────────────────────────────

def _normalize_hex(raw: object, name: str) -> str:
    """Normalize an RPC view return value into a 64-char lowercase hex string."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) == 32:
            return raw.hex()
        # Some RPCs may return the hex string as bytes(ASCII)
        try:
            return _normalize_hex(raw.decode("ascii"), name)
        except UnicodeDecodeError:
            raise RuntimeError(f"{name}: unexpected {len(raw)}-byte blob")
    if not isinstance(raw, str):
        raise RuntimeError(f"{name}: expected string, got {type(raw).__name__}")
    s = raw.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if len(s) != 64 or any(c not in "0123456789abcdef" for c in s):
        raise RuntimeError(f"{name}: expected 64-char hex, got {raw!r}")
    return s


def fetch_current_root(rpc_call_view: Callable[[str, list], object]) -> str:
    """Call `current_root()` view and return 64-char lowercase hex string.

    `rpc_call_view(method, args)` is an injected callable so this module stays
    transport-agnostic.
    """
    raw = rpc_call_view("current_root", [])
    if raw is None:
        raise RuntimeError("current_root() returned None")
    return _normalize_hex(raw, "current_root")


def fetch_member_count(rpc_call_view: Callable[[str, list], object]) -> int:
    raw = rpc_call_view("current_member_count", [])
    return int(raw)  # type: ignore[arg-type]


def fetch_leaves(
    rpc_call_view: Callable[[str, list], object],
    member_count: int,
) -> list[str]:
    """Enumerate leaves via `get_leaf(slot)` for slot in [0, member_count).

    Returns a list of 64-char lowercase hex strings in slot order.
    """
    leaves: list[str] = []
    for i in range(member_count):
        raw = rpc_call_view("get_leaf", [i])
        leaves.append(_normalize_hex(raw, f"get_leaf({i})"))
    return leaves


# ─── Multi-source verification (spec R2 + R3) ─────────────────────────────

def verify_root_across_sources(
    fetchers: Iterable[Callable[[], str]],
) -> str:
    """Fetch root from multiple sources; require all returned values to agree."""
    roots = [fetch() for fetch in fetchers]
    if not roots:
        raise DriftDetectedError("no root sources configured")
    first = roots[0]
    for i, r in enumerate(roots[1:], start=1):
        if r != first:
            raise DriftDetectedError(
                f"root drift detected: source[0]={first} != source[{i}]={r}"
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

    root_hex = fetch_current_root(rpc_call_view)
    member_count = fetch_member_count(rpc_call_view)
    leaves_hex = fetch_leaves(rpc_call_view, member_count)

    tree = _merkle.MerkleTree(depth=depth)
    for leaf_hex in leaves_hex:
        tree.append(leaf_hex)

    local_root = tree.root()
    if local_root != root_hex:
        raise DriftDetectedError(
            f"local root recomputation mismatch: on-chain={root_hex} "
            f"local={local_root} — the `leaves` map may not contain all members, "
            f"or the owner rotated the root without updating the leaves map"
        )

    _merkle.save_mirror(tree, mirror_dir)
    return RegistrySnapshot(
        root_hex=root_hex,
        member_count=member_count,
        leaves_hex=leaves_hex,
    )
