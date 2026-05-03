"""Per-epoch sender-secret rotation (HKDF from master secret).

Octra operates in epochs (approximate block time). We rotate the sender secret
every epoch so that nullifiers from epoch N cannot be linked to nullifiers from
epoch N+1 even by the sender themselves without the master secret.

HKDF-SHA256 per RFC 5869:
    PRK = HMAC-SHA256(salt=b"", ikm=master_secret)
    sender_secret_for(epoch) = HKDF-Expand(PRK, info=b"8mail-sender-secret-v1" || epoch_be8, L=32)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if len(salt) == 0:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


INFO_LABEL = b"8mail-sender-secret-v1"


def derive_sender_secret(master_secret: bytes, epoch: int) -> bytes:
    if len(master_secret) != 32:
        raise ValueError("master_secret must be 32 bytes")
    if not 0 <= epoch < 2**64:
        raise ValueError("epoch out of u64 range")
    prk = _hkdf_extract(b"", master_secret)
    info = INFO_LABEL + epoch.to_bytes(8, "big")
    return _hkdf_expand(prk, info, 32)


# ─── Rotation state on disk ──────────────────────────────────────────────

def load_rotation_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"epoch": None, "last_msg_counter": -1, "updated_at": 0}
    return json.loads(state_path.read_text())


def persist_rotation_state(state_path: Path, epoch: int, last_msg_counter: int) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({
        "epoch": epoch,
        "last_msg_counter": last_msg_counter,
        "updated_at": int(time.time()),
    }, indent=2))


def rotate_if_needed(
    state_path: Path,
    current_epoch: int,
    master_secret: bytes,
) -> tuple[int, bytes, bool]:
    """Returns (active_epoch, sender_secret, rotated_flag)."""
    state = load_rotation_state(state_path)
    rotated = state.get("epoch") != current_epoch
    sender_secret = derive_sender_secret(master_secret, current_epoch)
    if rotated:
        persist_rotation_state(state_path, current_epoch, -1)
    return current_epoch, sender_secret, rotated
