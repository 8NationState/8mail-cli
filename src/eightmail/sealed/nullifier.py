"""Nullifier derivation and anti-replay persistence.

Nullifier rule (must match the contract's view of a nullifier as an opaque 32-byte tag):

    nullifier = keccak256(sender_secret_epoch || msg_counter(big-endian u64) || recipient_alias_hash)

`sender_secret_epoch` is local-only client state (see rotation.py).
`msg_counter` is a local-only monotonic counter, scoped per epoch.
`recipient_alias_hash` is public.

The client persists every nullifier it submits to a SQLite DB so we never
replay one locally. The contract also enforces this, but hitting the contract
error costs a transaction fee.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

from Crypto.Hash import keccak


def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def derive_nullifier(
    sender_secret_epoch: bytes,
    msg_counter: int,
    recipient_alias_hash: bytes,
) -> bytes:
    """keccak256(sender_secret || msg_counter:u64-be || recipient_alias_hash) → 32 bytes.

    This is the byte-domain derivation. The on-wire form is `.hex()` of the
    result (see `derive_nullifier_hex`). The nullifier is an opaque tag — the
    contract only compares equality, so the derivation domain is our choice.
    """
    if len(sender_secret_epoch) != 32:
        raise ValueError("sender_secret_epoch must be 32 bytes")
    if not 0 <= msg_counter < 2**64:
        raise ValueError(f"msg_counter out of u64 range: {msg_counter}")
    if len(recipient_alias_hash) != 32:
        raise ValueError("recipient_alias_hash must be 32 bytes")
    counter_be = msg_counter.to_bytes(8, "big", signed=False)
    return keccak256(sender_secret_epoch + counter_be + recipient_alias_hash)


def derive_nullifier_hex(
    sender_secret_epoch: bytes,
    msg_counter: int,
    recipient_alias_hash_hex: str,
) -> str:
    """Hex-native nullifier: 64-char lowercase hex string for on-chain submission."""
    if len(recipient_alias_hash_hex) != 64:
        raise ValueError("recipient_alias_hash_hex must be 64 hex chars")
    alias_bytes = bytes.fromhex(recipient_alias_hash_hex)
    return derive_nullifier(sender_secret_epoch, msg_counter, alias_bytes).hex()


# ─── Persistence ──────────────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nullifiers (
    nullifier_hex TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    msg_counter INTEGER NOT NULL,
    recipient_alias_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    tx_hash TEXT
);

CREATE TABLE IF NOT EXISTS counters (
    epoch INTEGER PRIMARY KEY,
    last_counter INTEGER NOT NULL
);
"""


def open_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.executescript(_SCHEMA)
    conn.commit()
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    return conn


def record_nullifier(
    conn: sqlite3.Connection,
    epoch: int,
    msg_counter: int,
    nullifier: bytes,
    recipient_alias_hash: bytes,
    tx_hash: str | None = None,
) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO nullifiers "
        "(nullifier_hex, epoch, msg_counter, recipient_alias_hex, created_at, tx_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            nullifier.hex(),
            epoch,
            msg_counter,
            recipient_alias_hash.hex(),
            int(time.time()),
            tx_hash,
        ),
    )
    conn.commit()


def seen_nullifier(conn: sqlite3.Connection, nullifier: bytes) -> bool:
    cur = conn.execute(
        "SELECT 1 FROM nullifiers WHERE nullifier_hex = ?",
        (nullifier.hex(),),
    )
    return cur.fetchone() is not None


def next_msg_counter(conn: sqlite3.Connection, epoch: int) -> int:
    """Atomically allocate the next msg_counter for this epoch."""
    cur = conn.execute(
        "SELECT last_counter FROM counters WHERE epoch = ?",
        (epoch,),
    )
    row = cur.fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO counters (epoch, last_counter) VALUES (?, ?)",
            (epoch, 0),
        )
        conn.commit()
        return 0
    new_counter = row[0] + 1
    conn.execute(
        "UPDATE counters SET last_counter = ? WHERE epoch = ?",
        (new_counter, epoch),
    )
    conn.commit()
    return new_counter


def count_for_epoch(conn: sqlite3.Connection, epoch: int) -> int:
    cur = conn.execute(
        "SELECT COUNT(*) FROM nullifiers WHERE epoch = ?",
        (epoch,),
    )
    return int(cur.fetchone()[0])
