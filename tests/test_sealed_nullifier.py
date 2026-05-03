"""Nullifier derivation + SQLite persistence."""
import os
import pytest
from eightmail.sealed import nullifier


def test_derive_nullifier_determinism():
    s = os.urandom(32); ah = os.urandom(32)
    n1 = nullifier.derive_nullifier(s, 42, ah)
    n2 = nullifier.derive_nullifier(s, 42, ah)
    assert n1 == n2
    assert len(n1) == 32


def test_derive_nullifier_sensitivity():
    s = os.urandom(32); ah = os.urandom(32)
    n_base = nullifier.derive_nullifier(s, 1, ah)
    assert nullifier.derive_nullifier(s, 2, ah) != n_base     # counter
    assert nullifier.derive_nullifier(os.urandom(32), 1, ah) != n_base  # secret
    assert nullifier.derive_nullifier(s, 1, os.urandom(32)) != n_base  # recipient


def test_db_round_trip(tmp_path):
    db = nullifier.open_db(tmp_path / "nullifiers.db")
    nul = os.urandom(32); ah = os.urandom(32)
    assert not nullifier.seen_nullifier(db, nul)
    nullifier.record_nullifier(db, epoch=1, msg_counter=0, nullifier=nul, recipient_alias_hash=ah)
    assert nullifier.seen_nullifier(db, nul)
    # idempotent insert
    nullifier.record_nullifier(db, epoch=1, msg_counter=0, nullifier=nul, recipient_alias_hash=ah)
    assert nullifier.count_for_epoch(db, 1) == 1


def test_msg_counter_monotonic(tmp_path):
    db = nullifier.open_db(tmp_path / "n.db")
    c0 = nullifier.next_msg_counter(db, epoch=7)
    c1 = nullifier.next_msg_counter(db, epoch=7)
    c2 = nullifier.next_msg_counter(db, epoch=7)
    assert (c0, c1, c2) == (0, 1, 2)
    # different epoch, fresh counter
    assert nullifier.next_msg_counter(db, epoch=8) == 0
