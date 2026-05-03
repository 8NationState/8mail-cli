"""Stealth burner and HKDF rotation determinism."""
import os
from eightmail.sealed import rotation, stealth


def test_sender_secret_determinism():
    master = os.urandom(32)
    s1 = rotation.derive_sender_secret(master, 100)
    s2 = rotation.derive_sender_secret(master, 100)
    assert s1 == s2
    assert len(s1) == 32
    assert rotation.derive_sender_secret(master, 101) != s1


def test_rotate_if_needed(tmp_path):
    master = os.urandom(32)
    state = tmp_path / "rotation_state.json"
    e1, sec1, rotated1 = rotation.rotate_if_needed(state, current_epoch=5, master_secret=master)
    assert rotated1 is True  # first call always rotates
    e2, sec2, rotated2 = rotation.rotate_if_needed(state, current_epoch=5, master_secret=master)
    assert rotated2 is False
    assert sec1 == sec2
    _, sec3, rotated3 = rotation.rotate_if_needed(state, current_epoch=6, master_secret=master)
    assert rotated3 is True
    assert sec3 != sec1


def test_burner_determinism():
    master = os.urandom(32)
    nul = os.urandom(32)
    b1 = stealth.derive_burner(master, nul)
    b2 = stealth.derive_burner(master, nul)
    assert b1.seed == b2.seed
    assert b1.address == b2.address
    assert b1.address.startswith("oct")
    assert 44 <= len(b1.address) <= 50


def test_burner_per_message_unlinkability():
    """Different nullifiers → different burners."""
    master = os.urandom(32)
    addrs = {stealth.derive_burner(master, os.urandom(32)).address for _ in range(5)}
    assert len(addrs) == 5


def test_burner_signs():
    master = os.urandom(32)
    nul = os.urandom(32)
    b = stealth.derive_burner(master, nul)
    sig = b.sign(b"hello")
    from nacl.signing import VerifyKey
    VerifyKey(b.verify_key_bytes).verify(b"hello", sig)
