"""Envelope encrypt/decrypt round-trip + size-class padding."""
import os
import pytest
from nacl.signing import SigningKey
from eightmail.sealed import envelope


def test_size_class_selection():
    assert envelope.pick_size_class(10) == 256
    assert envelope.pick_size_class(200) == 256
    assert envelope.pick_size_class(220) == 1024
    assert envelope.pick_size_class(4000) == 4096
    with pytest.raises(ValueError):
        envelope.pick_size_class(10_000)


def test_padding_round_trip():
    msg = b"hello 8mail"
    padded = envelope.pad_plaintext(msg, 256)
    assert len(padded) == 256 - envelope.SEALED_BOX_OVERHEAD
    assert envelope.unpad_plaintext(padded) == msg


def test_sealed_box_round_trip():
    # Recipient has Ed25519 identity
    sk = SigningKey.generate()
    recipient_vk = bytes(sk.verify_key)
    plaintext = b"hello world"
    size_class = envelope.pick_size_class(len(plaintext))
    ct = envelope.encrypt_to_recipient(plaintext, recipient_vk, size_class)
    assert len(ct) == size_class
    recovered = envelope.decrypt_with_identity(ct, bytes(sk))
    assert recovered == plaintext


def test_ciphertexts_unlinkable():
    """Same plaintext → different ciphertexts (sealed_box uses ephemeral keys)."""
    sk = SigningKey.generate()
    vk = bytes(sk.verify_key)
    pt = b"same message"
    c1 = envelope.encrypt_to_recipient(pt, vk, 256)
    c2 = envelope.encrypt_to_recipient(pt, vk, 256)
    assert c1 != c2
    assert envelope.decrypt_with_identity(c1, bytes(sk)) == pt
    assert envelope.decrypt_with_identity(c2, bytes(sk)) == pt


def test_recipient_alias_hash_determinism():
    vk = os.urandom(32); salt = os.urandom(32)
    assert envelope.recipient_alias_hash(vk, salt) == envelope.recipient_alias_hash(vk, salt)
    assert envelope.recipient_alias_hash(vk, os.urandom(32)) != envelope.recipient_alias_hash(vk, salt)


def test_build_send_payload():
    from eightmail.sealed import merkle, nullifier

    # build a tiny tree for the sender
    sender_vk = os.urandom(32)
    sender_salt = os.urandom(32)
    sender_leaf = merkle.leaf_for(sender_vk, sender_salt)
    tree = merkle.MerkleTree(depth=4)
    tree.append(sender_leaf)
    for _ in range(3):
        tree.append(os.urandom(32))
    siblings, dir_bits = tree.path_for(0)

    # fresh recipient
    rsk = SigningKey.generate()
    rvk = bytes(rsk.verify_key)
    recipient_salt = os.urandom(32)

    nul = nullifier.derive_nullifier(os.urandom(32), 0, os.urandom(32))
    payload = envelope.build_send_payload(
        sender_leaf=sender_leaf,
        sender_merkle_siblings=siblings,
        sender_merkle_dir_bits=dir_bits,
        nullifier=nul,
        recipient_verify_key=rvk,
        alias_salt=recipient_salt,
        plaintext=b"hi from tester",
    )
    assert payload.size_class == 256
    assert payload.path_len == 4
    assert len(payload.path_flat) == 4 * 32
    # The CLI will decode and submit this; verify it fully round-trips
    ct = envelope.decode_envelope_ciphertext(payload.ciphertext_b64)
    assert envelope.decrypt_with_identity(ct, bytes(rsk)) == b"hi from tester"
