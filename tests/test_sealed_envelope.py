"""Envelope encrypt/decrypt round-trip + size-class padding (hex-native API)."""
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
    sk = SigningKey.generate()
    recipient_vk = bytes(sk.verify_key)
    plaintext = b"hello world"
    size_class = envelope.pick_size_class(len(plaintext))
    ct = envelope.encrypt_to_recipient(plaintext, recipient_vk, size_class)
    assert len(ct) == size_class
    assert envelope.decrypt_with_identity(ct, bytes(sk)) == plaintext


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
    h1 = envelope.recipient_alias_hash_hex(vk, salt)
    h2 = envelope.recipient_alias_hash_hex(vk, salt)
    assert h1 == h2 and len(h1) == 64
    assert envelope.recipient_alias_hash_hex(vk, os.urandom(32)) != h1


def test_build_send_payload():
    from eightmail.sealed import merkle, nullifier

    sender_vk = os.urandom(32)
    sender_salt = os.urandom(32)
    sender_leaf_hex = merkle.leaf_for_bytes(sender_vk, sender_salt)
    tree = merkle.MerkleTree(depth=4)
    tree.append(sender_leaf_hex)
    for _ in range(3):
        tree.append(os.urandom(32).hex())
    siblings_hex, dir_bits = tree.path_for(0)

    rsk = SigningKey.generate()
    rvk = bytes(rsk.verify_key)
    recipient_salt = os.urandom(32)

    alias_hash_hex = envelope.recipient_alias_hash_hex(rvk, recipient_salt)
    null_hex = nullifier.derive_nullifier_hex(os.urandom(32), 0, alias_hash_hex)

    payload = envelope.build_send_payload(
        sender_leaf_hex=sender_leaf_hex,
        sender_merkle_siblings_hex=siblings_hex,
        sender_merkle_dir_bits=dir_bits,
        nullifier_hex=null_hex,
        recipient_verify_key=rvk,
        alias_salt=recipient_salt,
        plaintext=b"hi from tester",
    )
    assert payload.size_class == 256
    assert payload.path_len == 4
    assert len(payload.path_flat_hex) == 4 * 64

    params = payload.to_call_params()
    # leaf, path_flat, dirs, len, nullifier, alias, ct, msg_hash, size_class
    assert len(params) == 9
    assert all(isinstance(p, (str, int)) for p in params)
    assert len(params[0]) == 64          # leaf hex
    assert len(params[1]) == 4 * 64      # path_flat hex
    assert len(params[4]) == 64          # nullifier hex
    assert len(params[5]) == 64          # alias hash hex
    assert len(params[7]) == 64          # msg hash hex

    # Proof must verify against the local root.
    from eightmail.sealed import merkle as mk
    assert mk.verify_path_hex(
        sender_leaf_hex, siblings_hex, dir_bits, tree.root()
    )

    # E2E decryption round-trip
    ct = envelope.decode_envelope_ciphertext(payload.ciphertext_b64)
    assert envelope.decrypt_with_identity(ct, bytes(rsk)) == b"hi from tester"
