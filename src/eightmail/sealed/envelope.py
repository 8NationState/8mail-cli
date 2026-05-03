"""Sealed envelope builder: encrypt to recipient, pad to size class, assemble params.

The on-chain contract expects `send_sealed` with these typed args (spec §5.2,
enforced at contract lines 160-180):

    leaf:                 string (64 hex chars)
    path_flat:            string (path_len * 64 hex chars)
    path_dirs:            int
    path_len:             int
    nullifier:            string (64 hex chars)
    recipient_alias_hash: string (64 hex chars)
    ciphertext:           string (base64 of padded sealed box)
    msg_hash:             string (64 hex chars)
    size_class:           int  (256 | 1024 | 4096)

All 32-byte identifiers are 64-char lowercase hex strings end-to-end. The
contract's merkle fold hashes the hex text (see merkle.py for the invariant
and the matching reference implementation).

Content-layer encryption: libsodium sealed_box (XSalsa20-Poly1305) to the
recipient's Ed25519-converted-to-X25519 public key. The sender is anonymous
at the content layer — sealed_box embeds an ephemeral sender key that is
discarded after encryption.

Padding: the ciphertext is padded with a length prefix + random bytes up to
one of the fixed size classes, so all on-chain envelopes within a class look
identical in size.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from nacl.public import SealedBox
from nacl.signing import VerifyKey

from . import merkle as _merkle


SIZE_CLASSES = (256, 1024, 4096)
# sealed_box overhead = 48 bytes (32 ephemeral pubkey + 16 Poly1305 tag)
SEALED_BOX_OVERHEAD = 48
# plaintext framing: 4-byte big-endian length prefix, then plaintext, then random pad
LEN_PREFIX = 4


def pick_size_class(plaintext_len: int) -> int:
    """Smallest size class that fits plaintext + framing + sealed_box overhead."""
    needed = LEN_PREFIX + plaintext_len + SEALED_BOX_OVERHEAD
    for sc in SIZE_CLASSES:
        if needed <= sc:
            return sc
    raise ValueError(
        f"plaintext too large ({plaintext_len} bytes); max is "
        f"{SIZE_CLASSES[-1] - LEN_PREFIX - SEALED_BOX_OVERHEAD} bytes"
    )


def pad_plaintext(plaintext: bytes, size_class: int) -> bytes:
    """Frame: 4-byte big-endian length || plaintext || random pad to (size_class - overhead)."""
    if size_class not in SIZE_CLASSES:
        raise ValueError(f"invalid size class: {size_class}")
    inner_cap = size_class - SEALED_BOX_OVERHEAD
    if LEN_PREFIX + len(plaintext) > inner_cap:
        raise ValueError(
            f"plaintext ({len(plaintext)} bytes) + framing exceeds inner cap "
            f"({inner_cap} bytes) for size class {size_class}"
        )
    padded = (
        len(plaintext).to_bytes(LEN_PREFIX, "big")
        + plaintext
        + os.urandom(inner_cap - LEN_PREFIX - len(plaintext))
    )
    assert len(padded) == inner_cap
    return padded


def unpad_plaintext(padded: bytes) -> bytes:
    if len(padded) < LEN_PREFIX:
        raise ValueError("padded buffer shorter than length prefix")
    length = int.from_bytes(padded[:LEN_PREFIX], "big")
    if length + LEN_PREFIX > len(padded):
        raise ValueError(f"declared length {length} exceeds buffer")
    return padded[LEN_PREFIX:LEN_PREFIX + length]


def recipient_alias_hash_hex(recipient_verify_key: bytes, alias_salt: bytes) -> str:
    """keccak256((recipient_pubkey_hex || alias_salt_hex).encode()), as 64-char hex.

    Mirrors the leaf derivation rule (hex-text domain).
    """
    if len(recipient_verify_key) != 32:
        raise ValueError("recipient_verify_key must be 32 bytes")
    if len(alias_salt) != 32:
        raise ValueError("alias_salt must be 32 bytes")
    return _merkle.keccak256_hex(
        (recipient_verify_key.hex() + alias_salt.hex()).encode("ascii")
    )


def encrypt_to_recipient(plaintext: bytes, recipient_verify_key: bytes, size_class: int) -> bytes:
    """Pad plaintext, seal to recipient's X25519 pubkey, return raw ciphertext bytes."""
    vk = VerifyKey(recipient_verify_key)
    x25519_pub = vk.to_curve25519_public_key()
    padded = pad_plaintext(plaintext, size_class)
    box = SealedBox(x25519_pub)
    ct = box.encrypt(padded)
    if len(ct) != size_class:
        raise AssertionError(
            f"sealed_box output {len(ct)} != size_class {size_class}"
        )
    return bytes(ct)


def decrypt_with_identity(ciphertext: bytes, identity_signing_key_bytes: bytes) -> bytes:
    """Invert encrypt_to_recipient. Caller passes their 32-byte Ed25519 seed/signing key."""
    from nacl.signing import SigningKey
    sk = SigningKey(identity_signing_key_bytes)
    x25519_priv = sk.to_curve25519_private_key()
    box = SealedBox(x25519_priv)
    padded = box.decrypt(ciphertext)
    return unpad_plaintext(padded)


@dataclass
class SealedSendPayload:
    """Fully prepared call args for `mail_sealed.send_sealed`. All hashes are hex."""
    leaf_hex: str
    path_flat_hex: str
    path_dirs: int
    path_len: int
    nullifier_hex: str
    recipient_alias_hash_hex: str
    ciphertext_b64: str
    msg_hash_hex: str
    size_class: int

    def to_call_params(self) -> list:
        """Args in ABI order, ready for JSON-RPC contract_call submission."""
        return [
            self.leaf_hex,
            self.path_flat_hex,
            self.path_dirs,
            self.path_len,
            self.nullifier_hex,
            self.recipient_alias_hash_hex,
            self.ciphertext_b64,
            self.msg_hash_hex,
            self.size_class,
        ]


def build_send_payload(
    *,
    sender_leaf_hex: str,
    sender_merkle_siblings_hex: list[str],
    sender_merkle_dir_bits: int,
    nullifier_hex: str,
    recipient_verify_key: bytes,
    alias_salt: bytes,
    plaintext: bytes,
    size_class: int | None = None,
) -> SealedSendPayload:
    """Assemble all parameters for a send_sealed call.

    `sender_leaf_hex`: 64 hex chars, keccak256((sender_pubkey_hex || sender_salt_hex).encode()).
    `sender_merkle_siblings_hex`: list of 64-char hex sibling hashes, bottom-to-top.
    `sender_merkle_dir_bits`: direction bitfield matching contract convention.
    `nullifier_hex`: 64 hex chars (from nullifier.derive_nullifier_hex).
    """
    if size_class is None:
        size_class = pick_size_class(len(plaintext))
    ct = encrypt_to_recipient(plaintext, recipient_verify_key, size_class)
    ct_b64 = base64.b64encode(ct).decode("ascii")
    alias_hash_hex = recipient_alias_hash_hex(recipient_verify_key, alias_salt)
    msg_hash_hex = _merkle.keccak256_hex(plaintext)
    return SealedSendPayload(
        leaf_hex=sender_leaf_hex,
        path_flat_hex=_merkle.path_flat_hex(sender_merkle_siblings_hex),
        path_dirs=sender_merkle_dir_bits,
        path_len=len(sender_merkle_siblings_hex),
        nullifier_hex=nullifier_hex,
        recipient_alias_hash_hex=alias_hash_hex,
        ciphertext_b64=ct_b64,
        msg_hash_hex=msg_hash_hex,
        size_class=size_class,
    )


def decode_envelope_ciphertext(ct_b64: str) -> bytes:
    return base64.b64decode(ct_b64.encode("ascii"))
