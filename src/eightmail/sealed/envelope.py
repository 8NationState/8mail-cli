"""Sealed envelope builder: encrypt to recipient, pad to size class, assemble params.

The on-chain contract expects `send_sealed` with these typed args:
    leaf: bytes(32), path_flat: bytes(D*32), path_dirs: int, path_len: int,
    nullifier: bytes(32), recipient_alias_hash: bytes(32),
    ciphertext: string (base64 of padded sealed box),
    msg_hash: bytes(32), size_class: int (256 | 1024 | 4096)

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

from Crypto.Hash import keccak
from nacl.public import PublicKey, SealedBox
from nacl.signing import VerifyKey

from . import merkle as _merkle


SIZE_CLASSES = (256, 1024, 4096)
# sealed_box overhead = 48 bytes (32 ephemeral pubkey + 16 Poly1305 tag)
SEALED_BOX_OVERHEAD = 48
# plaintext framing: 4-byte big-endian length prefix, then plaintext, then random pad
LEN_PREFIX = 4


def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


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


def recipient_alias_hash(recipient_verify_key: bytes, alias_salt: bytes) -> bytes:
    """keccak256(recipient_pubkey || alias_salt). Mirrors leaf derivation shape."""
    if len(recipient_verify_key) != 32:
        raise ValueError("recipient_verify_key must be 32 bytes")
    if len(alias_salt) != 32:
        raise ValueError("alias_salt must be 32 bytes")
    return keccak256(recipient_verify_key + alias_salt)


def encrypt_to_recipient(plaintext: bytes, recipient_verify_key: bytes, size_class: int) -> bytes:
    """Pad plaintext, seal to recipient's X25519 pubkey, return raw ciphertext bytes."""
    # Convert Ed25519 verify key → X25519 public key for sealed_box.
    vk = VerifyKey(recipient_verify_key)
    x25519_pub = vk.to_curve25519_public_key()
    padded = pad_plaintext(plaintext, size_class)
    box = SealedBox(x25519_pub)
    ct = box.encrypt(padded)
    # sealed_box output: ephemeral_pk (32) || poly1305_tag+ciphertext
    # Length should be exactly size_class.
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
    """Fully prepared call args for `mail_sealed.send_sealed`."""
    leaf: bytes
    path_flat: bytes
    path_dirs: int
    path_len: int
    nullifier: bytes
    recipient_alias_hash: bytes
    ciphertext_b64: str
    msg_hash: bytes
    size_class: int

    def to_call_params(self) -> list:
        """Args in ABI order, ready for JSON-RPC contract_call submission."""
        return [
            self.leaf.hex(),
            self.path_flat.hex(),
            self.path_dirs,
            self.path_len,
            self.nullifier.hex(),
            self.recipient_alias_hash.hex(),
            self.ciphertext_b64,
            self.msg_hash.hex(),
            self.size_class,
        ]


def build_send_payload(
    *,
    sender_leaf: bytes,
    sender_merkle_siblings: list[bytes],
    sender_merkle_dir_bits: int,
    nullifier: bytes,
    recipient_verify_key: bytes,
    alias_salt: bytes,
    plaintext: bytes,
    size_class: int | None = None,
) -> SealedSendPayload:
    """Assemble all parameters for a send_sealed call.

    `sender_leaf`: 32 bytes, keccak256(sender_pubkey || sender_salt).
    `sender_merkle_siblings`: list of 32-byte sibling hashes, bottom-to-top.
    `sender_merkle_dir_bits`: direction bitfield matching contract convention.
    `nullifier`: 32 bytes (from nullifier.derive_nullifier).
    """
    if size_class is None:
        size_class = pick_size_class(len(plaintext))
    ct = encrypt_to_recipient(plaintext, recipient_verify_key, size_class)
    ct_b64 = base64.b64encode(ct).decode("ascii")
    alias_hash = recipient_alias_hash(recipient_verify_key, alias_salt)
    msg_hash = keccak256(plaintext)
    return SealedSendPayload(
        leaf=sender_leaf,
        path_flat=_merkle.path_flat(sender_merkle_siblings),
        path_dirs=sender_merkle_dir_bits,
        path_len=len(sender_merkle_siblings),
        nullifier=nullifier,
        recipient_alias_hash=alias_hash,
        ciphertext_b64=ct_b64,
        msg_hash=msg_hash,
        size_class=size_class,
    )


def decode_envelope_ciphertext(ct_b64: str) -> bytes:
    return base64.b64decode(ct_b64.encode("ascii"))
