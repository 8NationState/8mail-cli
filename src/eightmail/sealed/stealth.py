"""Stealth burner wallet derivation.

Each message is submitted from a fresh, single-use Octra wallet derived
deterministically from the sender's master secret + a per-message nonce.
This breaks L2 (chain-layer) sender-to-recipient correlation in a way
that's recomputable by the sender but unlinkable to anyone else.

Derivation:
    burner_seed_k = HKDF(master_secret, info=b"8mail-burner-v1" || nullifier)

`nullifier` is used as the per-message nonce so the same message can always
be resubmitted (idempotency) and we don't need a separate counter.
"""

from __future__ import annotations

from dataclasses import dataclass

from nacl import signing

from . import rotation as _rotation


INFO_LABEL = b"8mail-burner-v1"


@dataclass
class BurnerWallet:
    seed: bytes           # 32-byte Ed25519 seed
    signing_key: signing.SigningKey
    verify_key_bytes: bytes
    address: str          # oct-address derived from verify_key

    def sign(self, message: bytes) -> bytes:
        return self.signing_key.sign(message).signature


def derive_burner(master_secret: bytes, nullifier: bytes) -> BurnerWallet:
    """Deterministic burner for (master_secret, nullifier).

    The burner's seed is HKDF(master_secret, info=INFO_LABEL || nullifier).
    Its address is derived via the canonical Octra address convention:
    oct + base58(sha256(pubkey)), variable length ~45-48 chars (matches wallet.py).
    """
    if len(master_secret) != 32:
        raise ValueError("master_secret must be 32 bytes")
    if len(nullifier) != 32:
        raise ValueError("nullifier must be 32 bytes")

    # Import lazily to avoid circular imports during package init.
    from ..wallet import _octra_address_from_pubkey

    prk = _rotation._hkdf_extract(b"", master_secret)
    seed = _rotation._hkdf_expand(prk, INFO_LABEL + nullifier, 32)
    sk = signing.SigningKey(seed)
    vk_bytes = bytes(sk.verify_key)
    return BurnerWallet(
        seed=seed,
        signing_key=sk,
        verify_key_bytes=vk_bytes,
        address=_octra_address_from_pubkey(vk_bytes),
    )
