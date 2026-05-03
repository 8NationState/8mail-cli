"""Wallet handling: keypair generation, import, save/load, address derivation.

v0.1 uses ed25519 via PyNaCl to approximate the Octra key format (ed25519 pubkey,
sha256 digest, base58, 'oct' prefix, 44-char pad). Octra's canonical format is
oct+b58(sha256(pk)) padded to 44 chars.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from nacl import signing


class WalletError(Exception):
    pass


B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = bytearray()
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(B58_ALPHABET[rem])
    # preserve leading-zero bytes as '1's
    for byte in b:
        if byte == 0:
            out.append(B58_ALPHABET[0])
        else:
            break
    return out[::-1].decode("ascii")


def _octra_address_from_pubkey(pubkey: bytes) -> str:
    """Octra canonical address = "oct" + base58(sha256(pubkey)).

    Empirically validated against on-chain wallets (May 2026). The length
    varies (~45-47 chars) depending on leading zeros in the sha256 digest;
    do NOT pad or truncate to a fixed width — that produces invalid
    addresses that the node rejects with "invalid address format".
    """
    digest = hashlib.sha256(pubkey).digest()
    return "oct" + _b58encode(digest)


class Wallet:
    def __init__(self, signing_key: signing.SigningKey) -> None:
        self._sk = signing_key
        self._vk = signing_key.verify_key
        self.address = _octra_address_from_pubkey(bytes(self._vk))

    # ── construction ──────────────────────────────────────────────

    @classmethod
    def generate(cls) -> "Wallet":
        return cls(signing.SigningKey.generate())

    @classmethod
    def from_private_key(cls, hex_key: str) -> "Wallet":
        hex_key = hex_key.strip().removeprefix("0x")
        try:
            raw = bytes.fromhex(hex_key)
        except ValueError as e:
            raise WalletError(str(e)) from e
        if len(raw) != 32:
            raise WalletError(f"expected 32 bytes, got {len(raw)}")
        return cls(signing.SigningKey(raw))

    # ── persistence ───────────────────────────────────────────────

    def save(self, keys_dir: Path) -> None:
        keys_dir.mkdir(parents=True, exist_ok=True)
        # v0.1: plaintext JSON. v0.2: password-encrypted.
        path = keys_dir / f"{self.address}.json"
        payload = {
            "address": self.address,
            "private_key": bytes(self._sk).hex(),
            "public_key": bytes(self._vk).hex(),
            "fhe_pubkey": None,
            "fhe_privkey": None,
            "version": 1,
        }
        path.write_text(json.dumps(payload, indent=2))
        os.chmod(path, 0o600)

    @classmethod
    def load(cls, path: Path) -> "Wallet":
        data = json.loads(path.read_text())
        return cls.from_private_key(data["private_key"])

    # ── signing ───────────────────────────────────────────────────

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message).signature

    # ── FHE placeholder ───────────────────────────────────────────

    def fhe_keygen_placeholder(self) -> None:
        """Placeholder. Real FHE keygen lands in v0.2 via Octra FHE bindings."""
        return None
