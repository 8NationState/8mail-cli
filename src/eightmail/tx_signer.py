"""Local Octra transaction signing via the CLI's wallet private key.

This avoids dependence on the external signer oracle (`/tmp/octra_signer.sock`)
for CLI users who hold their own keys. Signs and broadcasts via RPC.

Wire format mirrors webcli / octra_signer.py::canonical_tx_json:
  fields in order: from, to_, amount, nonce, ou, timestamp, op_type,
                   encrypted_data, message
  signature: ed25519 over canonical JSON (no whitespace, ensure_ascii)
  public_key: base64 of raw 32-byte verify key
  signature:  base64 of 64-byte ed25519 signature
"""
from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any

from .rpc import OctraRPC
from .wallet import Wallet


_CANONICAL_KEYS = [
    "from", "to_", "amount", "nonce", "ou", "timestamp",
    "op_type", "encrypted_data", "message",
]


def canonical_tx_json(tx: dict) -> str:
    ordered = {k: tx[k] for k in _CANONICAL_KEYS if k in tx and tx[k] is not None}
    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=True)


@dataclass
class SignedTx:
    tx: dict
    tx_hash: str


class OctraTxSigner:
    """Build, sign, and submit Octra txs using a local Wallet keypair."""

    def __init__(self, wallet: Wallet, rpc: OctraRPC) -> None:
        self.wallet = wallet
        self.rpc = rpc

    def next_nonce(self) -> int:
        """Fetch pending_nonce from chain."""
        r = self.rpc._call("octra_account", [self.wallet.address])
        if not isinstance(r, dict):
            raise RuntimeError(f"octra_account returned non-dict: {r!r}")
        return int(r.get("pending_nonce", r.get("nonce", 0)))

    def build_call_tx(
        self,
        *,
        contract_addr: str,
        method: str,
        args: list[Any],
        nonce: int | None = None,
        ou: str = "10000",
        amount: str = "0",
    ) -> dict:
        """Build a state-changing contract call tx envelope."""
        if nonce is None:
            nonce = self.next_nonce() + 1
        return {
            "from": self.wallet.address,
            "to_": contract_addr,
            "amount": amount,
            "nonce": nonce,
            "ou": ou,
            "timestamp": time.time(),
            "op_type": "call",
            "encrypted_data": method,
            "message": json.dumps(args),
        }

    def sign(self, tx: dict) -> dict:
        """Return signed tx (input tx + signature + public_key b64)."""
        canonical = canonical_tx_json(tx)
        sig = self.wallet.sign(canonical.encode("utf-8"))
        pk = bytes(self.wallet._vk)
        signed = dict(tx)
        signed["signature"] = base64.b64encode(sig).decode("ascii")
        signed["public_key"] = base64.b64encode(pk).decode("ascii")
        return signed

    def sign_and_submit(self, tx: dict) -> str:
        """Sign tx, submit via octra_submit, return tx_hash."""
        signed = self.sign(tx)
        return self.rpc.submit_tx(signed)

    def call(
        self,
        *,
        contract_addr: str,
        method: str,
        args: list[Any],
        nonce: int | None = None,
        ou: str = "10000",
        amount: str = "0",
    ) -> str:
        """One-shot: build + sign + submit a contract call. Returns tx_hash."""
        tx = self.build_call_tx(
            contract_addr=contract_addr,
            method=method,
            args=args,
            nonce=nonce,
            ou=ou,
            amount=amount,
        )
        return self.sign_and_submit(tx)
