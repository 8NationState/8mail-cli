"""Minimal Octra JSON-RPC client.

Stub for v0.1 — wire to live endpoints in v0.2 once the Octra JSON-RPC schema
is pinned down. Exposes: get_balance, call_view, broadcast_tx.
"""

from __future__ import annotations

from typing import Any

import requests


class RPCError(Exception):
    pass


class OctraRPC:
    def __init__(self, url: str, timeout: float = 15.0) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._id = 0

    def _call(self, method: str, params: list[Any]) -> Any:
        self._id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._id,
            "method": method,
            "params": params,
        }
        try:
            r = requests.post(self.url, json=payload, timeout=self.timeout)
            r.raise_for_status()
        except requests.RequestException as e:
            raise RPCError(f"{method}: {e}") from e

        data = r.json()
        if "error" in data:
            raise RPCError(f"{method}: {data['error']}")
        return data.get("result")

    # ── high-level helpers ────────────────────────────────────────

    def get_balance(self, address: str) -> int:
        """Return balance in OU (1 OCT = 1_000_000 OU)."""
        try:
            return int(self._call("octra_getBalance", [address]) or 0)
        except RPCError:
            return 0  # v0.1 soft-fail

    def call_view(self, contract: str, method: str, args: list[Any]) -> Any:
        """Call a read-only (view) method on a contract."""
        try:
            return self._call("octra_callView", [contract, method, args])
        except RPCError:
            return None  # v0.1 soft-fail

    def broadcast_tx(self, signed_tx_hex: str) -> str:
        """Broadcast a pre-signed transaction. Returns tx hash."""
        result = self._call("octra_broadcastTx", [signed_tx_hex])
        return str(result)
