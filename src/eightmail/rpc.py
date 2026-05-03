"""Octra JSON-RPC client with Tor-routed session support and contract helpers.

Uses the VERIFIED Octra RPC method names:
    - octra_balance (NOT octra_getBalance)
    - contract_call (NOT octra_callView)
    - octra_submit (NOT octra_broadcastTx)
    - octra_contractAbi, octra_contractStorage, octra_compileAml,
      octra_computeContractAddress, node_status, octra_account
"""

from __future__ import annotations

import json
import time
from typing import Any

import requests


DEFAULT_RPC_URL = "http://46.101.86.250:8080/rpc"
FALLBACK_RPC_URL = "http://178.62.60.204:8090/rpc"


class RPCError(Exception):
    def __init__(self, method: str, message: str, code: int | None = None) -> None:
        super().__init__(f"{method}: {message} (code={code})")
        self.method = method
        self.message = message
        self.code = code


class OctraRPC:
    """Thin Octra JSON-RPC client.

    Accepts an optional `session` (e.g. from `eightmail.sealed.tor.tor_session()`)
    for Tor routing + per-circuit isolation. If `session` is None, uses a plain
    requests.Session() with no proxy.
    """

    def __init__(
        self,
        url: str = DEFAULT_RPC_URL,
        session: requests.Session | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        if session is None:
            session = requests.Session()
            # Opt out of ambient proxy env vars (ALL_PROXY / HTTPS_PROXY).
            # macOS with Tailscale / VPN often injects ALL_PROXY which causes
            # the Octra RPC to 405; see octra-deploy-lessons §4b.
            session.trust_env = False
            session.proxies = {}
        self.session = session
        self._id = 0

    # ── core JSON-RPC ────────────────────────────────────────────────

    def _call(self, method: str, params: list[Any]) -> Any:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        try:
            r = self.session.post(self.url, json=payload, timeout=self.timeout)
            r.raise_for_status()
        except requests.RequestException as e:
            raise RPCError(method, str(e)) from e
        data = r.json()
        if "error" in data:
            err = data["error"]
            raise RPCError(method, err.get("message", str(err)), err.get("code"))
        return data.get("result")

    # ── account / balance ─────────────────────────────────────────────

    def balance(self, address: str) -> int:
        """Balance in OU (1 OCT = 1,000,000 OU). Returns 0 for unknown accounts."""
        try:
            result = self._call("octra_balance", [address])
        except RPCError as e:
            if e.code == 100 and "sender not found" in e.message:
                return 0
            raise
        if isinstance(result, dict):
            return int(result.get("balance", 0))
        return int(result or 0)

    def account(self, address: str) -> dict:
        return self._call("octra_account", [address]) or {}

    # ── contracts ────────────────────────────────────────────────────

    def compile_aml(self, source: str) -> dict:
        return self._call("octra_compileAml", [source])

    def compute_contract_address(self, bytecode_b64: str, deployer: str, nonce: int) -> str:
        r = self._call("octra_computeContractAddress", [bytecode_b64, deployer, nonce])
        return r["address"] if isinstance(r, dict) else str(r)

    def contract_abi(self, address: str) -> dict:
        r = self._call("octra_contractAbi", [address])
        if isinstance(r, dict) and "abi" in r:
            abi_field = r["abi"]
            if isinstance(abi_field, str):
                return json.loads(abi_field)
            return abi_field
        if isinstance(r, str):
            return json.loads(r)
        return r or {}

    def contract_storage(self, address: str, key: str) -> Any:
        return self._call("octra_contractStorage", [address, key])

    def contract_call(self, address: str, method: str, args: list[Any]) -> Any:
        """Read-only view call (free). Returns raw RPC result (may be string/int/list)."""
        r = self._call("contract_call", [address, method, args])
        if isinstance(r, dict) and "result" in r:
            return r["result"]
        return r

    def call_view(self, address: str, method: str, args: list[Any]) -> Any:
        """Alias: Phase 2 registry_client uses `rpc_call_view` callable."""
        return self.contract_call(address, method, args)

    # ── transaction submission ───────────────────────────────────────

    def submit_tx(self, tx: dict) -> str:
        """Submit a signed transaction. Returns the tx hash."""
        r = self._call("octra_submit", [tx])
        if isinstance(r, dict):
            return r.get("hash") or r.get("tx_hash") or json.dumps(r)
        return str(r)

    # ── network status ───────────────────────────────────────────────

    def node_status(self) -> dict:
        return self._call("node_status", []) or {}

    def current_epoch(self) -> int:
        """Extract current epoch from node_status. Returns 0 if unavailable."""
        s = self.node_status()
        for key in ("epoch", "current_epoch", "height", "block_height"):
            if key in s:
                try:
                    return int(s[key])
                except (TypeError, ValueError):
                    pass
        return 0
