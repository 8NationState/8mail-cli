"""Implementation of each `8mail sealed *` subcommand.

Kept separate from the click group so command logic is import-safe and testable
with `click.testing.CliRunner` or directly.

These functions all return plain dicts suitable for JSON output; they never
return click exit codes directly. They raise SealedCLIError subclasses to
signal exit codes.

Spec anchors used throughout:
    §5 — transaction byte layout + wire encoding for `send_sealed`
    §7 — module map (merkle / nullifier / rotation / envelope / registry / tor / stealth)
    §8 — rotation + stealth + recovery rules
    §9 — CLI surface and exit codes
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..config import Config
from ..rpc import OctraRPC, RPCError
from ..sealed import envelope, identity, merkle, nullifier, registry_client, rotation
from ..sealed import tor as tor_mod
from ._exit import (
    AntiCompelError,
    CryptoError,
    NetworkError,
    UserError,
    log_event,
)


def _home() -> Path:
    return Path.home() / ".8mail"


def _mirror_dir() -> Path:
    d = _home() / "mirror"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _nullifier_db_path() -> Path:
    d = _home()
    d.mkdir(parents=True, exist_ok=True)
    return d / "nullifiers.db"


def _rotation_state_path() -> Path:
    d = _home()
    d.mkdir(parents=True, exist_ok=True)
    return d / "state.json"


def _require_hex(value: str, name: str) -> bytes:
    try:
        return bytes.fromhex(value.removeprefix("0x"))
    except ValueError as exc:
        raise UserError(f"{name} is not valid hex: {exc}") from exc


# ─────────────────────────────────────────────────────────────────────────
# §9.2 register
# ─────────────────────────────────────────────────────────────────────────


def do_register(
    *, cfg: Config, pubkey_hex: str, salt_hex: str, out_path: Path | None
) -> dict[str, Any]:
    pubkey = _require_hex(pubkey_hex, "pubkey")
    salt = _require_hex(salt_hex, "salt")
    try:
        leaf = merkle.leaf_for(pubkey, salt)
    except Exception as exc:
        raise CryptoError(f"leaf derivation failed: {exc}") from exc

    package = {
        "schema": "8mail/sealed-registration/v1",
        "contract": cfg.sealed.address,
        "pubkey": pubkey.hex(),
        "salt": salt.hex(),
        "leaf": leaf.hex(),
        "submitted_at": None,
        "note": "Hand to registry owner for insertion via owner-gated RPC call.",
    }

    target = out_path or (_home() / "registration_package.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(package, indent=2))

    log_event(
        "register.built",
        leaf=leaf.hex(),
        pubkey=pubkey.hex(),
        package=str(target),
    )
    return {"leaf": leaf.hex(), "package_path": str(target)}


# ─────────────────────────────────────────────────────────────────────────
# §9.3 sync-registry
# ─────────────────────────────────────────────────────────────────────────


def do_sync_registry(*, cfg: Config, rpc: OctraRPC) -> dict[str, Any]:
    def call_view(method: str, params: list) -> Any:
        try:
            return rpc.call_view(cfg.sealed.address, method, params)
        except RPCError as exc:
            raise NetworkError(f"view `{method}`: {exc}") from exc

    try:
        snapshot = registry_client.sync_registry(
            rpc_call_view=call_view,
            mirror_dir=_mirror_dir(),
            depth=cfg.sealed.tree_depth,
        )
    except registry_client.DriftDetectedError as exc:
        raise CryptoError(f"root mismatch: {exc}") from exc
    except NetworkError:
        raise
    except Exception as exc:
        raise NetworkError(f"registry sync failed: {exc}") from exc

    local_root = merkle.load_mirror(_mirror_dir()).root().hex()

    log_event(
        "registry.sync",
        onchain_root=snapshot.root.hex(),
        local_root=local_root,
        member_count=snapshot.member_count,
    )
    return {
        "onchain_root": snapshot.root.hex(),
        "local_root": local_root,
        "member_count": snapshot.member_count,
        "mirror_dir": str(_mirror_dir()),
    }


# ─────────────────────────────────────────────────────────────────────────
# §9.4 send
# ─────────────────────────────────────────────────────────────────────────


def _resolve_alias_hash(
    cfg: Config, rpc: OctraRPC, to_alias: str
) -> tuple[bytes, bytes | None]:
    """Resolve `to_alias` to (alias_hash, recipient_verify_key_or_None).

    Accepts either a 32-byte hex alias hash directly or looks it up via the
    registry contract. Recipient verify key is required for encryption; if
    the contract does not expose it, the user must provide alias-hash-hex that
    was derived from a verify key they hold out-of-band.
    """

    raw = to_alias.removeprefix("0x")
    if len(raw) == 64:
        try:
            return bytes.fromhex(raw), None
        except ValueError:
            pass

    try:
        resolved = rpc.call_view(cfg.sealed.address, "resolve_alias", [to_alias])
    except RPCError as exc:
        raise NetworkError(f"alias resolve: {exc}") from exc
    if not resolved:
        raise UserError(
            f"cannot resolve alias {to_alias!r}; "
            "pass a 32-byte alias_hash hex directly if registry has no lookup"
        )
    try:
        if isinstance(resolved, str):
            return bytes.fromhex(resolved.removeprefix("0x")), None
        if isinstance(resolved, (bytes, bytearray)):
            return bytes(resolved), None
    except ValueError as exc:
        raise CryptoError(f"malformed alias_hash from contract: {exc}") from exc
    raise UserError("unrecognized alias resolution result")


def do_send(
    *,
    cfg: Config,
    rpc: OctraRPC,
    to_alias: str,
    message: str,
    size_class: int | None,
    allow_clearnet: bool,
) -> dict[str, Any]:
    # ── Tor reachability (§2.5.3 / §9.4 exit 5 path) ───────────────────
    tor_status = "skipped"
    if allow_clearnet:
        tor_status = "clearnet (debug)"
    else:
        try:
            tor_mod.require_tor(*_parse_socks(cfg.sealed.tor_socks))
            tor_status = "reachable"
        except tor_mod.TorUnavailableError as exc:
            raise AntiCompelError(
                f"Tor required for sealed-send on mainnet: {exc}. "
                "If you know what you are doing, pass --allow-clearnet (non-mainnet only)."
            ) from exc

    # ── identity + alias_hash ───────────────────────────────────────────
    try:
        me = identity.load_identity(_home())
    except FileNotFoundError as exc:
        raise UserError(
            "no sealed identity; run `8mail init` to generate one"
        ) from exc

    alias_hash, recipient_vk = _resolve_alias_hash(cfg, rpc, to_alias)
    if recipient_vk is None:
        # We can only seal-encrypt when we hold the recipient's verify key.
        raise UserError(
            "recipient verify key not exposed by registry; "
            "provide recipient key material out-of-band for Phase 2 Beta"
        )

    # ── epoch + rotation ───────────────────────────────────────────────
    try:
        current_epoch = rpc.current_epoch()
    except RPCError as exc:
        raise NetworkError(f"current_epoch: {exc}") from exc

    rotation_state_epoch, sender_secret_epoch, rotated = rotation.rotate_if_needed(
        state_path=_rotation_state_path(),
        current_epoch=current_epoch,
        master_secret=me.master_secret,
    )

    # ── counter + nullifier ────────────────────────────────────────────
    conn = nullifier.open_db(_nullifier_db_path())
    try:
        msg_counter = nullifier.next_msg_counter(conn, current_epoch)
        null = nullifier.derive_nullifier(sender_secret_epoch, msg_counter, alias_hash)
        if nullifier.seen_nullifier(conn, null):
            raise CryptoError("nullifier already used; aborting to prevent replay")

        # ── Merkle path for sender leaf ────────────────────────────────
        tree = merkle.load_mirror(_mirror_dir())
        sender_leaf = me.leaf()
        try:
            slot = _find_leaf_slot(tree, sender_leaf)
        except LookupError as exc:
            raise UserError(
                "sender leaf not found in local mirror; "
                "run `8mail sealed sync-registry` and confirm you are registered"
            ) from exc
        siblings, dir_bits = tree.path_for(slot)

        # ── envelope build ─────────────────────────────────────────────
        try:
            payload = envelope.build_send_payload(
                sender_leaf=sender_leaf,
                sender_merkle_siblings=siblings,
                sender_merkle_dir_bits=dir_bits,
                nullifier=null,
                recipient_verify_key=recipient_vk,
                alias_salt=me.alias_salt,
                plaintext=message.encode("utf-8"),
                size_class=size_class,
            )
        except Exception as exc:
            raise CryptoError(f"envelope build failed: {exc}") from exc

        # ── submit sealed tx ──────────────────────────────────────────
        try:
            txid = rpc.contract_call(
                cfg.sealed.address,
                "send_sealed",
                payload.to_call_params(),
            )
        except RPCError as exc:
            raise NetworkError(f"send_sealed submission failed: {exc}") from exc

        # Persist nullifier only on successful submit.
        nullifier.record_nullifier(
            conn,
            epoch=current_epoch,
            msg_counter=msg_counter,
            nullifier=null,
            recipient_alias_hash=alias_hash,
            tx_hash=str(txid),
        )
    finally:
        conn.close()

    inclusion = "pending"
    result = {
        "epoch": current_epoch,
        "alias_hash": alias_hash.hex(),
        "msg_counter": msg_counter,
        "nullifier": null.hex(),
        "size_class": payload.size_class,
        "tor_status": tor_status,
        "txid": str(txid),
        "inclusion": inclusion,
        "rotated": rotated,
    }

    log_event(
        "sealed.send",
        epoch=current_epoch,
        msg_counter=msg_counter,
        alias_hash=alias_hash.hex(),
        nullifier=null.hex(),
        tor=tor_status,
        txid=str(txid),
        inclusion=inclusion,
    )
    return result


def _find_leaf_slot(tree: merkle.MerkleTree, leaf: bytes) -> int:
    size = tree.size()
    for slot in range(size):
        if tree.leaf_at(slot) == leaf:
            return slot
    raise LookupError("leaf not in mirror")


def _parse_socks(value: str) -> tuple[str, int]:
    # accepts "socks5h://127.0.0.1:9050" or "127.0.0.1:9050"
    v = value
    for prefix in ("socks5h://", "socks5://", "socks://"):
        if v.startswith(prefix):
            v = v[len(prefix):]
            break
    if ":" in v:
        host, _, port = v.rpartition(":")
        return host, int(port)
    return "127.0.0.1", 9050


# ─────────────────────────────────────────────────────────────────────────
# §9.5 recv
# ─────────────────────────────────────────────────────────────────────────


def do_recv(
    *, cfg: Config, rpc: OctraRPC, since_epoch: int, limit: int
) -> dict[str, Any]:
    try:
        me = identity.load_identity(_home())
    except FileNotFoundError as exc:
        raise UserError("no sealed identity; run `8mail init`") from exc

    try:
        envelopes = rpc.call_view(
            cfg.sealed.address,
            "envelopes_since",
            [str(since_epoch), str(limit)],
        )
    except RPCError as exc:
        raise NetworkError(f"envelopes_since: {exc}") from exc

    if envelopes is None:
        envelopes = []
    if not isinstance(envelopes, list):
        raise NetworkError(f"unexpected envelopes shape: {type(envelopes).__name__}")

    my_alias_hash = me.alias_hash()
    out: list[dict[str, Any]] = []
    scanned = 0
    for env in envelopes:
        scanned += 1
        try:
            alias_hash_hex = env["recipient_alias_hash"]
            if bytes.fromhex(alias_hash_hex) != my_alias_hash:
                continue
            ct = envelope.decode_envelope_ciphertext(env["ciphertext"])
            plaintext = envelope.decrypt_with_identity(
                ct, bytes(me.signing_key)
            )
            out.append(
                {
                    "epoch": int(env.get("epoch", 0)),
                    "txid": env.get("txid"),
                    "plaintext": plaintext.decode("utf-8", errors="replace"),
                }
            )
        except Exception as exc:  # noqa: BLE001
            log_event("recv.skip", reason=str(exc))
            continue
        if len(out) >= limit:
            break

    log_event("recv.done", scanned=scanned, delivered=len(out))
    return {"scanned": scanned, "messages": out}


# ─────────────────────────────────────────────────────────────────────────
# §9.6 rotate
# ─────────────────────────────────────────────────────────────────────────


def do_rotate(*, cfg: Config, rpc: OctraRPC) -> dict[str, Any]:
    try:
        me = identity.load_identity(_home())
    except FileNotFoundError as exc:
        raise UserError("no sealed identity; run `8mail init`") from exc
    try:
        current_epoch = rpc.current_epoch()
    except RPCError as exc:
        raise NetworkError(f"current_epoch: {exc}") from exc

    state = rotation.load_rotation_state(_rotation_state_path())
    before = int(state.get("epoch", -1))
    # Force rotation: pretend we've seen a stale epoch so rotate_if_needed rolls.
    rotation.persist_rotation_state(
        _rotation_state_path(),
        epoch=current_epoch - 1,
        last_msg_counter=0,
    )
    new_epoch, _secret, rotated = rotation.rotate_if_needed(
        state_path=_rotation_state_path(),
        current_epoch=current_epoch,
        master_secret=me.master_secret,
    )

    log_event("rotate.done", epoch_before=before, epoch_after=new_epoch, rotated=rotated)
    return {
        "epoch_before": before,
        "epoch_after": new_epoch,
        "counter_reset": rotated,
    }


# ─────────────────────────────────────────────────────────────────────────
# §9.7 status
# ─────────────────────────────────────────────────────────────────────────


def do_status(*, cfg: Config, rpc: OctraRPC) -> dict[str, Any]:
    out: dict[str, Any] = {}

    try:
        out["current_epoch"] = rpc.current_epoch()
    except RPCError as exc:
        out["current_epoch"] = f"error: {exc}"

    try:
        state = rotation.load_rotation_state(_rotation_state_path())
        out["last_rotation_epoch"] = state.get("epoch", "never")
        out["last_msg_counter"] = state.get("last_msg_counter", 0)
    except Exception as exc:  # noqa: BLE001
        out["last_rotation_epoch"] = f"error: {exc}"

    try:
        tree = merkle.load_mirror(_mirror_dir())
        out["local_merkle_root"] = tree.root().hex()
        out["local_member_count"] = tree.size()
    except Exception:
        out["local_merkle_root"] = "uninitialized"
        out["local_member_count"] = 0

    try:
        root = rpc.call_view(cfg.sealed.address, "registry_root", [])
        if isinstance(root, str):
            out["onchain_merkle_root"] = root.removeprefix("0x")
        elif isinstance(root, (bytes, bytearray)):
            out["onchain_merkle_root"] = bytes(root).hex()
        else:
            out["onchain_merkle_root"] = str(root)
    except RPCError as exc:
        out["onchain_merkle_root"] = f"error: {exc}"

    try:
        conn = nullifier.open_db(_nullifier_db_path())
        out["nullifier_count_current_epoch"] = nullifier.count_for_epoch(
            conn, int(out.get("current_epoch") or 0)
        )
        conn.close()
    except Exception as exc:  # noqa: BLE001
        out["nullifier_count_current_epoch"] = f"error: {exc}"

    host, port = _parse_socks(cfg.sealed.tor_socks)
    out["tor_reachable"] = tor_mod.tor_reachable(host, port)

    log_event("status.ok", **{k: v for k, v in out.items() if not isinstance(v, bytes)})
    return out


# ─────────────────────────────────────────────────────────────────────────
# §9.8 doctor
# ─────────────────────────────────────────────────────────────────────────


def do_doctor(*, cfg: Config, rpc: OctraRPC) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    worst = 0

    def add(name: str, ok: bool, detail: str, code: int = 0) -> None:
        nonlocal worst
        checks.append({"name": name, "ok": ok, "detail": detail, "code": code})
        if not ok and code > worst:
            worst = code

    # 1. config parseable
    add("config", cfg is not None, "loaded" if cfg else "missing", 0 if cfg else 2)

    # 2. keyring
    try:
        me = identity.load_identity(_home())
        add("keyring", True, f"loaded ({me.alias_hash().hex()[:12]}…)")
    except Exception as exc:  # noqa: BLE001
        add("keyring", False, f"{exc}", 2)

    # 3. RPC reachability
    try:
        rpc.node_status()
        add("rpc", True, "reachable")
    except Exception as exc:  # noqa: BLE001
        add("rpc", False, f"{exc}", 3)

    # 4. Merkle root parity
    try:
        local_tree = merkle.load_mirror(_mirror_dir())
        local_root = local_tree.root().hex()
        onchain = rpc.call_view(cfg.sealed.address, "registry_root", [])
        if isinstance(onchain, (bytes, bytearray)):
            onchain_hex = bytes(onchain).hex()
        else:
            onchain_hex = str(onchain).removeprefix("0x")
        if local_root == onchain_hex:
            add("merkle", True, f"root match {local_root[:12]}…")
        else:
            add(
                "merkle",
                False,
                f"drift local={local_root[:12]}… onchain={onchain_hex[:12]}…",
                4,
            )
    except Exception as exc:  # noqa: BLE001
        add("merkle", False, f"{exc}", 3)

    # 5. nullifier DB
    try:
        conn = nullifier.open_db(_nullifier_db_path())
        conn.close()
        add("nullifier_db", True, "openable")
    except Exception as exc:  # noqa: BLE001
        add("nullifier_db", False, f"{exc}", 4)

    # 6. Tor
    host, port = _parse_socks(cfg.sealed.tor_socks)
    tor_ok = tor_mod.tor_reachable(host, port)
    add(
        "tor",
        tor_ok,
        f"socks5h://{host}:{port}" + ("" if tor_ok else " unreachable"),
        0 if tor_ok else 5,
    )

    return {"checks": checks, "worst_code": worst}
