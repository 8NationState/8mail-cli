"""Implementation of each `8mail sealed *` subcommand.

Kept separate from the click group so command logic is import-safe and testable
with `click.testing.CliRunner` or directly.

These functions all return plain dicts suitable for JSON output; they never
return click exit codes directly. They raise SealedCLIError subclasses to
signal exit codes.

Wire-format invariant: all 32-byte identifiers (leaves, roots, nullifiers,
alias hashes, msg hashes) flow as 64-char lowercase hex strings end-to-end.
The contract's merkle fold hashes the hex text (not bytes). See
`sealed/merkle.py` for the reference rule.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..config import Config
from ..rpc import OctraRPC, RPCError
from ..sealed import envelope, identity, merkle, nullifier, registry_client, rotation
from ..sealed import tor as tor_mod
from ..tx_signer import OctraTxSigner
from ..wallet import Wallet
from ._exit import (
    AntiCompelError,
    CryptoError,
    NetworkError,
    UserError,
    log_event,
)


def _home() -> Path:
    from ..config import default_config_path

    return default_config_path().parent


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


def _require_hex64(value: str, name: str) -> str:
    v = value.removeprefix("0x").lower()
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise UserError(f"{name} must be 64-char hex (32 bytes), got {value!r}")
    return v


def _require_hex_bytes(value: str, name: str) -> bytes:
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
    pubkey = _require_hex_bytes(pubkey_hex, "pubkey")
    salt = _require_hex_bytes(salt_hex, "salt")
    if len(pubkey) != 32:
        raise UserError(f"pubkey must be 32 bytes, got {len(pubkey)}")
    if len(salt) != 32:
        raise UserError(f"salt must be 32 bytes, got {len(salt)}")
    try:
        leaf_hex = merkle.leaf_for_bytes(pubkey, salt)
    except Exception as exc:
        raise CryptoError(f"leaf derivation failed: {exc}") from exc

    package = {
        "schema": "8mail/sealed-registration/v1",
        "contract": cfg.sealed.address,
        "pubkey": pubkey.hex(),
        "salt": salt.hex(),
        "leaf": leaf_hex,
        "submitted_at": None,
        "note": (
            "Hand to registry owner for insertion via `record_leaf(slot, leaf)` "
            "followed by `update_root(new_root, new_member_count)`."
        ),
    }

    target = out_path or (_home() / "registration_package.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(package, indent=2))

    log_event(
        "register.built",
        leaf=leaf_hex,
        pubkey=pubkey.hex(),
        package=str(target),
    )
    return {"leaf": leaf_hex, "package_path": str(target)}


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

    local_root = merkle.load_mirror(_mirror_dir()).root()

    log_event(
        "registry.sync",
        onchain_root=snapshot.root_hex,
        local_root=local_root,
        member_count=snapshot.member_count,
    )
    return {
        "onchain_root": snapshot.root_hex,
        "local_root": local_root,
        "member_count": snapshot.member_count,
        "mirror_dir": str(_mirror_dir()),
    }


# ─────────────────────────────────────────────────────────────────────────
# §9.4 send
# ─────────────────────────────────────────────────────────────────────────


def do_send(
    *,
    cfg: Config,
    rpc: OctraRPC,
    to_alias_hash_hex: str,
    recipient_pubkey_hex: str,
    message: str,
    size_class: int | None,
    allow_clearnet: bool,
) -> dict[str, Any]:
    """Send a sealed message.

    For Phase 2 Beta, the recipient must be identified by their full
    alias_hash (64 hex chars) AND the sender must hold their verify key
    out-of-band. The contract exposes no alias→pubkey directory; this is by
    design (§8 — recipients are pseudonyms, not directory entries).
    """
    alias_hash_hex = _require_hex64(to_alias_hash_hex, "to_alias_hash")
    recipient_vk = _require_hex_bytes(recipient_pubkey_hex, "recipient_pubkey")
    if len(recipient_vk) != 32:
        raise UserError(f"recipient pubkey must be 32 bytes, got {len(recipient_vk)}")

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

    # ── identity ───────────────────────────────────────────────────────
    try:
        me = identity.load_identity(_home())
    except FileNotFoundError as exc:
        raise UserError("no sealed identity; run `8mail init` to generate one") from exc

    # Sanity: the alias_hash the caller gave us should match recipient_vk +
    # some salt we do NOT know. We can't verify this locally; we trust it.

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
        null_hex = nullifier.derive_nullifier_hex(
            sender_secret_epoch, msg_counter, alias_hash_hex
        )
        null_bytes = bytes.fromhex(null_hex)
        if nullifier.seen_nullifier(conn, null_bytes):
            raise CryptoError("nullifier already used; aborting to prevent replay")

        # ── Merkle path for sender leaf ────────────────────────────────
        tree = merkle.load_mirror(_mirror_dir())
        sender_leaf_hex = me.leaf_hex
        try:
            slot = _find_leaf_slot(tree, sender_leaf_hex)
        except LookupError as exc:
            raise UserError(
                "sender leaf not found in local mirror; "
                "run `8mail sealed sync-registry` and confirm you are registered"
            ) from exc
        siblings_hex, dir_bits = tree.path_for(slot)

        # Local sanity check: the proof should verify against the mirror root.
        if not merkle.verify_path_hex(
            sender_leaf_hex, siblings_hex, dir_bits, tree.root()
        ):
            raise CryptoError(
                "local merkle proof self-check failed — mirror may be corrupted"
            )

        # ── envelope build ─────────────────────────────────────────────
        try:
            payload = envelope.build_send_payload(
                sender_leaf_hex=sender_leaf_hex,
                sender_merkle_siblings_hex=siblings_hex,
                sender_merkle_dir_bits=dir_bits,
                nullifier_hex=null_hex,
                recipient_verify_key=recipient_vk,
                alias_salt=bytes.fromhex(alias_hash_hex)[:32],  # placeholder; see note below
                plaintext=message.encode("utf-8"),
                size_class=size_class,
            )
        except Exception as exc:
            raise CryptoError(f"envelope build failed: {exc}") from exc

        # IMPORTANT: build_send_payload re-computes alias_hash from (vk, alias_salt).
        # Since we only have the hash and the vk (not the salt), we override the
        # alias hash on the payload with what the caller gave us.
        payload.recipient_alias_hash_hex = alias_hash_hex

        # ── submit sealed tx (state-changing call, signed locally) ─────
        # Load the wallet keypair for tx signing.
        keys_dir = _home() / "keys"
        wallet_files = sorted(keys_dir.glob("oct*.json"))
        if not wallet_files:
            raise NetworkError(f"no wallet key found in {keys_dir}")
        wallet = Wallet.load(wallet_files[0])
        signer = OctraTxSigner(wallet, rpc)

        try:
            txid = signer.call(
                contract_addr=cfg.sealed.address,
                method="send_sealed",
                args=list(payload.to_call_params()),
                ou=str(cfg.sealed.fee_per_send_ou + 10_000),
                amount=str(cfg.sealed.fee_per_send_ou),
            )
        except RPCError as exc:
            raise NetworkError(f"send_sealed submission failed: {exc}") from exc
        except Exception as exc:
            raise NetworkError(f"send_sealed submission failed: {exc}") from exc

        # Persist nullifier only on successful submit.
        nullifier.record_nullifier(
            conn,
            epoch=current_epoch,
            msg_counter=msg_counter,
            nullifier=null_bytes,
            recipient_alias_hash=bytes.fromhex(alias_hash_hex),
            tx_hash=str(txid),
        )
    finally:
        conn.close()

    inclusion = "pending"
    result = {
        "epoch": current_epoch,
        "alias_hash": alias_hash_hex,
        "msg_counter": msg_counter,
        "nullifier": null_hex,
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
        alias_hash=alias_hash_hex,
        nullifier=null_hex,
        tor=tor_status,
        txid=str(txid),
        inclusion=inclusion,
    )
    return result


def _find_leaf_slot(tree: merkle.MerkleTree, leaf_hex: str) -> int:
    for slot in range(tree.size):
        if tree.leaf_at(slot) == leaf_hex:
            return slot
    raise LookupError("leaf not in mirror")


def _parse_socks(value: str) -> tuple[str, int]:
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
    """Fetch messages sent to my alias_hash via the contract's inbox pattern.

    Contract ABI (per mail_sealed.aml):
        get_inbox_count(alias_hash) -> int
        get_inbox_msg_id(alias_hash, idx) -> int
        fetch_envelope_ciphertext(msg_id) -> string (base64)
        fetch_envelope_msg_hash(msg_id) -> string (64-char hex)
        fetch_envelope_epoch(msg_id) -> int
        fetch_envelope_size_class(msg_id) -> int
    """
    try:
        me = identity.load_identity(_home())
    except FileNotFoundError as exc:
        raise UserError("no sealed identity; run `8mail init`") from exc

    my_alias_hash_hex = me.alias_hash_hex

    try:
        inbox_count = int(
            rpc.call_view(cfg.sealed.address, "get_inbox_count", [my_alias_hash_hex]) or 0
        )
    except RPCError as exc:
        raise NetworkError(f"get_inbox_count: {exc}") from exc

    out: list[dict[str, Any]] = []
    scanned = 0
    # Scan newest-first (higher indices are later deliveries).
    for idx in range(inbox_count - 1, -1, -1):
        if len(out) >= limit:
            break
        scanned += 1
        try:
            msg_id = int(
                rpc.call_view(
                    cfg.sealed.address, "get_inbox_msg_id", [my_alias_hash_hex, idx]
                )
            )
            ep = int(
                rpc.call_view(cfg.sealed.address, "fetch_envelope_epoch", [msg_id])
            )
            if ep < since_epoch:
                continue
            ct_b64 = rpc.call_view(
                cfg.sealed.address, "fetch_envelope_ciphertext", [msg_id]
            )
            expected_msg_hash = rpc.call_view(
                cfg.sealed.address, "fetch_envelope_msg_hash", [msg_id]
            )
            size_class = int(
                rpc.call_view(cfg.sealed.address, "fetch_envelope_size_class", [msg_id])
            )
            ct = envelope.decode_envelope_ciphertext(str(ct_b64))
            plaintext = envelope.decrypt_with_identity(ct, bytes(me.signing_key))
            computed = merkle.keccak256_hex(plaintext)
            integrity_ok = (
                isinstance(expected_msg_hash, str)
                and computed == expected_msg_hash.lower().removeprefix("0x")
            )
            out.append(
                {
                    "msg_id": msg_id,
                    "epoch": ep,
                    "size_class": size_class,
                    "integrity_ok": integrity_ok,
                    "plaintext": plaintext.decode("utf-8", errors="replace"),
                }
            )
        except Exception as exc:  # noqa: BLE001
            log_event("recv.skip", idx=idx, reason=str(exc))
            continue

    log_event("recv.done", inbox_count=inbox_count, scanned=scanned, delivered=len(out))
    return {
        "inbox_count": inbox_count,
        "scanned": scanned,
        "alias_hash": my_alias_hash_hex,
        "messages": out,
    }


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
        out["local_merkle_root"] = tree.root()
        out["local_member_count"] = tree.size
    except Exception:
        out["local_merkle_root"] = "uninitialized"
        out["local_member_count"] = 0

    try:
        root = rpc.call_view(cfg.sealed.address, "current_root", [])
        if isinstance(root, str):
            out["onchain_merkle_root"] = root.lower().removeprefix("0x")
        elif isinstance(root, (bytes, bytearray)):
            out["onchain_merkle_root"] = bytes(root).hex()
        else:
            out["onchain_merkle_root"] = str(root)
    except RPCError as exc:
        out["onchain_merkle_root"] = f"error: {exc}"

    try:
        member_count = rpc.call_view(cfg.sealed.address, "current_member_count", [])
        out["onchain_member_count"] = int(member_count)
    except Exception as exc:  # noqa: BLE001
        out["onchain_member_count"] = f"error: {exc}"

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
        add("keyring", True, f"loaded (alias={me.alias_hash_hex[:12]}…)")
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
        local_root = local_tree.root()
        onchain = rpc.call_view(cfg.sealed.address, "current_root", [])
        if isinstance(onchain, (bytes, bytearray)):
            onchain_hex = bytes(onchain).hex()
        else:
            onchain_hex = str(onchain).lower().removeprefix("0x")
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
