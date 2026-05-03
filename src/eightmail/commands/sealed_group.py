"""`8mail sealed` command group — Phase 2 Beta sealed-sender CLI (spec §9).

Surface (spec §9.1):

    8mail sealed register
    8mail sealed sync-registry
    8mail sealed send
    8mail sealed recv
    8mail sealed rotate
    8mail sealed status
    8mail sealed doctor

Exit codes (spec §9.1):
    0 success
    2 user error
    3 network error
    4 cryptographic error
    5 anti-compellability violation

All sealed-send attempts are logged as JSON lines to ``~/.8mail/logs/sealed.log``
per spec §9.9. No log entry may contain plaintext.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from ..config import Config, load_config
from ..rpc import OctraRPC, RPCError
from .sealed_impl import (
    do_doctor,
    do_recv,
    do_register,
    do_rotate,
    do_send,
    do_status,
    do_sync_registry,
)
from ._exit import (
    AntiCompelError,
    CryptoError,
    ExitResult,
    NetworkError,
    SealedCLIError,
    UserError,
    die,
    get_logger,
    log_event,
)


# ─────────────────────────────────────────────────────────────────────────
# group
# ─────────────────────────────────────────────────────────────────────────


@click.group("sealed")
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Emit a single JSON result line on stdout instead of human-readable text.",
)
@click.pass_context
def sealed_group(ctx: click.Context, json_output: bool) -> None:
    """Phase 2 Beta sealed-sender commands (see wiki spec §9)."""

    ctx.ensure_object(dict)
    # Ensure the JSON-line logger is initialized for every sealed invocation.
    get_logger()
    ctx.obj["json_output"] = json_output
    # config may already be loaded by the top-level cli group; fall through gracefully.
    if "config" not in ctx.obj or ctx.obj["config"] is None:
        try:
            ctx.obj["config"] = load_config()
        except FileNotFoundError:
            ctx.obj["config"] = None


def _emit(ctx: click.Context, result: ExitResult, human: str | None = None) -> None:
    if ctx.obj.get("json_output"):
        click.echo(result.as_json())
    else:
        click.echo(human if human is not None else result.message)


def _require_config(ctx: click.Context) -> Config:
    cfg = ctx.obj.get("config")
    if cfg is None:
        raise UserError("no config; run `8mail init` first")
    return cfg


def _wrap(fn):
    """Decorator that converts our typed errors into the right click exit."""

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        ctx: click.Context = args[0]
        try:
            return fn(*args, **kwargs)
        except SealedCLIError as exc:
            die(exc, json_output=ctx.obj.get("json_output", False))
        except RPCError as exc:
            die(NetworkError(f"rpc: {exc}"), json_output=ctx.obj.get("json_output", False))
        except FileNotFoundError as exc:
            die(UserError(f"missing file: {exc}"), json_output=ctx.obj.get("json_output", False))

    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


# ─────────────────────────────────────────────────────────────────────────
# 9.2  register
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("register")
@click.option("--pubkey", required=True, help="Identity verify key (hex).")
@click.option("--salt", required=True, help="Registration salt (hex).")
@click.option(
    "--out",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write registration package JSON to this file.",
)
@click.pass_context
@_wrap
def cmd_register(
    ctx: click.Context, pubkey: str, salt: str, out: Path | None
) -> None:
    """Compute registry leaf locally + emit a registration package for the owner.

    Spec §9.2 — beta-only; not permissionless.
    """

    cfg = _require_config(ctx)
    result = do_register(cfg=cfg, pubkey_hex=pubkey, salt_hex=salt, out_path=out)
    _emit(
        ctx,
        ExitResult(ok=True, code=0, message="registration package ready", data=result),
        human=(
            f"[sealed] leaf: {result['leaf']}\n"
            f"[sealed] package: {result['package_path']}\n"
            "[sealed] hand the JSON package to the registry owner for insertion."
        ),
    )


# ─────────────────────────────────────────────────────────────────────────
# 9.3  sync-registry
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("sync-registry")
@click.pass_context
@_wrap
def cmd_sync_registry(ctx: click.Context) -> None:
    """Fetch leaves, rebuild local mirror, verify root matches on-chain."""

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_sync_registry(cfg=cfg, rpc=rpc)
    _emit(
        ctx,
        ExitResult(ok=True, code=0, message="registry synced", data=result),
        human=(
            f"[sealed] on-chain root: {result['onchain_root']}\n"
            f"[sealed] local  root : {result['local_root']}\n"
            f"[sealed] members    : {result['member_count']}\n"
            f"[sealed] mirror    : {result['mirror_dir']}"
        ),
    )


# ─────────────────────────────────────────────────────────────────────────
# 9.4  send
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("send")
@click.option(
    "--to",
    "to_alias_hash",
    required=True,
    help="Recipient alias_hash (64 hex chars = 32 bytes).",
)
@click.option(
    "--recipient-pubkey",
    required=True,
    help=(
        "Recipient's 32-byte Ed25519 verify key (64 hex chars). Required for "
        "content-layer encryption. Must be obtained out-of-band — the contract "
        "exposes no alias→pubkey directory (this is by design, spec §8)."
    ),
)
@click.option("--message", required=True, help="Plaintext to encrypt locally.")
@click.option(
    "--size-class",
    type=click.Choice(["256", "1024", "4096"]),
    default=None,
    help="Padding class. If omitted, selected automatically.",
)
@click.option(
    "--allow-clearnet",
    is_flag=True,
    default=False,
    help="Local-debug only. Disables Tor requirement. Forbidden on mainnet.",
)
@click.pass_context
@_wrap
def cmd_send(
    ctx: click.Context,
    to_alias_hash: str,
    recipient_pubkey: str,
    message: str,
    size_class: str | None,
    allow_clearnet: bool,
) -> None:
    """Full sealed-send flow (spec §9.4)."""

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_send(
        cfg=cfg,
        rpc=rpc,
        to_alias_hash_hex=to_alias_hash,
        recipient_pubkey_hex=recipient_pubkey,
        message=message,
        size_class=int(size_class) if size_class else None,
        allow_clearnet=allow_clearnet,
    )
    _emit(
        ctx,
        ExitResult(ok=True, code=0, message="sealed send submitted", data=result),
        human=(
            f"[sealed] epoch        : {result['epoch']}\n"
            f"[sealed] alias_hash   : {result['alias_hash']}\n"
            f"[sealed] msg_counter  : {result['msg_counter']}\n"
            f"[sealed] nullifier    : {result['nullifier']}\n"
            f"[sealed] size_class   : {result['size_class']}\n"
            f"[sealed] tor          : {result['tor_status']}\n"
            f"[sealed] tx           : {result['txid']}\n"
            f"[sealed] inclusion    : {result['inclusion']}"
        ),
    )


# ─────────────────────────────────────────────────────────────────────────
# 9.5  recv
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("recv")
@click.option(
    "--since",
    type=int,
    default=0,
    help="Only scan envelopes observed at or after this epoch.",
)
@click.option(
    "--limit",
    type=int,
    default=50,
    help="Max envelopes to scan.",
)
@click.pass_context
@_wrap
def cmd_recv(ctx: click.Context, since: int, limit: int) -> None:
    """Scan inbox, decrypt messages addressed to our alias hash (spec §9.5)."""

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_recv(cfg=cfg, rpc=rpc, since_epoch=since, limit=limit)
    if ctx.obj.get("json_output"):
        _emit(ctx, ExitResult(ok=True, code=0, message="recv ok", data=result))
    else:
        click.echo(
            f"[sealed] inbox={result['inbox_count']} scanned={result['scanned']} "
            f"decrypted={len(result['messages'])} alias={result['alias_hash'][:12]}…"
        )
        for i, msg in enumerate(result["messages"], start=1):
            ok = "✔" if msg.get("integrity_ok") else "✗"
            click.echo(
                f"  {i}. {ok} msg_id={msg['msg_id']} epoch={msg['epoch']} "
                f"bytes={len(msg['plaintext'])}"
            )
            click.echo(f"     {msg['plaintext']!r}")


# ─────────────────────────────────────────────────────────────────────────
# 9.6  rotate
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("rotate")
@click.pass_context
@_wrap
def cmd_rotate(ctx: click.Context) -> None:
    """Force sender-secret rotation to the current epoch (spec §9.6)."""

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_rotate(cfg=cfg, rpc=rpc)
    _emit(
        ctx,
        ExitResult(ok=True, code=0, message="rotated", data=result),
        human=(
            f"[sealed] epoch before : {result['epoch_before']}\n"
            f"[sealed] epoch after  : {result['epoch_after']}\n"
            f"[sealed] counter reset: {result['counter_reset']}"
        ),
    )


# ─────────────────────────────────────────────────────────────────────────
# 9.7  status
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("status")
@click.pass_context
@_wrap
def cmd_status(ctx: click.Context) -> None:
    """Show operational state (spec §9.7)."""

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_status(cfg=cfg, rpc=rpc)
    if ctx.obj.get("json_output"):
        _emit(ctx, ExitResult(ok=True, code=0, message="status", data=result))
    else:
        for k, v in result.items():
            click.echo(f"{k:22s} {v}")


# ─────────────────────────────────────────────────────────────────────────
# 9.8  doctor
# ─────────────────────────────────────────────────────────────────────────


@sealed_group.command("doctor")
@click.pass_context
@_wrap
def cmd_doctor(ctx: click.Context) -> None:
    """Diagnostic self-test (spec §9.8).

    Runs all checks to completion; exits with the most severe code encountered.
    """

    cfg = _require_config(ctx)
    rpc = OctraRPC(cfg.network.rpc_url)
    result = do_doctor(cfg=cfg, rpc=rpc)

    if ctx.obj.get("json_output"):
        click.echo(json.dumps(result, separators=(",", ":"), default=str))
    else:
        for chk in result["checks"]:
            mark = "✔" if chk["ok"] else "✗"
            click.echo(f"  {mark} {chk['name']:22s} {chk['detail']}")

    worst = result.get("worst_code", 0)
    if worst != 0:
        log_event("doctor.fail", code=worst)
        sys.exit(worst)
    log_event("doctor.ok")
