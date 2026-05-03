"""8mail CLI entry point.

Phase 2 Beta surface is under the `sealed` subcommand group (spec §9).
Legacy top-level stubs (`register`, `send`, `inbox`, `read`, `sent`) are
retained in deprecated form to point users at the new commands. They will be
removed in v0.3.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config, load_config, save_config, default_config_path
from .commands.sealed_group import sealed_group
from .rpc import OctraRPC
from .sealed.identity import generate_identity, save_identity
from .wallet import Wallet, WalletError

console = Console()


@click.group()
@click.version_option(__version__, prog_name="8mail")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """8mail — anti-compellable messaging on Octra.

    Phase 2 Beta: sealed-sender protocol under `8mail sealed *`.
    See: https://github.com/8NationState/docs/blob/main/8mail/quickstart.md
    """

    ctx.ensure_object(dict)
    try:
        ctx.obj["config"] = load_config()
    except FileNotFoundError:
        ctx.obj["config"] = None


# ─────────────────────────────────────────────────────────────────────────
# init / import / whoami
# ─────────────────────────────────────────────────────────────────────────


@cli.command()
@click.option("--force", is_flag=True, help="Overwrite existing wallet without prompting.")
def init(force: bool) -> None:
    """Generate Octra wallet + sealed-sender identity keypair."""

    cfg_path = default_config_path()
    if cfg_path.exists() and not force:
        if not click.confirm(f"{cfg_path} already exists. Overwrite?"):
            console.print("[yellow]aborted[/yellow]")
            sys.exit(1)

    console.print("[cyan]generating Octra keypair…[/cyan]")
    wallet = Wallet.generate()
    console.print("[cyan]generating sealed-sender identity…[/cyan]")
    identity = generate_identity()

    cfg = Config.default()
    cfg.wallet.address = wallet.address
    save_config(cfg)
    wallet.save(cfg_path.parent / "keys")
    save_identity(identity, cfg_path.parent)

    console.print(f"[green]✓[/green] wallet [bold]{wallet.address}[/bold]")
    console.print(f"  alias hash: {identity.alias_hash().hex()}")
    console.print(f"  config:     {cfg_path}")
    console.print(f"  keyring:    {cfg_path.parent / 'keyring'}")
    console.print("\n[yellow]next[/yellow]")
    console.print("  1. fund your address")
    console.print("  2. hand your registration leaf to the registry owner:")
    console.print(
        f"     [bold]8mail sealed register --pubkey {identity.verify_key_bytes.hex()} "
        f"--salt {identity.alias_salt.hex()}[/bold]"
    )
    console.print("  3. once included, run [bold]8mail sealed sync-registry[/bold]")


@cli.command("import")
@click.argument("private_key")
def import_key(private_key: str) -> None:
    """Import an existing Octra private key (hex)."""

    try:
        wallet = Wallet.from_private_key(private_key)
    except WalletError as exc:
        console.print(f"[red]invalid key: {exc}[/red]")
        sys.exit(1)

    cfg = Config.default()
    cfg.wallet.address = wallet.address
    save_config(cfg)
    wallet.save(default_config_path().parent / "keys")
    console.print(f"[green]✓[/green] imported {wallet.address}")


@cli.command()
@click.pass_context
def whoami(ctx: click.Context) -> None:
    """Print your address and on-chain balance."""

    cfg: Config | None = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet; run `8mail init` first[/red]")
        sys.exit(1)

    rpc = OctraRPC(cfg.network.rpc_url)
    try:
        balance = rpc.balance(cfg.wallet.address)
    except Exception as exc:  # noqa: BLE001
        balance = None
        console.print(f"[yellow]balance unavailable: {exc}[/yellow]")

    table = Table(show_header=False, box=None)
    table.add_row("address", cfg.wallet.address)
    if balance is not None:
        table.add_row("balance", f"{balance / 1_000_000:.6f} OCT")
    console.print(table)


# ─────────────────────────────────────────────────────────────────────────
# sealed group (spec §9)
# ─────────────────────────────────────────────────────────────────────────

cli.add_command(sealed_group)


# ─────────────────────────────────────────────────────────────────────────
# config group
# ─────────────────────────────────────────────────────────────────────────


@cli.group()
def config() -> None:
    """Get/set config values."""


@config.command("get")
@click.argument("key")
@click.pass_context
def config_get(ctx: click.Context, key: str) -> None:
    cfg: Config | None = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no config; run `8mail init` first[/red]")
        sys.exit(1)
    console.print(cfg.get(key))


@config.command("set")
@click.argument("key")
@click.argument("value")
@click.pass_context
def config_set(ctx: click.Context, key: str, value: str) -> None:
    cfg: Config | None = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no config; run `8mail init` first[/red]")
        sys.exit(1)
    cfg.set(key, value)
    save_config(cfg)
    console.print(f"[green]✓[/green] {key} = {value}")


# ─────────────────────────────────────────────────────────────────────────
# Deprecated top-level stubs — kept so existing docs don't 404 outright.
# Each prints a pointer to the `sealed` equivalent and exits non-zero.
# ─────────────────────────────────────────────────────────────────────────


def _deprecated(old: str, new: str) -> None:
    console.print(
        f"[yellow]`8mail {old}` was removed in v0.2. Use `8mail {new}` — see "
        "https://github.com/8NationState/docs/blob/main/8mail/quickstart.md[/yellow]"
    )
    sys.exit(2)


@cli.command("register", hidden=True)
@click.argument("name", required=False)
def legacy_register(name: str | None) -> None:  # pragma: no cover - trivial
    _deprecated("register <name>", "sealed register --pubkey … --salt …")


@cli.command("send", hidden=True)
@click.argument("to", required=False)
@click.argument("message", required=False)
def legacy_send(to: str | None, message: str | None) -> None:  # pragma: no cover
    _deprecated("send <to> <msg>", "sealed send --to <alias> --message <text>")


@cli.command("inbox", hidden=True)
def legacy_inbox() -> None:  # pragma: no cover
    _deprecated("inbox", "sealed recv --since <epoch>")


@cli.command("read", hidden=True)
@click.argument("msg_id", required=False)
def legacy_read(msg_id: str | None) -> None:  # pragma: no cover
    _deprecated("read <id>", "sealed recv --since <epoch>")


@cli.command("sent", hidden=True)
def legacy_sent() -> None:  # pragma: no cover
    _deprecated("sent", "sealed status")


if __name__ == "__main__":
    cli()
