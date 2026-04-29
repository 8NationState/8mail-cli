"""8mail CLI entry point."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config, load_config, save_config, default_config_path
from .rpc import OctraRPC
from .wallet import Wallet, WalletError

console = Console()


@click.group()
@click.version_option(__version__, prog_name="8mail")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """8mail — FHE-encrypted on-chain messaging on Octra."""
    ctx.ensure_object(dict)
    try:
        ctx.obj["config"] = load_config()
    except FileNotFoundError:
        # init subcommand handles missing config
        ctx.obj["config"] = None


# ─────────────────────────────────────────────────────────────────────────
# init / import / whoami
# ─────────────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--force", is_flag=True, help="Overwrite existing wallet without prompting.")
def init(force: bool) -> None:
    """Generate a new Octra wallet + FHE keypair."""
    cfg_path = default_config_path()
    if cfg_path.exists() and not force:
        if not click.confirm(f"{cfg_path} already exists. Overwrite?"):
            console.print("[yellow]Aborted.[/yellow]")
            sys.exit(1)

    console.print("[cyan]Generating Octra keypair...[/cyan]")
    wallet = Wallet.generate()
    console.print("[cyan]Generating FHE keypair...[/cyan]")
    # TODO(v0.2): integrate real FHE keygen once Octra FHE Python bindings land
    wallet.fhe_keygen_placeholder()

    cfg = Config.default()
    cfg.wallet.address = wallet.address
    save_config(cfg)
    wallet.save(cfg_path.parent / "keys")

    console.print(f"[green]✓ wallet created[/green] [bold]{wallet.address}[/bold]")
    console.print(f"  config: {cfg_path}")
    console.print(f"  keys:   {cfg_path.parent / 'keys'}")
    console.print("\n[yellow]next steps:[/yellow]")
    console.print("  1. fund your address with some OCT")
    console.print("  2. register a display name:  [bold]8mail register <name>[/bold]")


@cli.command("import")
@click.argument("private_key")
def import_key(private_key: str) -> None:
    """Import an existing Octra private key (hex)."""
    try:
        wallet = Wallet.from_private_key(private_key)
    except WalletError as e:
        console.print(f"[red]invalid key: {e}[/red]")
        sys.exit(1)

    cfg = Config.default()
    cfg.wallet.address = wallet.address
    save_config(cfg)
    wallet.save(default_config_path().parent / "keys")
    console.print(f"[green]✓ imported[/green] {wallet.address}")


@cli.command()
@click.pass_context
def whoami(ctx: click.Context) -> None:
    """Print your address, display name, and balance."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)

    rpc = OctraRPC(cfg.network.rpc_url)
    balance = rpc.get_balance(cfg.wallet.address)
    name = rpc.call_view(cfg.contract.address, "get_display_name", [cfg.wallet.address])

    table = Table(show_header=False, box=None)
    table.add_row("address", cfg.wallet.address)
    table.add_row("name", name or "[dim]not registered[/dim]")
    table.add_row("balance", f"{balance / 1_000_000:.6f} OCT")
    console.print(table)


# ─────────────────────────────────────────────────────────────────────────
# register / send / inbox / read / sent
# ─────────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("name")
@click.pass_context
def register(ctx: click.Context, name: str) -> None:
    """Register a display name on the 8mail contract."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)

    # TODO(v0.2): build + sign + broadcast transaction
    console.print(f"[yellow]stub:[/yellow] would register name={name!r} via contract {cfg.contract.address}")
    console.print("  wire up RPC signing + broadcast in v0.2")


@cli.command()
@click.argument("to")
@click.argument("message")
@click.option("--subject", default="", help="Optional subject line.")
@click.pass_context
def send(ctx: click.Context, to: str, message: str, subject: str) -> None:
    """Send an FHE-encrypted message to `to`."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)

    # TODO(v0.2): 
    #   1. fetch recipient FHE pubkey from contract
    #   2. FHE-encrypt subject + body
    #   3. build send_encrypted_message tx
    #   4. sign + broadcast
    console.print(f"[yellow]stub:[/yellow] send to={to}")
    console.print(f"  subject: {subject!r}")
    console.print(f"  body:    {message!r}")
    console.print("  wire up FHE encrypt + tx broadcast in v0.2")


@cli.command()
@click.option("--unread", is_flag=True, help="Only show unread.")
@click.pass_context
def inbox(ctx: click.Context, unread: bool) -> None:
    """List received messages."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)

    rpc = OctraRPC(cfg.network.rpc_url)
    count = rpc.call_view(cfg.contract.address, "get_inbox_count", [cfg.wallet.address])
    count = int(count or 0)

    if count == 0:
        console.print("[dim]inbox empty.[/dim]")
        return

    table = Table(title=f"inbox ({count})")
    table.add_column("id", justify="right")
    table.add_column("from")
    table.add_column("subject")
    table.add_column("when")

    # TODO(v0.2): iterate, fetch, decrypt subjects locally
    for i in range(min(count, 20)):
        table.add_row(str(i + 1), "[dim]...[/dim]", "[dim]<encrypted>[/dim]", "[dim]...[/dim]")
    console.print(table)


@cli.command()
@click.argument("msg_id", type=int)
@click.pass_context
def read(ctx: click.Context, msg_id: int) -> None:
    """Decrypt and print a single message."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)

    # TODO(v0.2): fetch envelope, FHE-decrypt body + subject
    console.print(f"[yellow]stub:[/yellow] would decrypt message id={msg_id}")


@cli.command()
@click.pass_context
def sent(ctx: click.Context) -> None:
    """List messages you've sent."""
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no wallet. run `8mail init` first.[/red]")
        sys.exit(1)
    console.print("[yellow]stub:[/yellow] sent mailbox (v0.2)")


# ─────────────────────────────────────────────────────────────────────────
# config
# ─────────────────────────────────────────────────────────────────────────

@cli.group()
def config() -> None:
    """Get/set config values."""
    pass


@config.command("get")
@click.argument("key")
@click.pass_context
def config_get(ctx: click.Context, key: str) -> None:
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no config. run `8mail init` first.[/red]")
        sys.exit(1)
    console.print(cfg.get(key))


@config.command("set")
@click.argument("key")
@click.argument("value")
@click.pass_context
def config_set(ctx: click.Context, key: str, value: str) -> None:
    cfg: Config = ctx.obj["config"]
    if cfg is None:
        console.print("[red]no config. run `8mail init` first.[/red]")
        sys.exit(1)
    cfg.set(key, value)
    save_config(cfg)
    console.print(f"[green]✓[/green] {key} = {value}")


if __name__ == "__main__":
    cli()
