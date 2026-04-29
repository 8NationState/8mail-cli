"""Config loading and saving for 8mail CLI."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[no-redef]

import tomli_w


DEFAULT_RPC_URL = "https://rpc.octra.org"
DEFAULT_CONTRACT_ADDRESS = "oct7udTqtR1MJ5YpEovFBeCRywPxD9ZC7vp73TWzrBhnmD8"


def default_config_path() -> Path:
    base = Path(os.environ.get("EIGHTMAIL_HOME", Path.home() / ".8mail"))
    return base / "config.toml"


@dataclass
class NetworkConfig:
    rpc_url: str = DEFAULT_RPC_URL
    chain_id: str = "octra-mainnet-alpha"


@dataclass
class ContractConfig:
    address: str = DEFAULT_CONTRACT_ADDRESS


@dataclass
class WalletConfig:
    address: str = ""


@dataclass
class Config:
    network: NetworkConfig = field(default_factory=NetworkConfig)
    contract: ContractConfig = field(default_factory=ContractConfig)
    wallet: WalletConfig = field(default_factory=WalletConfig)

    @classmethod
    def default(cls) -> Config:
        return cls()

    def get(self, key: str) -> str:
        section, _, field_name = key.partition(".")
        if not field_name:
            raise ValueError(f"key must be section.field, got {key!r}")
        return str(getattr(getattr(self, section), field_name))

    def set(self, key: str, value: str) -> None:
        section, _, field_name = key.partition(".")
        if not field_name:
            raise ValueError(f"key must be section.field, got {key!r}")
        setattr(getattr(self, section), field_name, value)


def load_config(path: Path | None = None) -> Config:
    path = path or default_config_path()
    if not path.exists():
        raise FileNotFoundError(path)
    with path.open("rb") as f:
        data = tomllib.load(f)
    return Config(
        network=NetworkConfig(**data.get("network", {})),
        contract=ContractConfig(**data.get("contract", {})),
        wallet=WalletConfig(**data.get("wallet", {})),
    )


def save_config(cfg: Config, path: Path | None = None) -> None:
    path = path or default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        tomli_w.dump(asdict(cfg), f)
