# 8mail-cli

Command-line interface for **8mail** — FHE-encrypted on-chain messaging on the Octra network.

Part of the [8NationState](https://github.com/8NationState) privacy-infrastructure stack.

## Install

```bash
pip install 8mail           # once published
# or from source:
git clone https://github.com/8NationState/8mail-cli
cd 8mail-cli
pip install -e .
```

## Quick start

```bash
# 1. Initialize a wallet (or import an existing private key)
8mail init

# 2. Register a display name on-chain (one-time, free)
8mail register alice

# 3. Send an encrypted message
8mail send oct<recipient_address> "hey, meet at the usual spot"

# 4. List your inbox
8mail inbox

# 5. Read a message by id
8mail read 42
```

## Commands

| Command | Description |
|---|---|
| `8mail init` | Generate a new Octra keypair and FHE keypair; write to `~/.8mail/config.toml` |
| `8mail import <priv_key>` | Import an existing Octra private key |
| `8mail register <name>` | Register your display name on the 8mail contract |
| `8mail send <addr> <message>` | FHE-encrypt and send. Prompts for password if wallet is locked |
| `8mail inbox [--unread]` | List received messages (decrypts subjects locally) |
| `8mail read <msg_id>` | Decrypt and print a single message |
| `8mail sent` | List messages you've sent |
| `8mail whoami` | Print your address, display name, and balance |
| `8mail config get <key>` | Read config value |
| `8mail config set <key> <value>` | Set config value |

## Architecture

```
┌─────────────────┐        ┌──────────────────┐        ┌──────────────────┐
│   8mail CLI     │──JSON──▶│   Octra Node    │──read──▶│  Mail8FHE        │
│   (this repo)   │◀──RPC──│  (public RPC)   │◀─write──│  contract        │
└─────────────────┘        └──────────────────┘        └──────────────────┘
        │                                                         │
        │  FHE encrypt/decrypt                                    │
        │  locally using                                          │
        │  recipient's pubkey                                     │
        ▼                                                         │
┌─────────────────┐                                               │
│  ~/.8mail/      │◀──────── public keys fetched ──────────────────┘
│  config.toml    │
│  keys/          │
└─────────────────┘
```

**Key property:** message bodies are FHE-encrypted client-side. The Octra node, the contract, and any third party observer see only ciphertext. Only the recipient's private key can decrypt.

## Contract targets

| CLI version | Contract | Address |
|---|---|---|
| v0.1.x | `mail_fhe.aml` (v1) | `oct7udTqtR1MJ5YpEovFBeCRywPxD9ZC7vp73TWzrBhnmD8` |
| v1.0.x | `mail_fhe_v2.aml` (v2, with fee) | *TBD after v2 deploy* |

Change contract address in `~/.8mail/config.toml` or via `8mail config set contract_address oct...`.

## Config

Default config location: `~/.8mail/config.toml`

```toml
[network]
rpc_url = "https://rpc.octra.org"
chain_id = "octra-mainnet-alpha"

[contract]
address = "oct7udTqtR1MJ5YpEovFBeCRywPxD9ZC7vp73TWzrBhnmD8"

[wallet]
address = "oct..."
# private key stored separately in keys/ directory, password-encrypted
```

## Development

```bash
# lint
ruff check .

# type-check
mypy src/

# test
pytest -v
```

## Roadmap

- [x] v0.1.0 — scaffold, `init`, `send`, `inbox`, `read` stubs
- [ ] v0.2.0 — wire to live mainnet RPC, real FHE encrypt/decrypt
- [ ] v0.3.0 — attachment support (IPFS-backed, FHE-encrypted CIDs)
- [ ] v1.0.0 — target `mail_fhe_v2` with fee handling, ONS name resolution
- [ ] v1.1.0 — group threads, read receipts (opt-in, ZK-proven)

## License

Apache-2.0.
