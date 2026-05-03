"""Identity keys, 8mail alias salts, and tester consent disclosure.

Identity key material (spec §7.0):
    ~/.8mail/keyring/
      identity.key       — 32-byte Ed25519 seed (0600 perms)
      master_secret      — 32-byte HKDF source for sender secrets (0600 perms)
      alias_salt         — 32-byte per-identity salt folded into leaf + alias hash

Consent file (spec §11.X):
    ~/.8mail/consent.json
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, asdict
from pathlib import Path

from nacl import signing

from . import merkle as _merkle


DISCLOSURE_VERSION = "v1.0.0"
DISCLOSURE_TEXT = """\
============================================================
8mail Phase 2 Beta — Trust Disclosure
Please read carefully before proceeding.
============================================================

1. What 8mail guarantees during beta.

   a. Only the recipient of a message can decrypt it. The message
      plaintext is sealed to the recipient's identity public key
      using XSalsa20-Poly1305 (libsodium sealed_box). No operator,
      validator, ops key holder, or future chain reader can recover
      plaintext from chain state. This guarantee is unconditional
      and holds forever regardless of future compulsion.

   b. No third party holds a key that could decrypt your messages.
      There is no escrow, no committee, no threshold group, no
      recovery backdoor. Loss of your identity private key means
      your past messages are permanently unreadable - by you, by
      us, by anyone.

   c. Your sender wallet is not recorded on chain for any message.
      Each message is submitted by a single-use stealth burner
      wallet derived cryptographically from your identity key.
      Chain analysts see only "some burner sent an encrypted blob
      to some recipient alias hash."

   d. Your IP address is hidden from the Octra RPC endpoint by
      mandatory Tor routing. The client refuses to submit messages
      if Tor is not reachable (unless you explicitly use
      --unsafe-clearnet, which disables mainnet contracts).

2. What 8mail does NOT guarantee during beta.

   a. Membership in the sealed-sender registry is gated.
      The deploy wallet (octGFAk...bbW, operated by 8mail ops)
      is the only caller authorized to add leaves to the
      registry's Merkle tree during beta. See spec §2.5.4.

   b. Ops funds your first burner wallets.

   c. A global passive adversary who can observe your network
      uplink AND the RPC endpoint simultaneously can deanonymize
      you through traffic correlation. See spec §2.5.3.

   d. Malware on your laptop defeats every guarantee above.

3. When these concessions end.

   The gated-registry concession is scoped to Phase 2 Beta and
   will be removed in Phase 3. Target: beta exit at end of M6.

4. Your consent.

   Type exactly:   I understand the beta concession
============================================================
"""

CONSENT_PHRASE = "I understand the beta concession"


@dataclass
class Identity:
    signing_key: signing.SigningKey
    verify_key_bytes: bytes              # 32 bytes — Ed25519 pubkey
    master_secret: bytes                 # 32 bytes — HKDF source
    alias_salt: bytes                    # 32 bytes — per-identity registry/alias salt

    @property
    def leaf_hex(self) -> str:
        return _merkle.leaf_for_bytes(self.verify_key_bytes, self.alias_salt)

    @property
    def alias_hash_hex(self) -> str:
        """Shareable pseudonym (64-char hex): what other testers send messages to."""
        from .envelope import recipient_alias_hash_hex
        return recipient_alias_hash_hex(self.verify_key_bytes, self.alias_salt)


def generate_identity() -> Identity:
    sk = signing.SigningKey.generate()
    return Identity(
        signing_key=sk,
        verify_key_bytes=bytes(sk.verify_key),
        master_secret=os.urandom(32),
        alias_salt=os.urandom(32),
    )


def _keyring_dir(home: Path) -> Path:
    return home / "keyring"


def save_identity(identity: Identity, home: Path) -> None:
    d = _keyring_dir(home)
    d.mkdir(parents=True, exist_ok=True)
    paths = {
        "identity.key": bytes(identity.signing_key),
        "master_secret": identity.master_secret,
        "alias_salt": identity.alias_salt,
        "identity.pub": identity.verify_key_bytes,
    }
    for name, data in paths.items():
        p = d / name
        p.write_bytes(data)
        os.chmod(p, 0o600)


def load_identity(home: Path) -> Identity:
    d = _keyring_dir(home)
    seed = (d / "identity.key").read_bytes()
    master = (d / "master_secret").read_bytes()
    salt = (d / "alias_salt").read_bytes()
    if len(seed) != 32 or len(master) != 32 or len(salt) != 32:
        raise ValueError("keyring files corrupted (expected 32 bytes each)")
    sk = signing.SigningKey(seed)
    return Identity(
        signing_key=sk,
        verify_key_bytes=bytes(sk.verify_key),
        master_secret=master,
        alias_salt=salt,
    )


# ─── Consent flow ─────────────────────────────────────────────────────────

def disclosure_sha256() -> str:
    return hashlib.sha256(DISCLOSURE_TEXT.encode("utf-8")).hexdigest()


@dataclass
class ConsentRecord:
    schema_version: int
    acknowledged_at: str
    tester_alias_hash: str
    disclosure_version: str
    disclosure_sha256: str
    phrase_entered: str
    client_version: str

    def to_dict(self) -> dict:
        return asdict(self)


def record_consent(
    home: Path,
    alias_hash_hex: str,
    phrase_entered: str,
    client_version: str,
) -> ConsentRecord:
    if phrase_entered != CONSENT_PHRASE:
        raise ValueError(
            f"consent phrase mismatch; expected exactly {CONSENT_PHRASE!r}"
        )
    rec = ConsentRecord(
        schema_version=1,
        acknowledged_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        tester_alias_hash=alias_hash_hex[:32],
        disclosure_version=DISCLOSURE_VERSION,
        disclosure_sha256=disclosure_sha256(),
        phrase_entered=phrase_entered,
        client_version=client_version,
    )
    path = home / "consent.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec.to_dict(), indent=2))
    os.chmod(path, 0o600)
    return rec


def load_consent(home: Path) -> ConsentRecord | None:
    path = home / "consent.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text())
    return ConsentRecord(**data)


def consent_is_current(home: Path) -> bool:
    rec = load_consent(home)
    if rec is None:
        return False
    return rec.disclosure_sha256 == disclosure_sha256()


def revoke_consent(home: Path) -> bool:
    """Delete consent + wipe local encrypted state. Returns True if anything was removed."""
    any_removed = False
    targets = [
        home / "consent.json",
        home / "keyring" / "identity.key",
        home / "keyring" / "master_secret",
        home / "keyring" / "alias_salt",
        home / "keyring" / "identity.pub",
        home / "nullifiers.db",
        home / "mirror" / "leaves.txt",
        home / "mirror" / "leaves.bin",
        home / "mirror" / "depth.txt",
        home / "mirror" / "root.hex",
        home / "mirror" / "root.bin",
        home / "state.json",
    ]
    for t in targets:
        if t.exists():
            t.unlink()
            any_removed = True
    return any_removed
