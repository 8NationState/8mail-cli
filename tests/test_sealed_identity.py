"""Identity + consent flow."""
import os
import pytest
from eightmail.sealed import identity


def test_identity_generate_and_persist(tmp_path):
    ident = identity.generate_identity()
    assert len(ident.verify_key_bytes) == 32
    assert len(ident.master_secret) == 32
    assert len(ident.alias_salt) == 32
    assert len(ident.leaf) == 32
    assert len(ident.alias_hash) == 32

    identity.save_identity(ident, tmp_path)
    reloaded = identity.load_identity(tmp_path)
    assert reloaded.verify_key_bytes == ident.verify_key_bytes
    assert reloaded.master_secret == ident.master_secret
    assert reloaded.alias_salt == ident.alias_salt
    assert reloaded.leaf == ident.leaf


def test_consent_flow(tmp_path):
    assert identity.consent_is_current(tmp_path) is False
    with pytest.raises(ValueError):
        identity.record_consent(tmp_path, alias_hash_hex="a"*32, phrase_entered="nope",
                                client_version="0.2.0")
    rec = identity.record_consent(
        tmp_path,
        alias_hash_hex="ab"*16,
        phrase_entered=identity.CONSENT_PHRASE,
        client_version="0.2.0",
    )
    assert rec.disclosure_sha256 == identity.disclosure_sha256()
    assert identity.consent_is_current(tmp_path) is True

    # revoke wipes consent + keyring
    ident = identity.generate_identity()
    identity.save_identity(ident, tmp_path)
    assert (tmp_path / "keyring" / "identity.key").exists()
    removed = identity.revoke_consent(tmp_path)
    assert removed is True
    assert not (tmp_path / "consent.json").exists()
    assert not (tmp_path / "keyring" / "identity.key").exists()


def test_disclosure_is_stable():
    """Disclosure hash is a versioning anchor — changing the text invalidates all consents."""
    h1 = identity.disclosure_sha256()
    h2 = identity.disclosure_sha256()
    assert h1 == h2
    assert len(h1) == 64  # hex sha256
