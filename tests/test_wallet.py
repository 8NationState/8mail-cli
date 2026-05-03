from eightmail.wallet import Wallet


def test_generate_produces_valid_address():
    w = Wallet.generate()
    assert w.address.startswith("oct")
    # Octra addresses = "oct" + base58(sha256(pubkey)). Length varies with
    # leading digest zeros; ~45-48 chars empirically.
    assert 44 <= len(w.address) <= 50


def test_roundtrip_private_key(tmp_path):
    w = Wallet.generate()
    w.save(tmp_path)
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    w2 = Wallet.load(files[0])
    assert w.address == w2.address


def test_from_private_key_hex():
    w = Wallet.generate()
    hex_key = bytes(w._sk).hex()
    w2 = Wallet.from_private_key(hex_key)
    assert w.address == w2.address
