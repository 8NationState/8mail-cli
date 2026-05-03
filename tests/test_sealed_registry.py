"""Registry client: local tree reconstruction matches fake-RPC chain state (hex-native)."""
import os

import pytest

from eightmail.sealed import merkle, registry_client


def _rand_hex() -> str:
    return os.urandom(32).hex()


def test_sync_registry_roundtrip(tmp_path):
    """Simulate RPC returning leaves + root; client rebuilds tree and matches."""
    true_tree = merkle.MerkleTree(depth=4)
    true_leaves = [_rand_hex() for _ in range(5)]
    for leaf in true_leaves:
        true_tree.append(leaf)
    true_root = true_tree.root()

    def fake_rpc_call_view(method, args):
        if method == "current_root":
            return true_root
        if method == "current_member_count":
            return len(true_leaves)
        if method == "get_leaf":
            return true_leaves[args[0]]
        raise ValueError(method)

    snapshot = registry_client.sync_registry(
        fake_rpc_call_view, tmp_path / "mirror", depth=4
    )
    assert snapshot.root_hex == true_root
    assert snapshot.member_count == 5
    assert snapshot.leaves_hex == true_leaves


def test_drift_detection(tmp_path):
    """If RPC reports a root that doesn't match the reconstructed tree, raise."""
    true_leaves = [_rand_hex() for _ in range(3)]
    bogus_root = _rand_hex()

    def lying_rpc(method, args):
        if method == "current_root":
            return bogus_root
        if method == "current_member_count":
            return len(true_leaves)
        if method == "get_leaf":
            return true_leaves[args[0]]
        raise ValueError(method)

    with pytest.raises(registry_client.DriftDetectedError):
        registry_client.sync_registry(lying_rpc, tmp_path / "mirror", depth=4)


def test_verify_root_across_sources_agreement():
    r = _rand_hex()
    assert registry_client.verify_root_across_sources([lambda: r, lambda: r, lambda: r]) == r


def test_verify_root_across_sources_disagreement():
    with pytest.raises(registry_client.DriftDetectedError):
        registry_client.verify_root_across_sources(
            [lambda: "01" * 32, lambda: "02" * 32]
        )
