"""CLI surface tests for `8mail sealed *`.

Covers click wiring, arg validation, and exit codes per spec §9. Heavier flow
tests (send, recv, sync-registry) live in separate integration modules; these
tests validate command-surface contract only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from eightmail.__main__ import cli


@pytest.fixture()
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def run(args: list[str]) -> tuple[int, str]:
    runner = CliRunner()
    result = runner.invoke(cli, args, catch_exceptions=False)
    return result.exit_code, result.output


# ─────────────────────────────────────────────────────────────────────────
# surface
# ─────────────────────────────────────────────────────────────────────────


def test_top_level_lists_sealed_group() -> None:
    code, out = run(["--help"])
    assert code == 0
    assert "sealed" in out


def test_sealed_group_lists_spec_subcommands() -> None:
    code, out = run(["sealed", "--help"])
    assert code == 0
    for sub in ("register", "sync-registry", "send", "recv", "rotate", "status", "doctor"):
        assert sub in out, f"missing subcommand: {sub}"


def test_sealed_register_help_shows_required_args() -> None:
    code, out = run(["sealed", "register", "--help"])
    assert code == 0
    assert "--pubkey" in out
    assert "--salt" in out


def test_sealed_send_help_shows_required_args() -> None:
    code, out = run(["sealed", "send", "--help"])
    assert code == 0
    assert "--to" in out
    assert "--message" in out
    assert "--size-class" in out


# ─────────────────────────────────────────────────────────────────────────
# exit codes per spec §9.1
# ─────────────────────────────────────────────────────────────────────────


def test_register_rejects_non_hex_pubkey(isolated_home: Path, tmp_path: Path) -> None:
    # Bootstrap minimal config so _require_config does not short-circuit.
    import tomli_w
    cfg_dir = isolated_home / ".8mail"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.toml").write_text(
        tomli_w.dumps(
            {
                "network": {"rpc_url": "http://127.0.0.1:18080/rpc", "chain_id": "octra-mainnet"},
                "contract": {"address": "oct0"},
                "sealed": {
                    "address": "oct0",
                    "tree_depth": 16,
                    "fee_per_send_ou": 50000,
                    "tor_socks": "socks5h://127.0.0.1:9050",
                    "size_classes": "256,1024,4096",
                },
                "wallet": {"address": "oct0"},
            }
        )
    )
    code, out = run(
        ["sealed", "register", "--pubkey", "not-hex", "--salt", "00" * 32]
    )
    assert code == 2, f"expected exit 2 (user error), got {code}\noutput: {out}"


def test_sealed_register_produces_leaf_and_package(
    isolated_home: Path,
) -> None:
    import tomli_w
    cfg_dir = isolated_home / ".8mail"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.toml").write_text(
        tomli_w.dumps(
            {
                "network": {"rpc_url": "http://127.0.0.1:18080/rpc", "chain_id": "octra-mainnet"},
                "contract": {"address": "oct0"},
                "sealed": {
                    "address": "oct_sealed_contract",
                    "tree_depth": 16,
                    "fee_per_send_ou": 50000,
                    "tor_socks": "socks5h://127.0.0.1:9050",
                    "size_classes": "256,1024,4096",
                },
                "wallet": {"address": "oct0"},
            }
        )
    )
    pubkey = "ab" * 32
    salt = "cd" * 32
    code, out = run(
        ["sealed", "--json", "register", "--pubkey", pubkey, "--salt", salt]
    )
    assert code == 0, f"expected success, got exit {code}\n{out}"
    # Parse the final JSON line emitted by --json output.
    lines = [l for l in out.strip().splitlines() if l.strip().startswith("{")]
    assert lines, f"no JSON payload in output: {out!r}"
    payload = json.loads(lines[-1])
    assert payload["ok"] is True
    assert payload["code"] == 0
    assert len(payload["data"]["leaf"]) == 64
    # Package file written.
    pkg = Path(payload["data"]["package_path"])
    assert pkg.exists()
    data = json.loads(pkg.read_text())
    assert data["pubkey"] == pubkey
    assert data["salt"] == salt
    assert data["contract"] == "oct_sealed_contract"
    assert len(data["leaf"]) == 64


# ─────────────────────────────────────────────────────────────────────────
# legacy deprecation paths (spec: keep URLs live, point to new commands)
# ─────────────────────────────────────────────────────────────────────────


def test_legacy_register_is_deprecated() -> None:
    code, out = run(["register", "alice"])
    assert code == 2
    assert "sealed register" in out


def test_legacy_send_is_deprecated() -> None:
    code, out = run(["send", "alice", "hi"])
    assert code == 2
    assert "sealed send" in out


def test_legacy_inbox_is_deprecated() -> None:
    code, out = run(["inbox"])
    assert code == 2
    assert "sealed recv" in out


# ─────────────────────────────────────────────────────────────────────────
# JSON logger (spec §9.9) sanity
# ─────────────────────────────────────────────────────────────────────────


def _reset_logger() -> None:
    import logging
    from eightmail.commands import _exit as _exit_mod

    logger = logging.getLogger("eightmail.sealed")
    for h in list(logger.handlers):
        h.close()
        logger.removeHandler(h)
    if hasattr(logger, "_8mail_configured"):
        delattr(logger, "_8mail_configured")


def test_json_logger_writes_jsonlines(isolated_home: Path) -> None:
    _reset_logger()
    from eightmail.commands._exit import log_event

    log_event("test.event", foo="bar", num=1)
    log_file = isolated_home / ".8mail" / "logs" / "sealed.log"
    assert log_file.exists()
    lines = [l for l in log_file.read_text().splitlines() if l.strip()]
    assert lines, "log file empty"
    last = json.loads(lines[-1])
    assert last["event"] == "test.event"
    assert last["foo"] == "bar"
    assert last["num"] == 1


def test_json_logger_strips_plaintext(isolated_home: Path) -> None:
    _reset_logger()
    from eightmail.commands._exit import log_event

    log_event("test.redact", plaintext="SECRET", message="SECRET", body="SECRET", safe="ok")
    log_file = isolated_home / ".8mail" / "logs" / "sealed.log"
    last = json.loads([l for l in log_file.read_text().splitlines() if l.strip()][-1])
    assert "plaintext" not in last
    assert "body" not in last
    # `message` field is also forbidden; the `event` label itself is fine.
    assert last.get("safe") == "ok"
