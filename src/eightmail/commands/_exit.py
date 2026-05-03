"""Shared CLI concerns: exit codes and JSON-line logging (spec §9.1 + §9.9).

Exit code convention mandated by spec §9.1:
    0 success
    2 user error
    3 network error
    4 cryptographic error
    5 anti-compellability violation (e.g. Tor unavailable when required)
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Exit code constants.
EXIT_OK = 0
EXIT_USER_ERROR = 2
EXIT_NETWORK = 3
EXIT_CRYPTO = 4
EXIT_ANTICOMPEL = 5


class SealedCLIError(Exception):
    """Base class for sealed-CLI errors carrying an exit code."""

    exit_code: int = EXIT_USER_ERROR

    def __init__(self, message: str, exit_code: int | None = None) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class UserError(SealedCLIError):
    exit_code = EXIT_USER_ERROR


class NetworkError(SealedCLIError):
    exit_code = EXIT_NETWORK


class CryptoError(SealedCLIError):
    exit_code = EXIT_CRYPTO


class AntiCompelError(SealedCLIError):
    exit_code = EXIT_ANTICOMPEL


# ─────────────────────────────────────────────────────────────────────────
# JSON-line logger (spec §9.9)
# ─────────────────────────────────────────────────────────────────────────


_LOGGER_NAME = "eightmail.sealed"


class _JSONLineFormatter(logging.Formatter):
    """Serialize each record as a single JSON line.

    Spec §9.9: each sealed-send attempt must log epoch, msg_counter,
    alias hash, txid, Tor status, inclusion result. No plaintext.
    """

    def format(self, record: logging.LogRecord) -> str:  # noqa: D401
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "event": record.getMessage(),
        }
        # Attach structured fields stashed on the record.
        extra = getattr(record, "sealed_fields", None)
        if isinstance(extra, dict):
            # Defensive: never log plaintext.
            for forbidden in ("plaintext", "message", "body"):
                extra.pop(forbidden, None)
            payload.update(extra)
        return json.dumps(payload, separators=(",", ":"), default=str)


def get_logger(log_dir: Path | None = None) -> logging.Logger:
    """Return a configured JSON-line logger. Idempotent.

    Writes daily-rotated `sealed.log` to `log_dir` (default ``~/.8mail/logs``).
    """

    logger = logging.getLogger(_LOGGER_NAME)
    if getattr(logger, "_8mail_configured", False):
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False

    target_dir = (log_dir or Path.home() / ".8mail" / "logs").expanduser()
    target_dir.mkdir(parents=True, exist_ok=True)

    handler = logging.handlers.TimedRotatingFileHandler(
        filename=target_dir / "sealed.log",
        when="midnight",
        backupCount=14,
        encoding="utf-8",
        utc=True,
    )
    handler.setFormatter(_JSONLineFormatter())
    logger.addHandler(handler)
    logger._8mail_configured = True  # type: ignore[attr-defined]
    return logger


def log_event(event: str, **fields: Any) -> None:
    """Emit a structured event. Never pass plaintext; spec §9.9 forbids it."""

    logger = get_logger()
    logger.info(event, extra={"sealed_fields": fields})


@dataclass
class ExitResult:
    """Structured summary emitted to stdout for machine-readable CLI output."""

    ok: bool
    code: int
    message: str
    data: dict[str, Any] | None = None

    def as_json(self) -> str:
        payload = {"ok": self.ok, "code": self.code, "message": self.message}
        if self.data is not None:
            payload["data"] = self.data
        return json.dumps(payload, separators=(",", ":"), default=str)


def die(error: SealedCLIError, *, json_output: bool = False) -> None:
    """Print a framed error and exit with the error's exit code."""

    if json_output:
        print(ExitResult(ok=False, code=error.exit_code, message=str(error)).as_json())
    else:
        print(f"[sealed] error: {error}", file=sys.stderr)
    log_event("cli.error", exit_code=error.exit_code, error=str(error))
    sys.exit(error.exit_code)
