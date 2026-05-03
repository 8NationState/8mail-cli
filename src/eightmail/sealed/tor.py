"""Tor SOCKS5 wrapper with fail-closed semantics.

Policy (spec §2.5.3 R4, R6): all sealed-send RPC traffic goes through
`socks5h://127.0.0.1:9050` by default. If Tor is unreachable, `require_tor()`
raises `TorUnavailableError` and the CLI exits with code 5. There is NO
silent clearnet fallback. A tester who wants clearnet must use the
`--unsafe-clearnet` flag in the CLI, which disables mainnet contracts.

`socks5h://` is used (not `socks5://`) so hostname resolution happens
through the Tor circuit (R6: no DNS leaks to the local resolver).
"""

from __future__ import annotations

import socket

import requests


DEFAULT_PROXY = "socks5h://127.0.0.1:9050"
TOR_EXIT_UNAVAILABLE = 5


class TorUnavailableError(RuntimeError):
    """Raised when Tor SOCKS5 proxy is not reachable. Maps to CLI exit code 5."""


def tor_reachable(proxy_host: str = "127.0.0.1", proxy_port: int = 9050, timeout: float = 3.0) -> bool:
    """TCP connect probe to the local Tor SOCKS5 daemon."""
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def require_tor(proxy_host: str = "127.0.0.1", proxy_port: int = 9050) -> None:
    """Raise TorUnavailableError if the SOCKS5 proxy is not reachable."""
    if not tor_reachable(proxy_host, proxy_port):
        raise TorUnavailableError(
            f"Tor SOCKS5 proxy at {proxy_host}:{proxy_port} is unreachable. "
            "Start Tor before using sealed commands, or pass --unsafe-clearnet "
            "to disable mainnet contracts and use clearnet for testing."
        )


def tor_session(
    proxy_url: str = DEFAULT_PROXY,
    isolation_tag: str | None = None,
    timeout: float = 30.0,
) -> requests.Session:
    """Return a `requests.Session` routed through Tor.

    `isolation_tag` forces a distinct Tor circuit by tagging the SOCKS5 username
    (R5: circuit isolation per recipient). Tor's stream-isolation feature keys
    circuit reuse on (username, password), so passing distinct tags guarantees
    distinct circuits.
    """
    session = requests.Session()
    if isolation_tag is not None:
        # socks5h://user:pass@host:port
        if "://" not in proxy_url:
            raise ValueError("proxy_url must include scheme")
        scheme, rest = proxy_url.split("://", 1)
        url = f"{scheme}://{isolation_tag}:x@{rest}"
    else:
        url = proxy_url
    session.proxies = {"http": url, "https": url}
    # requests' default timeout is None; we propagate via a hook.
    session.request = _with_default_timeout(session.request, timeout)  # type: ignore[method-assign]
    return session


def _with_default_timeout(fn, default_timeout):
    def wrapped(method, url, **kwargs):
        kwargs.setdefault("timeout", default_timeout)
        return fn(method, url, **kwargs)
    return wrapped


def clearnet_session(timeout: float = 30.0) -> requests.Session:
    """Session WITHOUT Tor, for `--unsafe-clearnet` testnet/local-devnet use only.

    Calling this for mainnet contracts is a policy violation; the CLI enforces
    that by rejecting mainnet contract addresses when clearnet is in use.
    """
    session = requests.Session()
    session.request = _with_default_timeout(session.request, timeout)  # type: ignore[method-assign]
    return session
