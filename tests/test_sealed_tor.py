"""Tor wrapper fail-closed behavior."""
import socket
import pytest
from eightmail.sealed import tor


def test_tor_unreachable_when_nothing_listening():
    # Use an unlikely port
    assert tor.tor_reachable("127.0.0.1", 59999) is False


def test_require_tor_raises_when_unreachable():
    with pytest.raises(tor.TorUnavailableError):
        tor.require_tor("127.0.0.1", 59999)


def test_tor_session_builds_proxied_session():
    s = tor.tor_session("socks5h://127.0.0.1:9050", isolation_tag="test-tag")
    assert "socks5h://" in s.proxies["https"]
    assert "test-tag:x@" in s.proxies["https"]


def test_clearnet_session_has_no_proxy():
    s = tor.clearnet_session()
    assert s.proxies == {}
