"""Tests for the autouse socket guard in tests/conftest.py."""
from __future__ import annotations

import socket
import tempfile
from pathlib import Path

import pytest


def test_socket_guard_blocks_non_loopback_ipv4():
    with pytest.raises(RuntimeError, match=r"test attempted a real network connection to 198\.51\.100\.1:80"):
        socket.create_connection(("198.51.100.1", 80), timeout=0.1)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        with pytest.raises(RuntimeError, match=r"test attempted a real network connection to 198\.51\.100\.1:80"):
            s.connect(("198.51.100.1", 80))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        with pytest.raises(RuntimeError, match=r"test attempted a real network connection to 198\.51\.100\.1:80"):
            s.connect_ex(("198.51.100.1", 80))


def test_socket_guard_blocks_non_loopback_hostnames_without_dns():
    for host in ("example.com", "localhost.evil.test", "0.0.0.0"):
        with pytest.raises(RuntimeError, match="test attempted a real network connection"):
            socket.create_connection((host, 80), timeout=0.1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            with pytest.raises(RuntimeError, match="test attempted a real network connection"):
                s.connect((host, 80))


def test_socket_guard_allows_loopback_tcp():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
            conn, _ = srv.accept()
            conn.close()
            assert cli.getpeername() == ("127.0.0.1", port)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
            cli.connect(("127.0.0.1", port))
            conn, _ = srv.accept()
            conn.close()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
            assert cli.connect_ex(("127.0.0.1", port)) == 0
            conn, _ = srv.accept()
            conn.close()

        with socket.create_connection(("localhost", port), timeout=2.0) as cli:
            conn, _ = srv.accept()
            conn.close()


def test_socket_guard_allows_ipv6_loopback_and_127_slash_8():
    from conftest import _is_loopback_host

    for host in ("127.0.0.1", "127.0.0.2", "127.255.255.254", "::1", "[::1]", "::ffff:127.0.0.1", "localhost", "LOCALHOST"):
        assert _is_loopback_host(host), f"expected loopback: {host!r}"
    for host in ("198.51.100.1", "8.8.8.8", "0.0.0.0", "::", "example.com", "localhost.localdomain", ""):
        assert not _is_loopback_host(host), f"expected non-loopback: {host!r}"

    try:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable in this environment")
    with srv:
        srv.listen(1)
        port = srv.getsockname()[1]
        with socket.create_connection(("::1", port), timeout=2.0):
            conn, _ = srv.accept()
            conn.close()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX unavailable")
def test_socket_guard_allows_af_unix():
    # Use a short path inside tempfile.TemporaryDirectory to stay under the
    # 104-byte sun_path limit on macOS.
    with tempfile.TemporaryDirectory(prefix="pv_") as d:
        sock_path = str(Path(d) / "s")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(sock_path)
            srv.listen(1)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.connect(sock_path)
                conn, _ = srv.accept()
                conn.close()


@pytest.mark.allow_network
def test_allow_network_marker_opts_out_of_socket_guard():
    assert not getattr(socket.create_connection, "_proviso_socket_guard", False)
    assert not getattr(socket.socket.connect, "_proviso_socket_guard", False)
    assert not getattr(socket.socket.connect_ex, "_proviso_socket_guard", False)
