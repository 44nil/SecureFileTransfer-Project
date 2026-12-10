"""One test per weakness found in the original version's security assessment."""

import hashlib
import logging
import os
import socket
import ssl
import stat
import time

import pytest
from conftest import PASSWORD

from secure_transfer import certs
from secure_transfer.auth import LoginThrottle, UserStore
from secure_transfer.client import Client
from secure_transfer.protocol import Channel, TransferError, check_filename
from secure_transfer.server import Server

EMPTY = hashlib.sha256(b"").hexdigest()


def raw_login(client):
    """Log in without the client's own validation, as an attacker would."""
    return client._login(client._connect())


def stored_files(tmp_path):
    return [p for p in (tmp_path / "storage").rglob("*") if p.is_file()]


# 1. Certificate verification


def test_client_rejects_an_untrusted_certificate(start_server, connect):
    with pytest.raises(ssl.SSLCertVerificationError):
        connect(start_server(), cafile=None).download("a.txt")


def test_client_rejects_an_impostor_server(start_server, connect, tmp_path):
    # Same host name, different key: what a man in the middle would present.
    other, key = str(tmp_path / "other.pem"), str(tmp_path / "other-key.pem")
    certs.create(other, key)
    with pytest.raises(ssl.SSLCertVerificationError):
        connect(start_server(), cafile=other).download("a.txt")


def test_client_rejects_a_certificate_for_another_host(start_server, tmp_path, users):
    from secure_transfer.server import server_context

    cert, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    certs.create(cert, key, hosts=["files.example.com"])
    server = start_server()
    server.context = server_context(cert, key)
    with pytest.raises(ssl.SSLCertVerificationError):
        Client("localhost", server.address[1], "esra", PASSWORD, cafile=cert).download("a.txt")


def test_plain_tcp_is_refused_off_loopback(users, tmp_path):
    with pytest.raises(ValueError):
        Server(users, str(tmp_path), host="0.0.0.0", port=0)
    with pytest.raises(ValueError):
        Client("192.0.2.1", 5002, "esra", PASSWORD, plain=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_private_files_are_readable_by_owner_only(certificate, users):
    for path in (certificate[1], users.path):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# 2. Password storage


def test_passwords_are_hashed_and_salted(users):
    with open(users.path, encoding="utf-8") as file:
        assert PASSWORD not in file.read()
    assert users.users["esra"]["hash"] != users.users["eray"]["hash"]


def test_wrong_password_and_unknown_user_get_the_same_answer(start_server, connect):
    server = start_server()
    for username, password in (("esra", "wrong password"), ("nobody", PASSWORD)):
        with pytest.raises(TransferError, match="^login_failed$"):
            connect(server, username, password).download("a.txt")


def test_login_is_required(start_server, connect):
    channel = Channel(connect(start_server())._connect())
    channel.send(op="download", name="a.txt")
    assert channel.receive() == {"ok": False, "error": "login_required"}


def test_store_rejects_bad_usernames_and_short_passwords(tmp_path):
    store = UserStore(str(tmp_path / "u.json"))
    with pytest.raises(ValueError):
        store.add("../esra", PASSWORD)
    with pytest.raises(ValueError):
        store.add("esra", "1234")


# 3. Path traversal


@pytest.mark.parametrize("name", [
    "../users.json", "/etc/passwd", "..", ".", "", "a/b", "..\\a", "C:a", ".hidden",
    "a\x00b", "a\nb", " a", "\ud800", "x" * 201, None, 5, ["a"],
])
def test_server_rejects_unsafe_names(start_server, connect, tmp_path, name):
    server = start_server()
    before = {p for p in tmp_path.rglob("*") if p.is_file()}
    for request in ({"op": "upload", "name": name, "size": 0, "sha256": EMPTY},
                    {"op": "download", "name": name}):
        channel = raw_login(connect(server))
        channel.send(**request)
        assert channel.receive() == {"ok": False, "error": "invalid_filename"}
    assert {p for p in tmp_path.rglob("*") if p.is_file()} == before


def test_ordinary_names_are_accepted():
    for name in ("rapor.pdf", "ödev 1 (son).docx", "archive.tar.gz", "a..b"):
        assert check_filename(name) == name


# 4. Brute force


def test_repeated_failures_block_even_the_right_password(start_server, connect):
    server = start_server(throttle=LoginThrottle(limit=3))
    for _ in range(3):
        with pytest.raises(TransferError, match="login_failed"):
            connect(server, password="wrong password").download("a.txt")
    with pytest.raises(TransferError, match="too_many_attempts"):
        connect(server).download("a.txt")


def test_block_expires_and_success_resets_the_count():
    now = [0.0]
    throttle = LoginThrottle(limit=2, window=60, clock=lambda: now[0])
    assert throttle.start_attempt("a") and throttle.start_attempt("a")
    assert not throttle.start_attempt("a")
    assert throttle.start_attempt("b")
    now[0] = 61
    assert throttle.start_attempt("a")
    throttle.succeeded("a")
    assert throttle.start_attempt("a") and throttle.start_attempt("a")


# 5. File size and integrity


@pytest.mark.parametrize("size, error", [
    (1001, "file_too_large"), (-1, "invalid_size"), ("10", "invalid_size"),
    (True, "invalid_size"), (1.5, "invalid_size"), (None, "invalid_size"),
])
def test_server_rejects_bad_sizes(start_server, connect, size, error):
    channel = raw_login(connect(start_server(max_file_size=1000)))
    channel.send(op="upload", name="a.bin", size=size, sha256=EMPTY)
    assert channel.receive() == {"ok": False, "error": error}


def test_corrupted_upload_is_not_stored(start_server, connect, tmp_path):
    channel = raw_login(connect(start_server()))
    channel.send(op="upload", name="a.bin", size=4, sha256=hashlib.sha256(b"good").hexdigest())
    assert channel.receive()["ok"]
    channel.sock.sendall(b"evil")
    assert channel.receive() == {"ok": False, "error": "digest_mismatch"}
    assert stored_files(tmp_path) == []


def test_interrupted_upload_keeps_the_previous_version(start_server, connect, tmp_path):
    client = connect(start_server())
    source = tmp_path / "a.bin"
    source.write_bytes(b"first version")
    client.upload(str(source))

    channel = raw_login(client)
    channel.send(op="upload", name="a.bin", size=1000, sha256=EMPTY)
    assert channel.receive()["ok"]
    channel.sock.sendall(b"partial")
    channel.sock.close()

    deadline = time.monotonic() + 5
    while len(stored_files(tmp_path)) != 1 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert [p.read_bytes() for p in stored_files(tmp_path)] == [b"first version"]


# 6. Logging


def test_passwords_never_reach_the_log(start_server, connect, caplog):
    caplog.set_level(logging.DEBUG)
    server = start_server()
    for password in (PASSWORD, "wrong password"):
        with pytest.raises(TransferError):
            connect(server, password=password).download("missing.txt")
    assert "login_failed" in caplog.text
    assert PASSWORD not in caplog.text and "wrong password" not in caplog.text


# 7. Denial of service


def test_silent_client_does_not_block_others(start_server, connect, tmp_path):
    # The original server handled one connection at a time, handshake included.
    server = start_server()
    source = tmp_path / "a.bin"
    source.write_bytes(b"data")
    with socket.create_connection(server.address):
        connect(server).upload(str(source))


def test_silent_client_is_disconnected(start_server):
    server = start_server(login_timeout=0.2)
    with socket.create_connection(server.address, timeout=5) as sock:
        assert sock.recv(1) == b""


def test_connection_limit(start_server, connect):
    server = start_server(max_connections=1)
    with socket.create_connection(server.address):
        time.sleep(0.1)
        with pytest.raises(OSError):
            connect(server).download("a.txt")


@pytest.mark.parametrize("data, error", [
    (b"x" * 10_000, "message_too_long"),
    (b"not json\n", "invalid_message"),
    (b"[]\n", "invalid_message"),
    (b"[" * 4000 + b"\n", "invalid_message"),
])
def test_malformed_messages(start_server, connect, data, error):
    channel = Channel(connect(start_server())._connect())
    channel.sock.sendall(data)
    assert channel.receive() == {"ok": False, "error": error}


# The client must not trust the server either


def test_client_rejects_a_corrupted_download(start_server, connect, tmp_path, monkeypatch):
    client = connect(start_server())
    source = tmp_path / "a.bin"
    source.write_bytes(b"original")
    client.upload(str(source))
    next(p for p in stored_files(tmp_path)).write_bytes(b"tampered")
    monkeypatch.setattr("secure_transfer.server.file_digest",
                        lambda file: hashlib.sha256(b"original").hexdigest())
    downloads = tmp_path / "downloads"
    with pytest.raises(TransferError, match="digest_mismatch"):
        client.download("a.bin", str(downloads))
    assert list(downloads.iterdir()) == []
