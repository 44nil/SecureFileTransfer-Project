"""End-to-end tests: a real client against a real server on loopback."""

import os

import pytest

from secure_transfer.protocol import TransferError


@pytest.mark.parametrize("tls", [True, False])
@pytest.mark.parametrize("size", [0, 1, 64 * 1024, 3_000_001])
def test_round_trip(start_server, connect, tmp_path, tls, size):
    client = connect(start_server(tls=tls), plain=not tls)
    content = os.urandom(size)
    source = tmp_path / "rapor son hali ğüş.bin"
    source.write_bytes(content)

    client.upload(str(source))
    path = client.download(source.name, str(tmp_path / "downloads"))

    with open(path, "rb") as file:
        assert file.read() == content


def test_content_that_looks_like_an_error_message(start_server, connect, tmp_path):
    # The original client treated any chunk starting with "ERROR" as a failure.
    client = connect(start_server())
    source = tmp_path / "log.txt"
    source.write_bytes(b"ERROR: this is ordinary file content")
    client.upload(str(source))
    path = client.download("log.txt", str(tmp_path / "downloads"))
    with open(path, "rb") as file:
        assert file.read() == source.read_bytes()


def test_progress_reaches_total(start_server, connect, tmp_path):
    source = tmp_path / "a.bin"
    source.write_bytes(os.urandom(200_000))
    calls = []
    connect(start_server()).upload(str(source), lambda done, total: calls.append((done, total)))
    assert calls[-1] == (200_000, 200_000)


def test_missing_file(start_server, connect, tmp_path):
    downloads = tmp_path / "downloads"
    with pytest.raises(TransferError, match="file_not_found"):
        connect(start_server()).download("missing.txt", str(downloads))
    assert list(downloads.iterdir()) == []


def test_users_cannot_read_each_others_files(start_server, connect, tmp_path):
    server = start_server()
    source = tmp_path / "private.txt"
    source.write_text("esra's file")
    connect(server, "esra").upload(str(source))
    with pytest.raises(TransferError, match="file_not_found"):
        connect(server, "eray").download("private.txt", str(tmp_path / "downloads"))
