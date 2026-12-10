"""Wire protocol shared by the client and the server.

Control messages are single-line JSON objects ending in a newline. File
contents follow as raw bytes whose exact length was announced beforehand, so a
dropped connection can never be mistaken for the end of a file.
"""

import hashlib
import json
import os
import re
import tempfile
import time

MAX_LINE = 4096
CHUNK_SIZE = 64 * 1024

_SHA256 = re.compile(r"[0-9a-f]{64}")
_FORBIDDEN_IN_NAME = re.compile(r'[\x00-\x1f\x7f/\\:*?"<>|]')


class TransferError(Exception):
    """An expected failure. `code` is sent to the peer and is stable."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Channel:
    """Buffered line and byte reader on top of a socket."""

    def __init__(self, sock):
        self.sock = sock
        self._buffer = bytearray()

    def send(self, **message):
        self.sock.sendall(json.dumps(message).encode() + b"\n")

    def receive(self, deadline=None):
        """Read one message. `deadline` is a time.monotonic() value."""
        while b"\n" not in self._buffer:
            if len(self._buffer) > MAX_LINE:
                raise TransferError("message_too_long")
            if deadline is not None and time.monotonic() > deadline:
                raise TransferError("timeout")
            data = self.sock.recv(MAX_LINE)
            if not data:
                raise TransferError("connection_closed")
            self._buffer += data
        line, _, rest = bytes(self._buffer).partition(b"\n")
        self._buffer = bytearray(rest)
        if len(line) > MAX_LINE:
            raise TransferError("message_too_long")
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            raise TransferError("invalid_message") from None
        if not isinstance(message, dict):
            raise TransferError("invalid_message")
        return message

    def read_bytes(self, size):
        """Yield exactly `size` bytes in chunks."""
        remaining = size
        while remaining:
            if self._buffer:
                data = bytes(self._buffer[:remaining])
                del self._buffer[: len(data)]
            else:
                data = self.sock.recv(min(CHUNK_SIZE, remaining))
                if not data:
                    raise TransferError("connection_closed")
            remaining -= len(data)
            yield data


def check_filename(name):
    """Accept a plain file name only. Anything path-like is rejected."""
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or name.startswith(".")
        or name.endswith(".")
        or _FORBIDDEN_IN_NAME.search(name)
    ):
        raise TransferError("invalid_filename")
    try:
        encoded = name.encode()
    except UnicodeEncodeError:
        raise TransferError("invalid_filename") from None
    if len(encoded) > 200:
        raise TransferError("invalid_filename")
    return name


def check_size(size, maximum):
    if type(size) is not int or size < 0:
        raise TransferError("invalid_size")
    if size > maximum:
        raise TransferError("file_too_large")
    return size


def check_digest(digest):
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise TransferError("invalid_digest")
    return digest


def send_file(channel, file, size, progress=None):
    """Send exactly `size` bytes, even if the file grows meanwhile."""
    sent = 0
    while sent < size:
        data = file.read(min(CHUNK_SIZE, size - sent))
        if not data:
            raise TransferError("file_changed")
        channel.sock.sendall(data)
        sent += len(data)
        if progress:
            progress(sent, size)


def receive_file(channel, target, size, digest, progress=None):
    """Store an incoming file, but only if its SHA-256 matches.

    Data goes to a temporary file first and is renamed into place after
    verification, so `target` is never partial or corrupted.
    """
    fd, temporary = tempfile.mkstemp(prefix=".incoming-", dir=os.path.dirname(target))
    try:
        sha256 = hashlib.sha256()
        received = 0
        with os.fdopen(fd, "wb") as file:
            for data in channel.read_bytes(size):
                file.write(data)
                sha256.update(data)
                received += len(data)
                if progress:
                    progress(received, size)
        if sha256.hexdigest() != digest:
            raise TransferError("digest_mismatch")
        os.replace(temporary, target)
    except BaseException:
        os.unlink(temporary)
        raise


def file_digest(file):
    """Hash an open file and rewind it."""
    sha256 = hashlib.sha256()
    for data in iter(lambda: file.read(CHUNK_SIZE), b""):
        sha256.update(data)
    file.seek(0)
    return sha256.hexdigest()
