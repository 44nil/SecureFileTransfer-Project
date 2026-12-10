"""File transfer client, usable as a library or from the command line."""

import argparse
import getpass
import os
import socket
import ssl
import sys

from .protocol import (
    Channel,
    TransferError,
    check_digest,
    check_filename,
    check_size,
    file_digest,
    receive_file,
    send_file,
)
from .server import is_loopback

MAX_DOWNLOAD_SIZE = 1024 * 1024 * 1024


class Client:
    """One login and one transfer per connection.

    `cafile` is the certificate to trust; None means the system's trusted CAs.
    """

    def __init__(self, host, port, username, password, cafile=None, plain=False, timeout=30.0):
        if plain and not is_loopback(host):
            raise ValueError("plain TCP would expose the password; use it on loopback only")
        self.address = (host, port)
        self.credentials = {"username": username, "password": password}
        self.timeout = timeout
        self.context = None
        if not plain:
            # Verifies both the certificate chain and the host name.
            self.context = ssl.create_default_context(cafile=cafile)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_2

    def _connect(self):
        sock = socket.create_connection(self.address, timeout=self.timeout)
        if self.context is None:
            return sock
        try:
            return self.context.wrap_socket(sock, server_hostname=self.address[0])
        except BaseException:
            sock.close()
            raise

    @staticmethod
    def _expect_ok(channel):
        reply = channel.receive()
        if reply.get("ok") is not True:
            raise TransferError(str(reply.get("error", "invalid_message")))
        return reply

    def _login(self, sock):
        channel = Channel(sock)
        channel.send(op="login", **self.credentials)
        self._expect_ok(channel)
        return channel

    def upload(self, path, progress=None):
        """Upload a file; returns its SHA-256 once the server confirms it."""
        name = check_filename(os.path.basename(path))
        with open(path, "rb") as file:
            size = os.fstat(file.fileno()).st_size
            digest = file_digest(file)
            with self._connect() as sock:
                channel = self._login(sock)
                channel.send(op="upload", name=name, size=size, sha256=digest)
                self._expect_ok(channel)
                send_file(channel, file, size, progress)
                self._expect_ok(channel)
        return digest

    def download(self, name, directory="downloads", progress=None):
        """Download a file; returns its path once its SHA-256 is verified."""
        target = os.path.join(directory, check_filename(name))
        os.makedirs(directory, exist_ok=True)
        with self._connect() as sock:
            channel = self._login(sock)
            channel.send(op="download", name=name)
            reply = self._expect_ok(channel)
            size = check_size(reply.get("size"), MAX_DOWNLOAD_SIZE)
            digest = check_digest(reply.get("sha256"))
            receive_file(channel, target, size, digest, progress)
        return target


def main():
    parser = argparse.ArgumentParser(description="Upload or download a file.")
    parser.add_argument("operation", choices=["upload", "download"])
    parser.add_argument("file")
    parser.add_argument("--user", required=True)
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--ca", help="certificate to trust (default: system CAs)")
    parser.add_argument("--plain", action="store_true", help="disable TLS, loopback only")
    args = parser.parse_args()
    password = getpass.getpass("Password: ")
    try:
        client = Client(args.host, args.port, args.user, password, args.ca, args.plain)
        if args.operation == "upload":
            print("Uploaded and verified, SHA-256:", client.upload(args.file))
        else:
            print("Downloaded and verified:", client.download(args.file))
    except (TransferError, OSError, ValueError) as error:
        sys.exit(f"Failed: {error}")


if __name__ == "__main__":
    main()
