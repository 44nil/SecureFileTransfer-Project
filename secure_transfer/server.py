"""File transfer server: TLS by default, plain TCP only on loopback."""

import argparse
import ipaddress
import logging
import os
import socket
import ssl
import threading
import time

from .auth import LoginThrottle, UserStore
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

log = logging.getLogger("secure_transfer.server")

MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_CONNECTIONS = 20
LOGIN_TIMEOUT = 10.0
IDLE_TIMEOUT = 30.0


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def server_context(certfile, keyfile):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile, keyfile)
    return context


class Server:
    def __init__(self, users, storage, host="127.0.0.1", port=5001, context=None,
                 max_file_size=MAX_FILE_SIZE, max_connections=MAX_CONNECTIONS,
                 throttle=None, login_timeout=LOGIN_TIMEOUT):
        if context is None and not is_loopback(host):
            raise ValueError("plain TCP would expose passwords; use it on loopback only")
        self.users = users
        self.storage = storage
        self.context = context
        self.max_file_size = max_file_size
        self.throttle = throttle or LoginThrottle()
        self.login_timeout = login_timeout
        self._slots = threading.BoundedSemaphore(max_connections)
        self._listener = socket.create_server((host, port))
        self.address = self._listener.getsockname()

    def serve_forever(self):
        while True:
            try:
                sock, peer = self._listener.accept()
            except OSError:
                if self._listener.fileno() == -1:
                    return  # closed by close()
                log.exception("accept failed")
                time.sleep(0.1)
                continue
            if not self._slots.acquire(blocking=False):
                log.warning("%s refused: too many connections", peer[0])
                sock.close()
                continue
            threading.Thread(target=self._run, args=(sock, peer[0]), daemon=True).start()

    def close(self):
        # shutdown() wakes a blocked accept() on Linux; macOS raises instead.
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._listener.close()

    def _run(self, sock, address):
        try:
            with sock:
                sock.settimeout(self.login_timeout)
                # The handshake runs here, in the worker thread, so one stalled
                # client cannot block everyone else.
                if self.context:
                    with self.context.wrap_socket(sock, server_side=True) as tls:
                        self._handle(tls, address)
                else:
                    self._handle(sock, address)
        except OSError as error:  # includes ssl.SSLError and timeouts
            log.info("%s disconnected: %s", address, error)
        except Exception:
            log.exception("%s: unexpected error", address)
        finally:
            self._slots.release()

    def _handle(self, sock, address):
        channel = Channel(sock)
        try:
            username = self._login(channel, address)
            sock.settimeout(IDLE_TIMEOUT)
            request = channel.receive()
            operation = request.get("op")
            if operation == "upload":
                self._upload(channel, username, request)
            elif operation == "download":
                self._download(channel, username, request)
            else:
                raise TransferError("unknown_operation")
        except TransferError as error:
            log.warning("%s: %s", address, error.code)
            channel.send(ok=False, error=error.code)

    def _login(self, channel, address):
        request = channel.receive(deadline=time.monotonic() + self.login_timeout)
        if request.get("op") != "login":
            raise TransferError("login_required")
        if not self.throttle.start_attempt(address):
            raise TransferError("too_many_attempts")
        username = request.get("username")
        if not self.users.verify(username, request.get("password")):
            raise TransferError("login_failed")
        self.throttle.succeeded(address)
        log.info("%s logged in as %s", address, username)
        channel.send(ok=True)
        return username

    def _path(self, username, filename):
        # Each user has a separate folder. Usernames are restricted to
        # [a-z0-9_-] when they are created.
        directory = os.path.join(self.storage, username)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        return os.path.join(directory, check_filename(filename))

    def _upload(self, channel, username, request):
        path = self._path(username, request.get("name"))
        size = check_size(request.get("size"), self.max_file_size)
        digest = check_digest(request.get("sha256"))
        channel.send(ok=True)
        receive_file(channel, path, size, digest)
        channel.send(ok=True, sha256=digest)
        log.info("%s uploaded %r (%d bytes)", username, request["name"], size)

    def _download(self, channel, username, request):
        path = self._path(username, request.get("name"))
        try:
            file = open(path, "rb")
        except OSError:
            raise TransferError("file_not_found") from None
        with file:
            size = os.fstat(file.fileno()).st_size
            channel.send(ok=True, size=size, sha256=file_digest(file))
            send_file(channel, file, size)
        log.info("%s downloaded %r (%d bytes)", username, request["name"], size)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--cert", default="cert.pem")
    parser.add_argument("--key", default="key.pem")
    parser.add_argument("--users", default="users.json")
    parser.add_argument("--storage", default="storage")
    parser.add_argument("--plain", action="store_true",
                        help="disable TLS, for traffic inspection on loopback only")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    users = UserStore(args.users)
    if not users.users:
        parser.error("no users yet; run: python -m secure_transfer.auth <username>")
    if not args.plain and not os.path.exists(args.cert):
        parser.error("no certificate yet; run: python -m secure_transfer.certs")
    context = None if args.plain else server_context(args.cert, args.key)
    try:
        server = Server(users, args.storage, args.host, args.port, context)
    except ValueError as error:
        parser.error(str(error))
    log.info("listening on %s:%d (%s)", *server.address[:2], "plain TCP" if args.plain else "TLS")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.close()


if __name__ == "__main__":
    main()
