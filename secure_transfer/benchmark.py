"""Measure what TLS costs by timing uploads to local TLS and plain servers."""

import argparse
import os
import statistics
import tempfile
import threading
import time

from . import certs
from .auth import UserStore
from .client import Client
from .server import Server, server_context

MB = 1024 * 1024


def run(sizes=(MB // 10, MB, 10 * MB, 50 * MB), repeats=5):
    """Yield (size, plain_seconds, tls_seconds), each the median of `repeats`.

    Times cover the whole operation: connecting, TLS handshake, login,
    sending and the server's hash check.
    """
    with tempfile.TemporaryDirectory() as directory:
        cert, key = os.path.join(directory, "cert.pem"), os.path.join(directory, "key.pem")
        certs.create(cert, key)
        users = UserStore(os.path.join(directory, "users.json"))
        # A single iteration: password hashing is deliberately slow and would
        # hide the cost of TLS.
        users.add("bench", "benchmark-only", iterations=1)
        servers = {
            "plain": Server(users, os.path.join(directory, "plain"), port=0),
            "tls": Server(users, os.path.join(directory, "tls"), port=0,
                          context=server_context(cert, key)),
        }
        clients = {}
        for mode, server in servers.items():
            threading.Thread(target=server.serve_forever, daemon=True).start()
            clients[mode] = Client("127.0.0.1", server.address[1], "bench", "benchmark-only",
                                   cafile=cert, plain=mode == "plain")
        try:
            path = os.path.join(directory, "sample.bin")
            for size in sizes:
                with open(path, "wb") as file:
                    file.write(os.urandom(size))
                times = {"plain": [], "tls": []}
                # Alternate modes so background load affects both equally.
                for _ in range(repeats):
                    for mode, client in clients.items():
                        start = time.perf_counter()
                        client.upload(path)
                        times[mode].append(time.perf_counter() - start)
                yield size, statistics.median(times["plain"]), statistics.median(times["tls"])
        finally:
            for server in servers.values():
                server.close()


def format_row(size, plain, tls):
    return (f"| {size / MB:.1f} MB | {plain * 1000:.1f} ms | {tls * 1000:.1f} ms "
            f"| {(tls / plain - 1) * 100:+.0f}% |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print("| File size | Plain TCP | TLS | Difference |\n|---|---|---|---|")
    for row in run(repeats=args.repeats):
        print(format_row(*row), flush=True)


if __name__ == "__main__":
    main()
