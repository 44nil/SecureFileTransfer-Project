import threading

import pytest

from secure_transfer import certs
from secure_transfer.auth import LoginThrottle, UserStore
from secure_transfer.client import Client
from secure_transfer.server import Server, server_context

PASSWORD = "correct horse battery"


@pytest.fixture(scope="session")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("certs")
    cert, key = directory / "cert.pem", directory / "key.pem"
    certs.create(str(cert), str(key))
    return str(cert), str(key)


@pytest.fixture
def users(tmp_path):
    store = UserStore(str(tmp_path / "users.json"))
    store.add("esra", PASSWORD, iterations=1000)
    store.add("eray", PASSWORD, iterations=1000)
    return store


@pytest.fixture
def start_server(tmp_path, users, certificate):
    servers = []

    def start(tls=True, **options):
        options.setdefault("throttle", LoginThrottle(limit=100))
        server = Server(users, str(tmp_path / "storage"), port=0,
                        context=server_context(*certificate) if tls else None, **options)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


@pytest.fixture
def connect(certificate):
    def make(server, username="esra", password=PASSWORD, host="localhost", **options):
        options.setdefault("cafile", certificate[0])
        return Client(host, server.address[1], username, password, timeout=5, **options)

    return make
