"""Password storage and login throttling."""

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

ITERATIONS = 600_000
_USERNAME = re.compile(r"[a-z0-9_-]{1,32}")


def hash_password(password, iterations=ITERATIONS):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return {"iterations": iterations, "salt": salt.hex(), "hash": digest.hex()}


class UserStore:
    """Users and salted PBKDF2 hashes, kept in a JSON file."""

    def __init__(self, path):
        self.path = path
        self.users = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as file:
                self.users = json.load(file)
        # Checked for unknown users, so response time does not reveal which
        # usernames exist.
        self._decoy = hash_password(secrets.token_hex(16))

    def add(self, username, password, iterations=ITERATIONS):
        if not _USERNAME.fullmatch(username):
            raise ValueError("username must match [a-z0-9_-] and be 1-32 characters")
        if len(password) < 10:
            raise ValueError("password must be at least 10 characters")
        self.users[username] = hash_password(password, iterations)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(self.users, file, indent=2)

    def verify(self, username, password):
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        record = self.users.get(username)
        expected = record or self._decoy
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8", "replace"),
            bytes.fromhex(expected["salt"]),
            expected["iterations"],
        )
        matches = hmac.compare_digest(digest.hex(), expected["hash"])
        return matches and record is not None


class LoginThrottle:
    """Blocks an address for a while after repeated failed logins."""

    def __init__(self, limit=5, window=60.0, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self._clock = clock
        self._attempts = {}
        self._lock = threading.Lock()

    def start_attempt(self, address):
        """Count the attempt before checking the password.

        Counting first means parallel connections cannot exceed the limit.
        """
        now = self._clock()
        with self._lock:
            self._attempts = {
                key: (count, started)
                for key, (count, started) in self._attempts.items()
                if now - started < self.window
            }
            count, started = self._attempts.get(address, (0, now))
            if count >= self.limit:
                return False
            self._attempts[address] = (count + 1, started)
            return True

    def succeeded(self, address):
        with self._lock:
            self._attempts.pop(address, None)


def main():
    parser = argparse.ArgumentParser(description="Add a user or change a password.")
    parser.add_argument("username")
    parser.add_argument("--users", default="users.json")
    args = parser.parse_args()
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        parser.error("passwords do not match")
    try:
        UserStore(args.users).add(args.username, password)
    except ValueError as error:
        parser.error(str(error))
    print(f"Saved {args.username} to {args.users}")


if __name__ == "__main__":
    main()
