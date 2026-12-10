# Secure File Transfer

[![CI](https://github.com/44nil/SecureFileTransfer-Project/actions/workflows/ci.yml/badge.svg)](https://github.com/44nil/SecureFileTransfer-Project/actions/workflows/ci.yml)

A client and server for sending files over TLS, with user accounts, integrity checks and a desktop interface. Written in Python with no third-party runtime dependencies.

It started in 2025 as a team project for a networking course. The first version worked, but our own security assessment listed eight weaknesses in it. This version fixes them and tests each fix by attacking a running server.

## What changed

| Weakness in the first version | Now |
|---|---|
| The client accepted any certificate, so a man in the middle could read everything | The certificate and host name are verified; TLS 1.2 is the minimum |
| The TLS private key was stored in the repository | Keys are generated locally and ignored by Git |
| Passwords were plain text in the source code | Salted PBKDF2-HMAC-SHA256 hashes, 600,000 iterations |
| A file name such as `../../x` could write outside the storage folder | Only plain file names are accepted, and each user has a separate folder |
| Unlimited password guesses | An address is blocked for up to a minute after five failed logins |
| No file size limit | 50 MB per upload by default |
| Passwords were printed to the log | Only the result of a login is logged |
| One slow client blocked everyone | One thread per connection, with timeouts and a connection limit |
| A failed integrity check was printed but the file was kept | A file is stored only after its SHA-256 matches |

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: TLS handshake
    Note over C: verify certificate and host name
    C->>S: login (username, password)
    S-->>C: ok
    C->>S: upload (name, size, SHA-256)
    S-->>C: ok
    C->>S: file contents, exactly "size" bytes
    Note over S: write to a temporary file, compare SHA-256, rename
    S-->>C: ok
```

Control messages are single-line JSON. The size is announced before the contents, so a dropped connection is never mistaken for the end of a file.

## Getting started

Requires Python 3.9 or newer with Tkinter, and the `openssl` command.

```bash
git clone https://github.com/44nil/SecureFileTransfer-Project.git
cd SecureFileTransfer-Project

python3 -m secure_transfer.certs          # create cert.pem and key.pem
python3 -m secure_transfer.auth esra      # add a user, asks for a password
python3 -m secure_transfer.server         # listens on 127.0.0.1:5001
```

In a second terminal, use the desktop interface:

```bash
python3 -m secure_transfer.gui --ca cert.pem
```

or the command line:

```bash
python3 -m secure_transfer.client upload report.pdf --user esra --ca cert.pem
python3 -m secure_transfer.client download report.pdf --user esra --ca cert.pem
```

To reach the server from another machine, create the certificate with `--host <name or IP>`, start the server with `--host 0.0.0.0`, and copy `cert.pem` (never `key.pem`) to the client.

## What does TLS cost?

`python3 -m secure_transfer.benchmark` uploads the same files with and without TLS. Median of 9 runs over loopback on an Apple M5, using Python 3.9 with LibreSSL 2.8.3:

| File size | Plain TCP | TLS | Difference |
|---|---|---|---|
| 0.1 MB | 1.4 ms | 8.7 ms | +505% |
| 1.0 MB | 3.2 ms | 14.1 ms | +341% |
| 10.0 MB | 19.3 ms | 61.0 ms | +217% |
| 50.0 MB | 94.7 ms | 276.8 ms | +192% |

Loopback is the worst case for TLS because there is no network delay to hide it: even here, the 50 MB upload runs at about 180 MB/s. Small files are dominated by the handshake, large ones by encryption. Password hashing is reduced to one iteration during the measurement so that it does not hide the difference.

Plain TCP exists only for this comparison and for inspecting traffic with a tool such as Wireshark. Both programs refuse to use it beyond the local machine.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests run a real client against a real server. They include impostor certificates, path traversal, password guessing, corrupted and interrupted uploads, and clients that connect and stay silent.

## Known limits

- There is no total storage quota per user, only a limit per file.
- File types are not restricted; the server stores files but never runs them.
- Login throttling is kept in memory and resets when the server restarts.

## Credits

Original course project (2025): Eray Gümüşbaş, Esra Nil Doğan, Hüseyin Emre Duman and Nesibe Nilay Coşar.
Security rework (2026): Esra Nil Doğan.
