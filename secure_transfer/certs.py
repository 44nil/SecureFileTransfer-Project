"""Create a self-signed certificate for development.

The client trusts this exact certificate (--ca cert.pem), so it still verifies
the server's identity. Requires the `openssl` command.
"""

import argparse
import ipaddress
import os
import subprocess
import tempfile

CONFIG = """
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = secure-transfer
[ext]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, keyCertSign
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = {names}
"""


def _san(host):
    try:
        return f"IP:{ipaddress.ip_address(host)}"
    except ValueError:
        if not all(c.isalnum() or c in "-." for c in host) or not host:
            raise ValueError(f"invalid host name: {host!r}") from None
        return f"DNS:{host}"


def create(certfile, keyfile, hosts=("localhost", "127.0.0.1"), days=365):
    names = ", ".join(_san(host) for host in hosts)
    # Create the key file with strict permissions before openssl writes to it.
    os.close(os.open(keyfile, os.O_WRONLY | os.O_CREAT, 0o600))
    os.chmod(keyfile, 0o600)
    with tempfile.TemporaryDirectory() as directory:
        config = os.path.join(directory, "openssl.cnf")
        with open(config, "w", encoding="utf-8") as file:
            file.write(CONFIG.format(names=names))
        subprocess.run(  # noqa: S603 - fixed arguments, no shell
            ["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",  # noqa: S607
             "-days", str(days), "-config", config, "-keyout", keyfile, "-out", certfile],
            check=True,
            capture_output=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", default="cert.pem")
    parser.add_argument("--key", default="key.pem")
    parser.add_argument("--host", action="append",
                        help="name or IP clients connect to (repeatable)")
    args = parser.parse_args()
    hosts = args.host or ["localhost", "127.0.0.1"]
    create(args.cert, args.key, hosts)
    print(f"Created {args.cert} and {args.key} for {', '.join(hosts)}")


if __name__ == "__main__":
    main()
