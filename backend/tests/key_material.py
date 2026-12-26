"""Throwaway private keys, generated while the tests run and never committed.

Every key here is created for one test and thrown away. Nothing in this module
writes a key to disk, prints one, or returns one to anything that stores or
sends it: a test only ever asserts on the rule and the severity ShipSafe
reports, and on the fact that no key material reached the finding.

``cryptography`` is a test-only dependency; it is listed in
``backend/requirements.txt`` for that reason.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def generated_key() -> str:
    """A real, throwaway Ed25519 private key in PEM form.

    The shortest key a real tool writes: one header line, one body line, one
    footer line. It is a genuine key, so ShipSafe must report it as critical.
    """
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def generated_encrypted_key(password: bytes = b"throwaway-passphrase") -> str:
    """A real, throwaway key in the encrypted PEM format."""
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    ).decode("ascii")


def key_in_one_string(pem: str) -> str:
    """The same key written in a single source string with ``\\n`` between parts."""
    return pem.replace("\n", "\\n")


def key_body_lines(pem: str) -> list[str]:
    """The base64 lines of a key, without the header and the footer."""
    return [line for line in pem.strip().splitlines()[1:-1] if line.strip()]
