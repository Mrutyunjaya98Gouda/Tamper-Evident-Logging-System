"""Key files. Ed25519 needs the ``signing`` extra (the ``cryptography`` package)."""

import os
import secrets
from pathlib import Path

KEY_BYTES = 32


def _write_new(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def create_mac_key(path: str | os.PathLike[str]) -> bytes:
    """Create a random key in a new file that only the owner can read."""
    key = secrets.token_bytes(KEY_BYTES)
    _write_new(Path(path), key.hex().encode() + b"\n", 0o600)
    return key


def load_mac_key(path: str | os.PathLike[str]) -> bytes:
    try:
        key = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    except ValueError as e:
        raise ValueError(f"{path} is not a tamperlog key file") from e
    if len(key) != KEY_BYTES:
        raise ValueError(f"{path} must hold a {KEY_BYTES}-byte key")
    return key


def create_signing_key(private_path: str | os.PathLike[str], public_path: str | os.PathLike[str]):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    _write_new(
        Path(private_path),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )
    _write_new(
        Path(public_path),
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        0o644,
    )
    return key


def load_signing_key(path: str | os.PathLike[str]):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        key = load_pem_private_key(Path(path).read_bytes(), password=None)
    except TypeError as e:
        raise ValueError(f"{path} is protected by a password, which is not supported") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: str | os.PathLike[str]):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    key = load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


def public_key_hex(public_key) -> str:
    """The 32 bytes of an Ed25519 public key in hexadecimal, or nothing for None."""
    return "" if public_key is None else public_key.public_bytes_raw().hex()


def signature_is_valid(public_key, signature_hex: str, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        public_key.verify(bytes.fromhex(signature_hex), data)
    except (InvalidSignature, ValueError):
        return False
    return True
