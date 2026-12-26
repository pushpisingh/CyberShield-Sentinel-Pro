"""Cryptographic integrity utilities using the established `cryptography` library."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON representation for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def compute_file_sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hmac_sha256(key: bytes, data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def load_or_create_hmac_key(key_path: Path) -> bytes:
    """Load local HMAC chain key from protected file, creating one if absent."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw = key_path.read_bytes()
        if len(raw) >= 32:
            return raw
    key = secrets.token_bytes(32)
    # Write with restrictive permissions where OS supports POSIX modes
    key_path.write_bytes(key)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem) Ed25519 key pair for baseline/manifest signing."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_or_create_signing_keys(keys_dir: Path, name: str = "baseline_signing") -> tuple[bytes, bytes]:
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / f"{name}.key.pem"
    pub_path = keys_dir / f"{name}.pub.pem"
    if priv_path.exists() and pub_path.exists():
        return priv_path.read_bytes(), pub_path.read_bytes()
    priv_pem, pub_pem = generate_ed25519_keypair()
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    return priv_pem, pub_pem


def sign_payload(private_pem: bytes, payload: bytes | str) -> str:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    sig = key.sign(payload)
    return base64.b64encode(sig).decode("ascii")


def verify_signature(public_pem: bytes, payload: bytes | str, signature_b64: str) -> bool:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    try:
        pub = serialization.load_pem_public_key(public_pem)
        if not isinstance(pub, Ed25519PublicKey):
            return False
        sig = base64.b64decode(signature_b64.encode("ascii"))
        pub.verify(sig, payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
