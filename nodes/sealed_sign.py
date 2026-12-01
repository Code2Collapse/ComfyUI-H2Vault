"""Org signature over a sealed pack / model (concealment design B4): an artifact loads only if the organization
signed it. Binds every sealed node pack (B1) and weight (B2) to the org's Ed25519 key, so a user cannot substitute
their own artifact and nothing loads outside the organization's signing authority.

The private key never ships. The loaders are given the org's PUBLIC key and refuse an unsigned or wrong-signed file.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Optional

_SIG_DOMAIN = b"h2vault-sealed-artifact-v1\0"


def _file_digest(path: str) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def sign_file(path: str, author_priv_raw: bytes) -> str:
    """Write ``<path>.sig`` = Ed25519 signature over the file's digest. Org-side tool (holds the private key)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sig = Ed25519PrivateKey.from_private_bytes(author_priv_raw).sign(_SIG_DOMAIN + _file_digest(path))
    out = path + ".sig"
    part = out + ".part"
    with open(part, "wb") as fh:
        fh.write(sig)
    os.replace(part, out)                                # never a half-written signature
    return out


def verify_file(path: str, author_pub_raw: bytes, *, sig: "bytes | None" = None) -> bool:
    """True iff the org signed this exact file. ``sig`` may be passed directly, else read from ``<path>.sig``."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    if sig is None:
        try:
            with open(path + ".sig", "rb") as fh:
                sig = fh.read()
        except OSError:
            return False
    try:
        Ed25519PublicKey.from_public_bytes(author_pub_raw).verify(sig, _SIG_DOMAIN + _file_digest(path))
        return True
    except (InvalidSignature, ValueError, OSError):        # ValueError: a malformed key; OSError: file gone
        return False


def require_signature(path: str, author_pub_raw: bytes) -> None:
    """Raise unless the org signed this file. Called by the loaders before they decrypt anything."""
    if not verify_file(path, author_pub_raw):
        raise PermissionError(
            f"{path} is not signed by the organization's key - refusing to load. A protected pack or model only runs "
            "where the organization authorised it.")


ORG_PUB_FILE = "org_signing.pub"          # in the H2Vault user dir: the org's Ed25519 PUBLIC key, 64 hex chars
ORG_PUB_ENV = "H2VAULT_ORG_PUBKEY"         # same, as hex (overrides the file)
ORG_SIGNING_KEY_FILE_ENV = "H2VAULT_ORG_SIGNING_KEY_FILE"   # org-side only: PATH to a raw/hex private key file


def _parse_key_text(text: str) -> bytes:
    raw = bytes.fromhex(text.strip())
    if len(raw) != 32:
        raise ValueError("an Ed25519 key is 32 bytes (64 hex characters)")
    return raw


def org_public_key(user_dir: "Path | None" = None) -> Optional[bytes]:
    """The org's public key if this install is configured for signed packs, else None (legacy: no check).
    A configured but malformed key raises ValueError - fail closed, never silently fall back to 'no check'."""
    text = os.environ.get(ORG_PUB_ENV)
    if not text:
        if user_dir is None:
            from . import secrets_store
            user_dir = secrets_store._user_dir()
        f = Path(user_dir) / ORG_PUB_FILE
        if not f.is_file():
            return None
        text = f.read_text(encoding="ascii")
    return _parse_key_text(text)


def org_signing_key() -> Optional[bytes]:
    """Org-side build machines only: the private key read from the file named by the env var (never the key itself
    in the environment). None when not configured."""
    path = os.environ.get(ORG_SIGNING_KEY_FILE_ENV)
    if not path:
        return None
    data = Path(path).read_bytes()
    return data if len(data) == 32 else _parse_key_text(data.decode("ascii"))
