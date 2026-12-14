# Derived from Code2Collapse ComfyUI-CustomNodePacks nodes/vault_store.py (Apache-2.0, Copyright Code2Collapse);
# modified for H2Vault (AGPL-3.0). See NOTICE.
"""Where the vault keeps its local secrets: the install key pair and the second-factor state (A17, D0.25).

Everything goes through H2Vault's secrets store (`secrets_store`, scope "vault"): the OS credential store via `keyring`
when available, else an encrypted file in the ComfyUI user directory - never a workflow, never plaintext.
Tests replace BACKEND with a dict.
"""

from __future__ import annotations

from typing import Optional

SCOPE = "vault"
BACKEND = None          # tests: a dict {name: value}


def get(name: str) -> Optional[str]:
    if BACKEND is not None:
        return BACKEND.get(name)
    from . import secrets_store

    return secrets_store.get(SCOPE, name)


def get_strict(name: str) -> Optional[str]:
    """None only when truly absent; raises secrets_store.SecretsUnavailable when the entry cannot be read."""
    if BACKEND is not None:
        return BACKEND.get(name)
    from . import secrets_store

    return secrets_store.get_strict(SCOPE, name)


def update(name: str, fn) -> Optional[str]:
    """Atomic read-modify-write (see secrets_store.update): ``fn(current)`` -> new value, or None to delete. Raises
    SecretsUnavailable - and writes nothing - when the current entry cannot be read."""
    if BACKEND is not None:
        new = fn(BACKEND.get(name))
        if new is None:
            BACKEND.pop(name, None)
        else:
            BACKEND[name] = new
        return new
    from . import secrets_store

    return secrets_store.update(SCOPE, name, fn)


def get_or_create(name: str, factory) -> str:
    """Stored value, or ``factory()`` stored atomically when truly absent. Raises secrets_store.SecretsUnavailable
    when the entry exists but cannot be read - never overwrites it."""
    if BACKEND is not None:
        cur = BACKEND.get(name)
        if not cur:
            cur = BACKEND[name] = factory()
        return cur
    from . import secrets_store

    return secrets_store.get_or_create(SCOPE, name, factory)


def put(name: str, value: str) -> None:
    if BACKEND is not None:
        BACKEND[name] = value
        return
    from . import secrets_store

    secrets_store.set_(SCOPE, name, value)


def delete(name: str) -> None:
    if BACKEND is not None:
        BACKEND.pop(name, None)
        return
    from . import secrets_store

    secrets_store.delete(SCOPE, name)


def backend_name() -> str:
    if BACKEND is not None:
        return "test"
    from . import secrets_store

    return secrets_store.backend_name()
