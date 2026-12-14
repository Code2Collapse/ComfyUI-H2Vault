# Derived from Code2Collapse ComfyUI-CustomNodePacks nodes/_c2c_secrets.py (Apache-2.0, Copyright Code2Collapse);
# modified for H2Vault (AGPL-3.0): own keyring service / folder / env names, no HTTP routes. See NOTICE.
"""H2Vault's local secret store: the install key pair, the second factor and remembered workflow keys.

Backends, chosen at import time:
  1. ``keyring`` (Windows Credential Manager / macOS Keychain / libsecret): service ``h2vault:<scope>``, user ``<name>``.
     A separate entry ``h2vault:_index`` keeps the names per scope (keyring cannot enumerate).
  2. Encrypted file ``<ComfyUI user dir>/h2vault/secrets.enc.json`` (Fernet; key = Argon2id of a passphrase for new files,
     PBKDF2-HMAC-SHA256 200 000 iterations for old files, random salt kept in the file - see "File-backend KDF"). The passphrase comes from ``H2VAULT_SECRETS_PASSPHRASE`` or, if
     unset, a random one written once to ``<user dir>/h2vault/secrets.passphrase`` (0600 on POSIX; created atomically
     under its own lock, so two processes starting together agree on one passphrase). Honest scope: the
     file and its passphrase sit side by side, so this protects against reading the file alone (a copied workflow
     folder, a backup), not against someone with the whole user directory - set the env passphrase for more.
  3. Neither: ``set_`` raises; nothing is ever stored in plaintext.

File-backend KDF (L9.344): new files use Argon2id (``"kdf": {"name": "argon2id", ...}`` in the file, via the installed
``cryptography``); a file without a ``kdf`` field is the old PBKDF2 format and keeps working unchanged. Upgrading an old
file is opt-in: ``migrate_file_kdf()`` re-encrypts every value under Argon2id in one atomic write. Every read-modify-write
of the file holds a cross-process lock (``secrets.enc.json.lock``), so two ComfyUI processes sharing one user dir
cannot lose each other's writes; ``get``/``list_`` read under the same lock, and the final ``os.replace`` retries a
transient Windows PermissionError (scanner / another reader) with a bounded backoff. Derived keys are cached in-process
(Argon2id is deliberately slow); an existing salt and KDF in the file are never changed except by ``migrate_file_kdf``.

``H2VAULT_SECRETS_BACKEND=file`` forces the file backend: the OS credential store is one per OS user and shared by every
ComfyUI install of that user, so a test install must never read the production install's vault key.

Values never leave this module through HTTP; callers are in-process Python only.
"""
from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import secrets as _stdlib_secrets
import threading
from pathlib import Path
from typing import Optional

log = logging.getLogger("h2vault.secrets")
_LOCK = threading.RLock()
_SERVICE = "h2vault"


def _user_dir() -> Path:
    """<ComfyUI user dir>/h2vault - created if missing. H2VAULT_USER_DIR overrides the base (tests, and installs that
    keep secrets apart from the ComfyUI user folder)."""
    override = os.environ.get("H2VAULT_USER_DIR")
    if override:
        base = Path(override)
    else:
        try:
            import folder_paths  # type: ignore
            base = Path(folder_paths.get_user_directory())
        except Exception:  # noqa: BLE001 - outside ComfyUI
            base = Path(__file__).resolve().parents[1] / "_user"
    out = base / "h2vault"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _enc_path() -> Path:
    return _user_dir() / "secrets.enc.json"


def _passphrase_path() -> Path:
    return _user_dir() / "secrets.passphrase"


def _try_keyring():
    try:
        import keyring  # type: ignore
        kr_backend = keyring.get_keyring()
        name = type(kr_backend).__name__
        module = type(kr_backend).__module__ or ""
        # keyring's null and fail backends both silently discard / refuse every secret
        if "Fail" in name or "Null" in name or module.endswith((".null", ".fail")):
            log.info("keyring present but its backend is %s; using the encrypted file", name)
            return None
        return keyring
    except Exception:  # noqa: BLE001
        return None


def _has_cryptography() -> bool:
    try:
        from cryptography.fernet import Fernet  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


_FORCED = os.environ.get("H2VAULT_SECRETS_BACKEND", "").strip().lower()
_KR = None if _FORCED == "file" else _try_keyring()
_BACKEND = "keyring" if _KR is not None else ("enc-file" if _has_cryptography() else "none")


def backend_name() -> str:
    return _BACKEND


# ── keyring ─────────────────────────────────────────────────────────────────────────────────────────────────────
def _kr_service(scope: str) -> str:
    return f"{_SERVICE}:{scope}"


def _kr_index_load() -> dict:
    try:
        raw = _KR.get_password(f"{_SERVICE}:_index", "index")
        d = json.loads(raw) if raw else {}
        return d if isinstance(d, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _kr_index_load_strict() -> dict:
    """The keyring index for a read-modify-write (L9.344 r1): raises SecretsUnavailable when it cannot be read or is
    damaged - saving a {} read from an error would wipe every other name from the index."""
    try:
        raw = _KR.get_password(f"{_SERVICE}:_index", "index")
    except Exception as exc:  # noqa: BLE001
        raise SecretsUnavailable(f"keyring index could not be read: {type(exc).__name__}") from exc
    if not raw:
        return {}
    try:
        d = json.loads(raw)
    except ValueError as exc:
        raise SecretsUnavailable("keyring index is damaged") from exc
    if not isinstance(d, dict):
        raise SecretsUnavailable("keyring index is damaged")
    return d


def _kr_index_save(idx: dict) -> None:
    try:
        _KR.set_password(f"{_SERVICE}:_index", "index", json.dumps(idx))
    except Exception as exc:  # noqa: BLE001
        log.warning("keyring index save failed: %s", type(exc).__name__)


# Windows Credential Manager keeps at most 2560 bytes per entry (UTF-16: ~1280 characters); several passkeys or a long
# record did not fit (2026-11-23). A longer value is stored in pieces: the entry itself holds a marker with the piece
# count, the pieces sit under "<name>#h2vc<i>". Short values are stored exactly as before (old stores keep working).
_KR_PIECE = 1000
_KR_MARK = "~h2v-pieces~:"           # printable: a Windows credential string must not start with a NUL


def _kr_piece_name(name: str, i: int) -> str:
    return f"{name}#h2vc{i}"


def _kr_pieces(service: str, name: str) -> int:
    try:
        raw = _KR.get_password(service, name)
    except Exception:  # noqa: BLE001
        return 0
    if raw and raw.startswith(_KR_MARK):
        try:
            return max(0, int(raw[len(_KR_MARK):].split(":", 1)[0]))
        except ValueError:
            return 0
    return 0


def _kr_drop_pieces(service: str, name: str, keep: int = 0) -> None:
    for i in range(keep, _kr_pieces(service, name)):
        try:
            _KR.delete_password(service, _kr_piece_name(name, i))
        except Exception:  # noqa: BLE001
            pass


def _kr_set(service: str, name: str, value: str) -> None:
    if len(value) <= _KR_PIECE:
        _kr_drop_pieces(service, name)
        _KR.set_password(service, name, value)
        return
    parts = [value[i:i + _KR_PIECE] for i in range(0, len(value), _KR_PIECE)]
    _kr_drop_pieces(service, name, keep=len(parts))
    for i, part in enumerate(parts):
        _KR.set_password(service, _kr_piece_name(name, i), part)
    # written last, with a digest of the whole value: a write cut off partway (old and new pieces mixed) is detected
    # on read instead of returned as one valid value (L9.344 r2)
    _KR.set_password(service, name, f"{_KR_MARK}{len(parts)}:{_kr_digest(value)}")


def _kr_digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def _kr_mark_parse(raw: str):
    """marker -> (pieces, digest or None); markers from before L9.344 r2 carry no digest."""
    n, _, digest = raw[len(_KR_MARK):].partition(":")
    return int(n), (digest or None)


def _kr_get(service: str, name: str):
    raw = _KR.get_password(service, name)
    if raw is None:
        return None
    if raw == "":
        raise SecretsUnavailable(f"secret {name} is present but empty")
    if not raw.startswith(_KR_MARK):
        return raw
    parts = []
    for i in range(_kr_pieces(service, name)):
        part = _KR.get_password(service, _kr_piece_name(name, i))
        if part is None:
            log.warning("secret %s is incomplete (a piece is missing)", name)
            return None
        parts.append(part)
    joined = "".join(parts)
    try:
        digest = _kr_mark_parse(raw)[1]
    except ValueError:
        digest = None
    if digest is not None and not hmac.compare_digest(digest, _kr_digest(joined)):
        log.warning("secret %s is damaged (its pieces do not match)", name)
        return None
    return joined


# ── cross-process lock ──────────────────────────────────────────────────────────────────────────────────────────
_LOCK_TIMEOUT_S = 30.0


class _FileLock:
    """Exclusive lock on ``<file>.lock`` (msvcrt on Windows, flock elsewhere); waits up to _LOCK_TIMEOUT_S. Holds no
    secret; the lock file is never deleted (deleting it would race a waiting process)."""

    _held = threading.local()          # per thread: {path: depth} - a nested acquire (set_ inside update) re-enters

    def __init__(self, path: Path):
        self.path = path
        self.fd = None
        self.nested = False

    def _depths(self) -> dict:
        d = getattr(self._held, "d", None)
        if d is None:
            d = self._held.d = {}
        return d

    def __enter__(self):
        import time
        depths = self._depths()
        key = str(self.path)
        if depths.get(key, 0) > 0:
            depths[key] += 1
            self.nested = True
            return self
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + _LOCK_TIMEOUT_S
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, 0)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    os.close(fd)
                    raise TimeoutError("H2Vault secret store is locked by another process")
                time.sleep(0.05)
        self.fd = fd
        depths[key] = 1
        return self

    def __exit__(self, *exc):
        depths = self._depths()
        key = str(self.path)
        depths[key] = depths.get(key, 1) - 1
        if self.nested:
            self.nested = False
            return False
        depths.pop(key, None)
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(self.fd, 0, 0)
                msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
            self.fd = None
        return False


def _file_lock() -> _FileLock:
    return _FileLock(_enc_path().with_name(_enc_path().name + ".lock"))


class write_lock:
    """The store's in-process lock + its cross-process file lock, in the order every write takes them (re-entrant
    for this thread): a check and the writes after it are atomic against other ComfyUI processes too (L9.344 r4)."""

    def __enter__(self):
        _LOCK.acquire()
        self._file = None
        if _BACKEND in ("keyring", "enc-file"):
            try:
                f = _file_lock()
                f.__enter__()
            except Exception as exc:  # noqa: BLE001
                _LOCK.release()
                raise SecretsUnavailable("secret store is locked or unavailable") from exc
            self._file = f
        return self

    def __exit__(self, *exc):
        try:
            if self._file is not None:
                self._file.__exit__(*exc)
        finally:
            _LOCK.release()
        return False


def _replace_retry(src: Path, dst: Path, attempts: int = 8) -> None:
    """os.replace with a bounded backoff for Windows' transient PermissionError (a scanner or reader holding dst).
    On any final OSError the temp file ``src`` is removed before the error propagates (no stray .tmp left)."""
    import time
    delay = 0.01
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if isinstance(exc, PermissionError) and os.name == "nt" and i < attempts - 1:
                time.sleep(delay)
                delay = min(delay * 2, 0.5)
                continue
            try:
                os.unlink(src)
            except OSError:
                pass
            raise


# ── encrypted file ──────────────────────────────────────────────────────────────────────────────────────────────
def _read_or_create_passphrase() -> bytes:
    env = os.environ.get("H2VAULT_SECRETS_PASSPHRASE")
    if env:
        return env.encode("utf-8")
    p = _passphrase_path()
    if p.exists():
        return p.read_bytes().strip()
    # Own lock file (not the store lock: _FileLock is not re-entrant and callers may already hold that one).
    with _FileLock(p.with_name(p.name + ".lock")):
        if p.exists():                                # another process won the race: use its passphrase
            return p.read_bytes().strip()
        pp = _stdlib_secrets.token_urlsafe(32).encode("utf-8")
        tmp = p.with_name(f"{p.name}.{os.getpid()}.{_stdlib_secrets.token_hex(4)}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            try:
                os.write(fd, pp)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            try:                                      # never leave a half-written passphrase temp behind
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        _replace_retry(tmp, p)
        return pp


def _enc_load() -> dict:
    p = _enc_path()
    if not p.exists():
        blob = {"salt": base64.b64encode(_stdlib_secrets.token_bytes(16)).decode("ascii"), "data": {}}
        if _argon2_available():
            blob["kdf"] = dict(ARGON2_KDF)
        return blob
    return json.loads(p.read_text("utf-8"))           # a damaged file raises: never clobbered silently


def _enc_save(blob: dict) -> None:
    p = _enc_path()
    tmp = p.with_suffix(p.suffix + ".tmp")
    try:
        tmp.write_text(json.dumps(blob, indent=1), encoding="utf-8")
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _replace_retry(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


# Argon2id parameters for the file backend: RFC 9106 second recommendation (64 MiB, t=3, p=4).
ARGON2_KDF = {"name": "argon2id", "memory_kib": 65536, "iterations": 3, "lanes": 4}
_ARGON2_BOUNDS = {"memory_kib": (19456, 1048576), "iterations": (1, 10), "lanes": (1, 16)}
_KEY_CACHE: dict = {}          # (passphrase hash, salt, kdf) -> key; Argon2id is slow, files are read often


def _argon2_available() -> bool:
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401
        return True
    except Exception:  # noqa: BLE001 - older cryptography: new files stay PBKDF2
        return False


def kdf_name(blob: dict) -> str:
    kdf = blob.get("kdf")
    return "pbkdf2-sha256" if not kdf else str(kdf.get("name"))


def _derive(blob: dict) -> bytes:
    import hashlib
    pp = _read_or_create_passphrase()
    kdf = blob.get("kdf")
    salt = base64.b64decode(blob["salt"])
    ck = (hashlib.sha256(pp).hexdigest(), blob["salt"], json.dumps(kdf, sort_keys=True))
    hit = _KEY_CACHE.get(ck)
    if hit is not None:
        return hit
    if not kdf:                                   # legacy format: unchanged
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000).derive(pp)
    elif kdf.get("name") == "argon2id":
        for k, (lo, hi) in _ARGON2_BOUNDS.items():
            if not lo <= int(kdf[k]) <= hi:
                raise ValueError("secret store: KDF parameters out of range")
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        key = Argon2id(salt=salt, length=32, iterations=int(kdf["iterations"]), lanes=int(kdf["lanes"]),
                       memory_cost=int(kdf["memory_kib"])).derive(pp)
    else:
        raise ValueError("secret store: unknown KDF")
    if len(_KEY_CACHE) > 8:
        _KEY_CACHE.clear()
    _KEY_CACHE[ck] = key
    return key


def _enc_fernet(blob: dict):
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(_derive(blob)))


def migrate_file_kdf() -> dict:
    """Opt-in: re-encrypt an old PBKDF2 secrets file under Argon2id (fresh salt), one atomic write under the lock.
    Returns ``{"migrated": bool, "kdf": name, "count": n}`` - never values. Any value that fails to decrypt aborts the
    migration and leaves the file untouched."""
    if _BACKEND != "enc-file":
        return {"migrated": False, "kdf": None, "count": 0, "reason": "backend is " + _BACKEND}
    if not _argon2_available():
        return {"migrated": False, "kdf": "pbkdf2-sha256", "count": 0, "reason": "argon2id unavailable"}
    with _LOCK, _file_lock():
        if not _enc_path().exists():
            return {"migrated": False, "kdf": None, "count": 0, "reason": "no file"}
        old = _enc_load()
        if old.get("kdf"):
            return {"migrated": False, "kdf": kdf_name(old), "count": 0, "reason": "already migrated"}
        fo = _enc_fernet(old)
        new = {"salt": base64.b64encode(_stdlib_secrets.token_bytes(16)).decode("ascii"), "kdf": dict(ARGON2_KDF),
               "data": {}}
        fn = _enc_fernet(new)
        n = 0
        for scope, items in old.get("data", {}).items():
            for name, ct in items.items():
                pt = fo.decrypt(ct.encode("ascii"))     # raises -> nothing written
                new["data"].setdefault(scope, {})[name] = fn.encrypt(pt).decode("ascii")
                n += 1
        _enc_save(new)
        return {"migrated": True, "kdf": "argon2id", "count": n}


# ── public API ──────────────────────────────────────────────────────────────────────────────────────────────────
def _validate(scope: str, name: str) -> None:
    if not isinstance(scope, str) or not scope or "/" in scope or ":" in scope:
        raise ValueError(f"invalid scope: {scope!r}")
    if not isinstance(name, str) or not name or len(name) > 256:
        raise ValueError("invalid secret name")


class SecretsUnavailable(RuntimeError):
    """The store exists but this secret could not be read (lock timeout, damaged file, wrong passphrase, KDF or
    decrypt error). Distinct from "absent": a caller that creates keys must never treat it as "no key yet"."""


def get_strict(scope: str, name: str) -> Optional[str]:
    """The value, or None only when the secret is truly absent. Raises SecretsUnavailable when it cannot be read."""
    _validate(scope, name)
    with _LOCK:
        if _BACKEND == "keyring":
            return _kr_get_strict(_kr_service(scope), name)
        if _BACKEND == "enc-file":
            try:
                with _file_lock():
                    blob = _enc_load()
                return _enc_decrypt_entry(blob, scope, name)
            except SecretsUnavailable:
                raise
            except Exception as exc:  # noqa: BLE001
                raise SecretsUnavailable(f"secret {scope}/{name} could not be read: {type(exc).__name__}") from exc
        return None


def get(scope: str, name: str) -> Optional[str]:
    """Back-compat read: None when absent OR unreadable (a warning is logged). Key-creating callers must use
    get_strict() / get_or_create() instead - an unreadable key is not a missing key."""
    try:
        return get_strict(scope, name)
    except SecretsUnavailable as exc:
        log.warning("%s", exc)
        return None


def _kr_get_strict(service: str, name: str) -> Optional[str]:
    try:
        raw = _KR.get_password(service, name)
    except Exception as exc:  # noqa: BLE001
        raise SecretsUnavailable(f"secret {name} could not be read: {type(exc).__name__}") from exc
    if raw is None:
        return None
    if raw == "":
        raise SecretsUnavailable(f"secret {name} is present but empty")
    if not raw.startswith(_KR_MARK):
        return raw
    try:
        n, digest = _kr_mark_parse(raw)
        parts = [_KR.get_password(service, _kr_piece_name(name, i)) for i in range(max(0, n))]
    except Exception as exc:  # noqa: BLE001
        raise SecretsUnavailable(f"secret {name} could not be read: {type(exc).__name__}") from exc
    if any(p is None for p in parts):
        raise SecretsUnavailable(f"secret {name} is incomplete (a piece is missing)")
    joined = "".join(parts)
    if not joined:
        raise SecretsUnavailable(f"secret {name} is present but empty")
    if digest is not None and not hmac.compare_digest(digest, _kr_digest(joined)):
        raise SecretsUnavailable(f"secret {name} is damaged (its pieces do not match)")
    return joined


def _enc_decrypt_entry(blob: dict, scope: str, name: str) -> Optional[str]:
    entries = blob.get("data", {}).get(scope, {})
    if name not in entries:
        return None
    ct = entries[name]
    if not ct or not isinstance(ct, str):                     # present but empty / damaged: never "absent"
        raise SecretsUnavailable(f"secret {scope}/{name} is present but empty or damaged")
    try:
        value = _enc_fernet(blob).decrypt(ct.encode("ascii")).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise SecretsUnavailable(f"secret {scope}/{name} could not be decrypted: {type(exc).__name__}") from exc
    if not value:
        raise SecretsUnavailable(f"secret {scope}/{name} is present but empty")
    return value


def get_or_create(scope: str, name: str, factory) -> str:
    """Return the stored value; only when it is truly absent, store ``factory()`` and return it. Presence check and
    write happen under one cross-process lock, so two processes agree on one value. Never overwrites an existing
    entry; raises SecretsUnavailable (lock timeout, damaged file, decrypt/KDF error) instead of guessing."""
    _validate(scope, name)
    with _LOCK:
        if _BACKEND == "keyring":
            try:
                lock = _file_lock()
            except Exception as exc:  # noqa: BLE001
                raise SecretsUnavailable(f"secret {scope}/{name}: lock unavailable") from exc
            try:
                with lock:
                    cur = _kr_get_strict(_kr_service(scope), name)
                    if cur:
                        return cur
                    value = factory()
                    set_(scope, name, value)
                    return value
            except TimeoutError as exc:
                raise SecretsUnavailable(f"secret {scope}/{name}: store is locked") from exc
        if _BACKEND == "enc-file":
            try:
                with _file_lock():
                    blob = _enc_load()
                    cur = _enc_decrypt_entry(blob, scope, name)
                    if cur is not None:
                        return cur
                    value = factory()
                    _check_value(value)
                    blob.setdefault("data", {}).setdefault(scope, {})[name] = \
                        _enc_fernet(blob).encrypt(value.encode("utf-8")).decode("ascii")
                    _enc_save(blob)
                    return value
            except (SecretsUnavailable, ValueError):
                raise
            except Exception as exc:  # noqa: BLE001
                raise SecretsUnavailable(f"secret {scope}/{name} could not be read: {type(exc).__name__}") from exc
        raise RuntimeError("H2Vault has no place to keep secrets: install 'cryptography' (or 'keyring'). It never "
                           "stores secrets in plaintext.")


def update(scope: str, name: str, fn) -> Optional[str]:
    """Atomic read-modify-write: ``fn(current)`` gets the value (None only when truly absent) and returns the new
    value, or None to delete the entry. The strict read and the write happen under one cross-process lock, so a
    concurrent writer is never lost. Raises SecretsUnavailable when the current value cannot be read - ``fn`` is then
    never called and nothing is written (a counter or list is never reset over an unreadable entry)."""
    _validate(scope, name)
    with _LOCK:
        if _BACKEND == "keyring":
            try:
                lock = _file_lock()
            except Exception as exc:  # noqa: BLE001
                raise SecretsUnavailable(f"secret {scope}/{name}: lock unavailable") from exc
            try:
                with lock:
                    new = fn(_kr_get_strict(_kr_service(scope), name))
                    if new is None:
                        delete(scope, name)
                    else:
                        set_(scope, name, new)
                    return new
            except TimeoutError as exc:
                raise SecretsUnavailable(f"secret {scope}/{name}: store is locked") from exc
        if _BACKEND == "enc-file":
            try:
                lock = _file_lock()
                lock.__enter__()
            except Exception as exc:  # noqa: BLE001
                raise SecretsUnavailable(f"secret {scope}/{name}: store is locked or unavailable") from exc
            try:
                try:
                    blob = _enc_load()
                    cur = _enc_decrypt_entry(blob, scope, name)
                    fernet = _enc_fernet(blob)
                except SecretsUnavailable:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise SecretsUnavailable(f"secret {scope}/{name} could not be read: {type(exc).__name__}") \
                        from exc
                new = fn(cur)
                data = blob.setdefault("data", {})
                if new is None:
                    if name in data.get(scope, {}):
                        del data[scope][name]
                        if not data[scope]:
                            data.pop(scope, None)
                        _enc_save(blob)
                    return None
                _check_value(new)
                data.setdefault(scope, {})[name] = fernet.encrypt(new.encode("utf-8")).decode("ascii")
                _enc_save(blob)
                return new
            finally:
                lock.__exit__(None, None, None)
        raise RuntimeError("H2Vault has no place to keep secrets: install 'cryptography' (or 'keyring'). It never "
                           "stores secrets in plaintext.")


def _check_value(value) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError("value must be a non-empty string")
    if len(value) > 64 * 1024:
        raise ValueError("value too large (max 64 KiB)")


def set_(scope: str, name: str, value: str) -> None:
    _validate(scope, name)
    if not isinstance(value, str) or not value:
        raise ValueError("value must be a non-empty string")
    if len(value) > 64 * 1024:
        raise ValueError("value too large (max 64 KiB)")
    with _LOCK:
        if _BACKEND == "keyring":
            try:
                with _file_lock():                            # index read-modify-write: cross-process (L9.344 r1)
                    idx = _kr_index_load_strict()             # unreadable -> raise before anything is written
                    _kr_set(_kr_service(scope), name, value)
                    idx[scope] = sorted(set(idx.get(scope, [])) | {name})
                    _kr_index_save(idx)
            except TimeoutError as exc:
                raise SecretsUnavailable(f"secret {scope}/{name}: store is locked") from exc
            return
        if _BACKEND == "enc-file":
            with _file_lock():
                blob = _enc_load()
                blob.setdefault("data", {}).setdefault(scope, {})[name] = \
                    _enc_fernet(blob).encrypt(value.encode("utf-8")).decode("ascii")
                _enc_save(blob)
            return
        raise RuntimeError("H2Vault has no place to keep secrets: install 'cryptography' (or 'keyring'). It never "
                           "stores secrets in plaintext.")


def delete(scope: str, name: str) -> bool:
    _validate(scope, name)
    with _LOCK:
        if _BACKEND == "keyring":
            try:
                with _file_lock():                            # index read-modify-write: cross-process (L9.344 r1)
                    idx = _kr_index_load_strict()             # unreadable -> raise, the index is never wiped
                    try:
                        _kr_drop_pieces(_kr_service(scope), name)
                        _KR.delete_password(_kr_service(scope), name)
                        ok = True
                    except Exception as exc:  # noqa: BLE001
                        ok = False
                        try:                                  # still there: never hide it from the index (L9.344 r2)
                            still = _KR.get_password(_kr_service(scope), name) is not None
                        except Exception:  # noqa: BLE001
                            still = True
                        if still:
                            raise SecretsUnavailable(f"secret {scope}/{name} could not be deleted: "
                                                     f"{type(exc).__name__}") from exc
                    if name in idx.get(scope, []):
                        idx[scope] = [n for n in idx[scope] if n != name]
                        if not idx[scope]:
                            idx.pop(scope, None)
                        _kr_index_save(idx)
            except TimeoutError as exc:
                raise SecretsUnavailable(f"secret {scope}/{name}: store is locked") from exc
            return ok
        if _BACKEND == "enc-file":
            with _file_lock():
                try:
                    blob = _enc_load()
                except Exception:  # noqa: BLE001
                    return False
                d = blob.get("data", {}).get(scope, {})
                if name not in d:
                    return False
                del d[name]
                if not d:
                    blob["data"].pop(scope, None)
                _enc_save(blob)
                return True
        return False


def list_(scope: str) -> list[str]:
    """Names in a scope (never values)."""
    if not scope:
        raise ValueError("scope required")
    with _LOCK:
        if _BACKEND == "keyring":
            return sorted(_kr_index_load().get(scope, []))
        if _BACKEND == "enc-file":
            try:
                with _file_lock():
                    blob = _enc_load()
                return sorted(blob.get("data", {}).get(scope, {}).keys())
            except Exception:  # noqa: BLE001
                return []
        return []
