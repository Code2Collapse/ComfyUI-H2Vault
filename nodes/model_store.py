"""H2Vault (AGPL-3.0) - L9.359: the encrypted store for models a vault downloads (owner 2026-11-30: users must not
learn which models a vault uses).

Every downloaded model is encrypted WHILE it downloads (no plaintext byte is written to disk, not even in a partial
file) into ONE store folder ``<models>/.h2v/`` under an opaque name ``<id>.h2m``, where ``<id>`` is an HMAC of the
model's SHA-256 under a secret store key - so neither the folder (checkpoints / loras / ...) nor the file name nor a
public hash identifies the model. The store key lives in the H2Vault secret store (keyring / encrypted file).

File format: MAGIC(8) + id(16), then records ``flag(1) + ptlen(u32) + nonce(12) + AES-GCM(ptlen + 16)``. Every
record but the last holds exactly CHUNK plaintext bytes; the last has flag 1 (so a truncated file is detected). The
AAD binds MAGIC + id + record index + flag (records can be neither swapped between files nor reordered). A partial
download (``.part``) holds only full non-final records, so a resume restarts on a CHUNK boundary.

Loading: ``install_hooks()`` wraps ``folder_paths.get_full_path`` / ``get_filename_list`` (a registered token
``h2v/<id><ext>`` resolves to its store file) and ``comfy.utils.load_torch_file`` (a store file is decrypted in
memory and parsed from bytes; the plaintext buffer is wiped). Loaders that do not read through ``load_torch_file``
(for example GGUF loaders) cannot read a store file - they fail with a plain refusal, never a path.

HONEST LIMIT: the decrypted weights exist in process memory while in use; a determined local administrator can
extract them. The store stops browsing, copying and identifying the files on disk. Residual: the encrypted file's
size is close to the model's size.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import struct
import threading
from pathlib import Path
from typing import Optional

from . import secrets_store

MAGIC = b"H2VMDL2\0"
CHUNK = 1 << 20
_ID_LEN = 16
_NONCE = 12
_TAG = 16
_HEAD = len(MAGIC) + _ID_LEN
_REC_HEAD = 1 + 4 + _NONCE


def _full_rec() -> int:
    return _REC_HEAD + CHUNK + _TAG


STORE_DIR = ".h2v"
EXT = ".h2m"
TOKEN_DIR = "h2v"                                  # tokens look like the V7 names, so the existing listing scrub applies

_KEY_LOCK = threading.Lock()
_KEY: Optional[bytes] = None


class StoreError(Exception):
    """A refusal in plain words (never a file name, path or URL)."""


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def master_key() -> bytes:
    """The store key: created once (32 random bytes) and kept in the H2Vault secret store, never beside the files."""
    global _KEY
    with _KEY_LOCK:
        if _KEY is None:
            # get_or_create: an unreadable key raises SecretsUnavailable; it is never replaced by a new one.
            raw = secrets_store.get_or_create("models", "store_key",
                                              lambda: base64.b64encode(os.urandom(32)).decode("ascii"))
            _KEY = base64.b64decode(raw)
        return _KEY


def _set_key_for_tests(key: Optional[bytes]) -> None:
    global _KEY
    with _KEY_LOCK:
        _KEY = key


def opaque_id(sha256_hex: str) -> bytes:
    return hmac.new(master_key(), b"h2v-model-id\0" + sha256_hex.encode("ascii"), hashlib.sha256).digest()[:_ID_LEN]


def _file_key(oid: bytes) -> bytes:
    return hmac.new(master_key(), b"h2v-model-key\0" + oid, hashlib.sha256).digest()


def _aad(oid: bytes, index: int, final: bool) -> bytes:
    return MAGIC + oid + struct.pack("<QB", index, 1 if final else 0)


def store_dir(folder_root: Path) -> Path:
    """One store per models root (the parent of a model folder): no per-type folder reveals what a file is."""
    return Path(folder_root).parent / STORE_DIR


def final_path(folder_root: Path, sha256_hex: str) -> Path:
    return store_dir(folder_root) / (opaque_id(sha256_hex).hex() + EXT)


def part_path(final: Path) -> Path:
    return final.with_name(final.name + ".part")


# ── writing (download side) ───────────────────────────────────────────────────────────────────────────────

def part_plain_len(part: Path, oid: bytes) -> int:
    """Plaintext bytes held by a partial file (full records only); a torn tail or a foreign header is cut off."""
    try:
        size = os.lstat(part).st_size
    except FileNotFoundError:
        return 0
    if size < _HEAD:
        _truncate(part, 0)
        return 0
    with open(part, "rb") as fh:
        if fh.read(_HEAD) != MAGIC + oid:
            fh.close()
            _truncate(part, 0)
            return 0
    records = (size - _HEAD) // _full_rec()
    keep = _HEAD + records * _full_rec()
    if keep != size:
        _truncate(part, keep)
    return records * CHUNK


def _truncate(part: Path, n: int) -> None:
    with open(part, "r+b") as fh:
        fh.truncate(n)


def hash_part(part: Path, oid: bytes, h) -> None:
    """Feed the plaintext of a partial file into h (resume), authenticating every record."""
    for chunk in _records(part, oid, allow_partial=True):
        h.update(chunk)


class SealWriter:
    """File-like: plaintext in, AES-GCM records out. ``close_final()`` writes the last record."""

    def __init__(self, part: Path, oid: bytes, *, append: bool, start: int):
        self._oid, self._aes = oid, _aesgcm(_file_key(oid))
        self._index = start // CHUNK
        self._buf = bytearray()
        flags = (os.O_CREAT | os.O_WRONLY | (os.O_APPEND if append else os.O_TRUNC)
                 | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
        self._fh = os.fdopen(os.open(part, flags, 0o600), "ab" if append else "wb")
        if not append:
            self._fh.write(MAGIC + oid)

    def _emit(self, data: bytes, final: bool) -> None:
        nonce = os.urandom(_NONCE)
        ct = self._aes.encrypt(nonce, bytes(data), _aad(self._oid, self._index, final))
        self._fh.write(struct.pack("<BI", 1 if final else 0, len(data)) + nonce + ct)
        self._index += 1

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        while len(self._buf) >= CHUNK:
            self._emit(self._buf[:CHUNK], False)
            del self._buf[:CHUNK]

    def close_final(self) -> None:
        self._emit(self._buf, True)
        self._buf = bytearray()
        self._fh.close()

    def close(self) -> None:
        """Interrupted: drop the buffered tail (it is re-downloaded on resume), keep the full records."""
        self._buf = bytearray()
        self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if not self._fh.closed:
            self.close()
        return False


def seal_file(src: Path, final: Path, sha256_hex: str) -> Path:
    """Encrypt an existing plaintext model into the store (migration of a pre-L9.359 copy); verifies the SHA-256."""
    oid = opaque_id(sha256_hex)
    part = part_path(final)
    final.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with open(src, "rb") as fin, SealWriter(part, oid, append=False, start=0) as w:
        for chunk in iter(lambda: fin.read(CHUNK), b""):
            h.update(chunk)
            w.write(chunk)
        if h.hexdigest() != sha256_hex:
            w.close()
            part.unlink(missing_ok=True)
            raise StoreError("A model copy did not match the vault's checksum; it was not used.")
        w.close_final()
    os.replace(part, final)
    return final


# ── reading ───────────────────────────────────────────────────────────────────────────────────────────────

def _records(path: Path, oid: Optional[bytes], *, allow_partial: bool = False):
    with open(path, "rb") as fh:
        head = fh.read(_HEAD)
        if len(head) != _HEAD or head[:len(MAGIC)] != MAGIC or (oid is not None and head[len(MAGIC):] != oid):
            raise StoreError("A vault model file is damaged; let the vault download it again.")
        oid = head[len(MAGIC):]
        aes = _aesgcm(_file_key(oid))
        index, final = 0, False
        while True:
            rh = fh.read(_REC_HEAD)
            if not rh:
                break
            if len(rh) != _REC_HEAD or final:
                raise StoreError("A vault model file is damaged; let the vault download it again.")
            flag, ptlen = struct.unpack("<BI", rh[:5])
            ct = fh.read(ptlen + _TAG)
            final = flag == 1
            if len(ct) != ptlen + _TAG or (not final and ptlen != CHUNK):
                raise StoreError("A vault model file is damaged; let the vault download it again.")
            try:
                yield aes.decrypt(rh[5:], ct, _aad(oid, index, final))
            except Exception:  # noqa: BLE001 - InvalidTag: never say more
                raise StoreError("A vault model file is damaged; let the vault download it again.") from None
            index += 1
        if not final and not allow_partial:
            raise StoreError("A vault model file is incomplete; let the vault download it again.")


def decrypt_bytes(path) -> bytearray:
    out = bytearray()
    for chunk in _records(Path(path), None):
        out.extend(chunk)
    return out


def _wipe(buf: bytearray) -> None:
    buf[:] = b"\0" * len(buf)


def is_store_file(path) -> bool:
    try:
        p = Path(path)
        return p.suffix == EXT and p.parent.name == STORE_DIR
    except TypeError:
        return False


def _safetensors_metadata(data) -> Optional[dict]:
    n = struct.unpack("<Q", bytes(data[:8]))[0]
    head = json.loads(bytes(data[8:8 + n]))
    return head.get("__metadata__")


def load_store_file(path, safe_load=False, device=None, return_metadata=False):
    """``comfy.utils.load_torch_file`` for a store file: decrypt in memory, parse from bytes, wipe the buffer."""
    import torch
    ext = _EXT_OF.get(str(Path(path)), ".safetensors")
    data = decrypt_bytes(path)
    try:
        metadata = None
        if ext in (".safetensors", ".sft"):
            import safetensors.torch as st
            sd = st.load(bytes(data))
            if return_metadata:
                metadata = _safetensors_metadata(data)
        else:
            sd = torch.load(io.BytesIO(bytes(data)), map_location="cpu", weights_only=True)
            if isinstance(sd, dict) and "state_dict" in sd and isinstance(sd["state_dict"], dict):
                sd = sd["state_dict"]
    finally:
        _wipe(data)
    if device is not None and str(device) != "cpu":
        sd = {k: v.to(device) for k, v in sd.items()}
    return (sd, metadata) if return_metadata else sd


# ── name resolution for loaders (server side only; listings are scrubbed by concealment) ──────────────────

_TOKENS: dict = {}          # (folder, token) -> store path
_EXT_OF: dict = {}          # store path -> original extension
_HOOK_LOCK = threading.Lock()
_HOOKED = False


def token_for(final: Path, ext: str) -> str:
    return f"{TOKEN_DIR}/{final.stem}{ext}"


def register(folder: str, token: str, final: Path, ext: str) -> None:
    _TOKENS[(folder, token)] = str(final)
    _EXT_OF[str(final)] = ext
    install_hooks()


def install_hooks() -> bool:
    """Wrap folder_paths and comfy.utils once (idempotent). False when ComfyUI is not importable (tests)."""
    global _HOOKED
    with _HOOK_LOCK:
        if _HOOKED:
            return True
        try:
            import folder_paths
        except Exception:  # noqa: BLE001
            return False
        orig_full, orig_list = folder_paths.get_full_path, getattr(folder_paths, "get_filename_list", None)

        def get_full_path(folder_name, filename, *a, **kw):
            hit = _TOKENS.get((folder_name, filename))
            return hit if hit is not None and os.path.isfile(hit) else orig_full(folder_name, filename, *a, **kw)
        folder_paths.get_full_path = get_full_path

        if orig_list is not None:
            def get_filename_list(folder_name, *a, **kw):
                names = orig_list(folder_name, *a, **kw)
                extra = [t for (f, t) in _TOKENS if f == folder_name and t not in names]
                return list(names) + extra if extra else names
            folder_paths.get_filename_list = get_filename_list

        if hasattr(folder_paths, "get_full_path_or_raise"):
            orig_raise = folder_paths.get_full_path_or_raise

            def get_full_path_or_raise(folder_name, filename, *a, **kw):
                hit = _TOKENS.get((folder_name, filename))
                return hit if hit is not None and os.path.isfile(hit) else orig_raise(folder_name, filename, *a, **kw)
            folder_paths.get_full_path_or_raise = get_full_path_or_raise

        try:
            import comfy.utils as cu
            orig_load = cu.load_torch_file

            def load_torch_file(ckpt, *a, **kw):
                if is_store_file(ckpt):
                    return load_store_file(ckpt, *a, **kw)
                return orig_load(ckpt, *a, **kw)
            cu.load_torch_file = load_torch_file
        except Exception:  # noqa: BLE001 - no comfy (tests): only name resolution is wrapped
            pass
        _HOOKED = True
        return True
