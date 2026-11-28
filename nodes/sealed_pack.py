"""Encrypted-at-rest node packs (concealment design B1): no readable .py on disk.

A protected pack ships as one ``<name>.h2v`` file = AES-GCM over a tar of its Python modules (compiled to bytecode,
docstrings stripped, so even a memory scrape yields no commented source). A meta-path importer decrypts the tar in
memory and executes each module from bytes; nothing is ever written to ``custom_nodes/<pack>/*.py``.

HONEST LIMIT (docs/CONCEALMENT_AT_REST_design.md): this stops casual copying, reading and sharing of the source. A
determined attacker who controls the machine can still dump the decrypted bytes from process memory. Only hosted
execution (Option A) is leak-proof. The key is NEVER stored beside the package; it is supplied at load time by the
caller (keyring / org endpoint).
"""
from __future__ import annotations

import importlib.abc
import importlib.util
import io
import os
import struct
import sys
import tarfile

_MAGIC = b"H2VPK1\0\0"          # 8 bytes
_NONCE_LEN = 12


def _aesgcm():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM


# --------------------------------------------------------------------------- packaging (org side)
def seal_pack(src_dir: str, out_file: str, key: bytes, *, strip_source: bool = True) -> str:
    """Package the .py modules under ``src_dir`` into an encrypted ``out_file``. Org-side tool, never shipped to users.

    ``key`` is 32 raw bytes (AES-256). With ``strip_source`` each module is compiled to bytecode and stored as
    ``<module>.pyc-bytes`` so no text source is inside the archive."""
    if len(key) != 32:
        raise ValueError("seal_pack: key must be 32 bytes")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for root, _dirs, files in os.walk(src_dir):
            for name in files:
                if not name.endswith(".py"):
                    continue
                full = os.path.join(root, name)
                rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
                with open(full, "rb") as fh:
                    source = fh.read()
                if strip_source:
                    code = compile(source, rel, "exec", dont_inherit=True, optimize=2)  # -OO drops docstrings
                    import marshal
                    data = marshal.dumps(code)
                    member_name = rel + ".codemarshal"
                else:
                    data = source
                    member_name = rel
                info = tarfile.TarInfo(member_name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    plaintext = buf.getvalue()
    nonce = os.urandom(_NONCE_LEN)
    blob = _aesgcm()(key).encrypt(nonce, plaintext, _MAGIC)
    with open(out_file, "wb") as fh:
        fh.write(_MAGIC)
        fh.write(struct.pack("<I", len(nonce)))
        fh.write(nonce)
        fh.write(blob)
    return out_file


# --------------------------------------------------------------------------- loading (user side, in memory)
def _decrypt_pack(path: str, key: bytes) -> dict:
    """Return {module_rel: (is_bytecode, data_bytes)} decrypted entirely in memory."""
    with open(path, "rb") as fh:
        head = fh.read(len(_MAGIC))
        if head != _MAGIC:
            raise ValueError(f"{path}: not an H2Vault sealed pack")
        (nlen,) = struct.unpack("<I", fh.read(4))
        nonce = fh.read(nlen)
        blob = fh.read()
    plaintext = _aesgcm()(key).decrypt(nonce, blob, _MAGIC)
    out: dict = {}
    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            data = tar.extractfile(member).read()
            if member.name.endswith(".codemarshal"):
                out[member.name[: -len(".codemarshal")]] = (True, data)
            else:
                out[member.name] = (False, data)
    return out


class SealedPackLoader(importlib.abc.Loader):
    """Execute a module from decrypted bytes; never touches the disk."""

    def __init__(self, rel: str, is_bytecode: bool, data: bytes, is_pkg: bool):
        self._rel, self._is_bytecode, self._data, self._is_pkg = rel, is_bytecode, data, is_pkg

    def create_module(self, spec):
        return None

    def is_package(self, fullname):
        return self._is_pkg

    def get_code(self, fullname):
        if self._is_bytecode:
            import marshal
            return marshal.loads(self._data)
        return compile(self._data, f"<sealed:{self._rel}>", "exec", dont_inherit=True)

    def exec_module(self, module):
        exec(self.get_code(module.__name__), module.__dict__)  # noqa: S102 - trusted, signed pack


class SealedPackFinder(importlib.abc.MetaPathFinder):
    """Map a top-level package name to modules decrypted from a sealed pack held only in memory."""

    def __init__(self, top: str, modules: dict):
        # modules: {dotted_name: (is_bytecode, data, is_pkg)}
        self._top = top
        self._modules = modules

    def find_spec(self, fullname, path=None, target=None):
        if fullname != self._top and not fullname.startswith(self._top + "."):
            return None
        entry = self._modules.get(fullname)
        if entry is None:
            return None
        is_bytecode, data, is_pkg = entry
        loader = SealedPackLoader(fullname, is_bytecode, data, is_pkg)
        spec = importlib.util.spec_from_loader(fullname, loader, is_package=is_pkg)
        return spec


def _rel_to_dotted(top: str, rel: str) -> tuple[str, bool]:
    """('nodes/sub/x.py' or '.codemarshal'-stripped) -> ('top.sub.x', is_pkg)."""
    rel = rel[:-3] if rel.endswith(".py") else rel
    parts = rel.split("/")
    is_pkg = parts[-1] == "__init__"
    if is_pkg:
        parts = parts[:-1]
    dotted = ".".join([top] + parts) if parts else top
    return dotted, is_pkg


def install_sealed_pack(path: str, key: bytes, top_name: str) -> SealedPackFinder:
    """Decrypt a sealed pack and register a meta-path finder so ``import top_name`` works, no .py on disk.

    Returns the finder (already inserted at the front of ``sys.meta_path``)."""
    raw = _decrypt_pack(path, key)
    modules: dict = {}
    for rel, (is_bytecode, data) in raw.items():
        dotted, is_pkg = _rel_to_dotted(top_name, rel)
        modules[dotted] = (is_bytecode, data, is_pkg)
    if top_name not in modules:
        modules[top_name] = (False, b"", True)   # synthesise the top package if the pack had no top __init__
    finder = SealedPackFinder(top_name, modules)
    sys.meta_path.insert(0, finder)
    return finder
