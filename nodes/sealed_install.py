"""H2Vault (AGPL-3.0) - L9.360: a vault's missing custom-node packs are installed SEALED, never as readable folders.

Install: each pack is cloned at its pinned commit into a private OS temp folder (never under ``custom_nodes``), its
``.py`` modules are compiled to bytecode (docstrings stripped) and encrypted into ONE file
``<H2Vault user dir>/packs/<opaque id>.h2p`` (sealed_pack format), and the temp clone is deleted. No pack folder, no
``.git`` remote, no readable source and no name is left on disk; the answer to the browser is counts only.
Python requirements are never installed by H2Vault (it could replace torch / numpy) and are reported as a COUNT.

Load (ComfyUI start-up, from H2Vault's ``__init__``): every sealed pack is decrypted in memory, imported under an
opaque module name (``h2v_pack_<id>``) through sealed_pack's meta-path importer, and its NODE_CLASS_MAPPINGS are
registered through H2Vault. ``SEALED_CLASSES`` lists those class ids for concealment (hidden from /object_info).

HONEST LIMITS: only Python modules are sealed - a pack's web/JS files and data files are not available (the install
answer counts packs that had such files, never naming them); a pack that imports itself by its own absolute module
name cannot load; the plaintext clone exists briefly in the OS temp folder; decrypted code lives in process memory.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib
import logging
import os
import shutil
import stat
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from . import model_store, sealed_pack, sealed_sign, secrets_store

log = logging.getLogger("h2vault")
EXT = ".h2p"
SEALED_CLASSES: set = set()
_LOADED: set = set()
_INSTALL_LOCK = threading.Lock()        # audit 2026-12-02: two auto-installs of one pack shared one <id>.h2p.part


def store_dir() -> Path:
    d = secrets_store._user_dir() / "packs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def pack_id(url: str, commit: str) -> str:
    return hmac.new(model_store.master_key(), b"h2v-pack-id\0" + f"{url}\0{commit}".encode("utf-8"),
                    hashlib.sha256).hexdigest()[:32]


def pack_key(pid: str) -> bytes:
    return hmac.new(model_store.master_key(), b"h2v-pack-key\0" + pid.encode("ascii"), hashlib.sha256).digest()


def pack_path(url: str, commit: str) -> Path:
    return store_dir() / (pack_id(url, commit) + EXT)


def _rmtree(p: Path) -> None:
    def again(func, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        func(path)
    if p.exists():
        shutil.rmtree(p, onexc=again) if sys.version_info >= (3, 12) else shutil.rmtree(p, onerror=again)


def _extras(src: Path) -> tuple[int, bool]:
    """(requirement count, has non-Python files that a sealed pack cannot carry)."""
    from .packs import _requirements
    reqs = len(_requirements(src))
    extra = False
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".github")]
        for f in files:
            if not f.endswith((".py", ".pyc", ".md", ".txt", ".toml", ".cfg", ".gitignore", "LICENSE")):
                extra = True
                break
        if extra:
            break
    return reqs, extra


def install(want: list, *, git=None) -> dict[str, Any]:
    """Seal each pack; never names one. -> {installed, skipped, failed: [reason], requirements: {count[, note]},
    extra_files: int, restart}."""
    from . import packs as P
    git = git or P._git
    if P.disabled():
        return {"installed": 0, "failed": [f"installing is switched off ({P.KILL_SWITCH}=off)"], "restart": False}
    if len(want) > P.MAX_PACKS:
        return {"installed": 0, "failed": [f"more than {P.MAX_PACKS} packs - ask the vault's author"],
                "restart": False}
    with _INSTALL_LOCK:
        return _install_locked(want, git, P)


def _install_locked(want: list, git, P) -> dict[str, Any]:
    installed = skipped = reqs = extras = 0
    failed: list = []
    for p in want:
        why = P.check(p)
        if why:
            failed.append(why)
            continue
        out = pack_path(p["url"], p["commit"])
        if out.is_file():
            skipped += 1
            continue
        tmp = Path(tempfile.mkdtemp(prefix="h2v-"))
        src = tmp / "p"
        try:
            r = git(["clone", "--quiet", "--no-checkout", p["url"], str(src)])
            if r.returncode == 0:
                r = git(["checkout", "--quiet", "--detach", p["commit"]], cwd=src)
            if r.returncode != 0:
                failed.append(f"a pack could not be fetched ({P.clone_failure_reason(r.stderr or r.stdout or '')})")
                continue
            n, extra = _extras(src)
            reqs += n
            extras += int(extra)
            _rmtree(src / ".git")
            part = out.with_name(out.name + ".part")
            sealed_pack.seal_pack(str(src), str(part), pack_key(out.stem), strip_source=True)
            os.replace(part, out)
            signer = sealed_sign.org_signing_key()          # L9.406: org build machines sign what they seal
            if signer is not None:
                sealed_sign.sign_file(str(out), signer)
            installed += 1
        except Exception as exc:  # noqa: BLE001 - the reason is the exception TYPE only (its text names paths)
            failed.append(f"a pack could not be sealed ({type(exc).__name__})")
        finally:
            try:
                _rmtree(tmp)
            except OSError:
                failed.append("a temporary folder could not be removed; it is in the system temp folder")
    req: dict = {"count": reqs}
    if reqs:
        req["note"] = ("the installed packs need Python requirements that H2Vault never installs; ask the vault's "
                       "author or your administrator")
    return {"installed": installed, "skipped": skipped, "failed": failed, "requirements": req,
            "extra_files": extras, "restart": installed > 0}


def load_all(mappings: dict, display: dict) -> int:
    """Import every sealed pack and register its nodes into H2Vault's mappings. -> number of classes added."""
    try:
        files = sorted(store_dir().glob("*" + EXT))
    except Exception:  # noqa: BLE001
        return 0
    try:
        org_pub = sealed_sign.org_public_key()
    except (ValueError, OSError):
        log.warning("H2Vault: the organization signing key is configured but unreadable - no sealed pack loads")
        return 0
    added = 0
    for f in files:
        top = "h2v_pack_" + f.stem
        if top in _LOADED:
            continue
        try:
            if org_pub is not None:                         # L9.406: signed packs only; unsigned = legacy, no key set
                sealed_sign.require_signature(str(f), org_pub)
            sealed_pack.install_sealed_pack(str(f), pack_key(f.stem), top)
            mod = importlib.import_module(top)
        except Exception as exc:  # noqa: BLE001
            log.warning("H2Vault: a sealed pack could not load (%s)", type(exc).__name__)
            continue
        _LOADED.add(top)
        for cid, cls in (getattr(mod, "NODE_CLASS_MAPPINGS", None) or {}).items():
            if cid in mappings:
                continue                                  # never shadow an installed node
            mappings[cid] = cls
            SEALED_CLASSES.add(cid)
            added += 1
        for cid, name in (getattr(mod, "NODE_DISPLAY_NAME_MAPPINGS", None) or {}).items():
            if cid in SEALED_CLASSES:
                display[cid] = name
    return added
