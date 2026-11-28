"""B1: a sealed pack imports from memory with no .py on disk, and the wrong key / tamper is rejected."""
import os
import sys

import pytest

from nodes import sealed_pack

KEY = bytes(range(32))


def _make_src(tmp_path, top):
    src = tmp_path / top
    (src).mkdir()
    (src / "__init__.py").write_text("from .inner import answer\nNAME = 'sealed'\n", encoding="utf-8")
    (src / "inner.py").write_text("def answer():\n    'secret docstring'\n    return 42\n", encoding="utf-8")
    return str(src)


def test_roundtrip_imports_from_memory_no_py_on_disk(tmp_path):
    top = "h2v_demo_pack"
    src = _make_src(tmp_path, top)
    out = str(tmp_path / "pack.h2v")
    sealed_pack.seal_pack(src, out, KEY)

    # the sealed file holds no readable source
    blob = open(out, "rb").read()
    assert b"secret docstring" not in blob
    assert b"def answer" not in blob

    # remove the plaintext source so the import can only come from the sealed file in memory
    import shutil
    shutil.rmtree(src)

    finder = sealed_pack.install_sealed_pack(out, KEY, top)
    try:
        mod = __import__(top)
        assert mod.NAME == "sealed"
        assert mod.answer() == 42
        # no file was written anywhere under tmp for the module
        assert not any(f.endswith(".py") for _r, _d, fs in os.walk(str(tmp_path)) for f in fs)
    finally:
        sys.meta_path.remove(finder)
        for name in [n for n in sys.modules if n == top or n.startswith(top + ".")]:
            del sys.modules[name]


def test_wrong_key_is_rejected(tmp_path):
    src = _make_src(tmp_path, "h2v_demo_pack2")
    out = str(tmp_path / "p.h2v")
    sealed_pack.seal_pack(src, out, KEY)
    with pytest.raises(Exception):
        sealed_pack._decrypt_pack(out, bytes([1]) + KEY[1:])


def test_tamper_is_rejected(tmp_path):
    src = _make_src(tmp_path, "h2v_demo_pack3")
    out = str(tmp_path / "p.h2v")
    sealed_pack.seal_pack(src, out, KEY)
    data = bytearray(open(out, "rb").read())
    data[-1] ^= 0xFF
    open(out, "wb").write(bytes(data))
    with pytest.raises(Exception):
        sealed_pack._decrypt_pack(out, KEY)
