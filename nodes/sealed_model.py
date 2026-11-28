"""Encrypted-at-rest model weights (concealment design B2): no plaintext .safetensors on disk.

A protected weight ships as ``<name>.h2v`` = AES-GCM over the safetensors bytes. At load the bytes are decrypted in
memory and handed straight to ``safetensors.torch.load`` (no temp file); the plaintext buffer is wiped once the
tensors are built. The weights never exist as a readable file in ``models/``.

HONEST LIMIT (docs/CONCEALMENT_AT_REST_design.md): this stops copying the ``.safetensors`` off disk and sharing it.
A determined attacker who controls the machine can still read the decrypted tensors from process/GPU memory. Only
hosted execution (Option A) is leak-proof. The key is supplied at load time by the caller (keyring / org endpoint),
never stored beside the file.
"""
from __future__ import annotations

import os
import struct

_MAGIC = b"H2VMDL1\0"          # 8 bytes
_NONCE_LEN = 12
_CHUNK = 64 * 1024 * 1024       # 64 MiB AES-GCM chunks, so a multi-GB weight never needs one giant buffer


def _aesgcm():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


# --------------------------------------------------------------------------- packaging (org side)
def seal_model(src_path: str, out_path: str, key: bytes) -> str:
    """Encrypt a .safetensors (or any weight file) into ``out_path`` in AES-GCM chunks. Org-side tool."""
    if len(key) != 32:
        raise ValueError("seal_model: key must be 32 bytes")
    aes = _aesgcm()(key)
    with open(src_path, "rb") as src, open(out_path, "wb") as dst:
        dst.write(_MAGIC)
        index = 0
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            nonce = os.urandom(_NONCE_LEN)
            aad = _MAGIC + struct.pack("<Q", index)       # chunk index bound in, so chunks can't be reordered
            blob = aes.encrypt(nonce, chunk, aad)
            dst.write(struct.pack("<I", len(nonce)))
            dst.write(nonce)
            dst.write(struct.pack("<Q", len(blob)))
            dst.write(blob)
            index += 1
    return out_path


# --------------------------------------------------------------------------- loading (user side, in memory)
def decrypt_model_bytes(path: str, key: bytes) -> bytearray:
    """Decrypt a sealed model entirely in memory and return the plaintext safetensors bytes (caller should wipe)."""
    aes = _aesgcm()(key)
    out = bytearray()
    with open(path, "rb") as fh:
        if fh.read(len(_MAGIC)) != _MAGIC:
            raise ValueError(f"{path}: not an H2Vault sealed model")
        index = 0
        while True:
            head = fh.read(4)
            if not head:
                break
            (nlen,) = struct.unpack("<I", head)
            nonce = fh.read(nlen)
            (blen,) = struct.unpack("<Q", fh.read(8))
            blob = fh.read(blen)
            aad = _MAGIC + struct.pack("<Q", index)
            out.extend(aes.decrypt(nonce, blob, aad))
            index += 1
    return out


def load_sealed_state_dict(path: str, key: bytes, device: str = "cpu") -> dict:
    """Decrypt a sealed safetensors in memory and return its state dict; the plaintext buffer is wiped afterwards."""
    import safetensors.torch as st
    data = decrypt_model_bytes(path, key)
    try:
        state = st.load(bytes(data))                      # safetensors parses the whole header+tensors from bytes
    finally:
        _wipe(data)
    if device != "cpu":
        state = {k: v.to(device) for k, v in state.items()}
    return state
