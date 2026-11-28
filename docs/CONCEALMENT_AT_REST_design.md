# H2Vault — concealing the custom nodes and models at rest (design)

Owner requirement (2026-11-29): a user running a protected workflow must **not be able to read or debug** the
custom-node source under `custom_nodes/` or the model weights under `models/`, so a workflow or the organization's
know-how cannot be leaked. Ship **both** delivery options. Written before code per A7.

## The one honest limit (read first)

Code and weights that a program on the **user's own machine** executes can, in principle, be recovered by the owner
of that machine: they can attach a debugger to the Python process, dump its memory, or read the key the process must
itself hold to decrypt. This is the DRM reality — there is **no local scheme that makes files truly unreadable to a
determined local admin.** Any claim otherwise would be false (standing order 6). Therefore:

- **Only Option A (hosted) is leak-proof.** The sensitive nodes and weights never leave the org's machine.
- **Option B (encrypted local)** raises the bar from "open any file in a text editor / copy the .safetensors" to
  "defeat encryption + an anti-debug importer + memory extraction." That stops casual copying, screenshots of source,
  and sharing the folder — the realistic leak paths — but not a skilled attacker with the box. We ship it clearly
  labelled as such, never as absolute.

The owner is told this plainly; both options are built; Option A is the default for anything the org deems truly
secret.

## Option A — hosted execution (leak-proof) — extend what exists

`H2VAULT_HOSTED=1` already exists (`concealment.hosted_enabled`, `hosted_allowed_classes`). The protected subgraph's
real nodes and its models live **only** on the org server; the user's ComfyUI holds a thin proxy node that sends the
exposed parameters (sampler/scheduler/seed/etc.) and receives the output image/video. Nothing sensitive is ever on
the user's disk or in the user's process.

Slices:
1. A1 — proxy node: exposed params in, result out; calls the org endpoint with the vault id (no node ids, no model
   names in the request or the error text — reuse `Concealer.filter_log_text`).
2. A2 — server side: runs the real subgraph from the vault, returns only the media; refuses any request that asks
   for intermediate tensors or object_info of the hidden nodes.
3. A3 — auth: org token (keyring, never in the workflow JSON), per-seat; revoke = instant cut-off.

## Option B — encrypted-at-rest local install (hardened, not absolute)

### B1. Encrypted node package (no `.py` on disk)
- A protected pack ships as `pack.h2v` = AES-GCM (reuse `crypto.py` AESGCM + X25519 to the org key) over a tar of the
  node modules. No readable source on disk.
- A **meta-path importer** (`importlib.abc.MetaPathFinder`/`Loader`) decrypts in memory and executes modules from
  bytes — nothing is written to `custom_nodes/<pack>/*.py`. Key is fetched at runtime (keyring / org endpoint), never
  stored beside the package.
- Compile to `.pyc`-from-memory and strip docstrings/comments before packaging, so even a memory scrape yields
  bytecode, not commented source.

### B2. Encrypted models (no plaintext `.safetensors` on disk)
- Store weights as `<name>.h2v` (AES-GCM, chunked). A `folder_paths`/loader shim decrypts **streaming** into the
  loading tensor, so the full plaintext file is never written to `models/`.
- Where a library insists on a path, decrypt to an OS secure temp that is memory-backed where available and shredded
  on close (extend the `clip.abort()`/secure-delete pattern already in OmniScale/H2Vault).

### B3. Close the debug surfaces the owner named
- Deny the ComfyUI routes that would reveal them, for protected ids/models: `/object_info` (already partly redacted —
  `_redact_object_info`), any route that lists or reads `custom_nodes/`, the manager's file browser, `/api` dumps.
- Refuse execution when a debugger/inspector is attached to the process in Option B's "strict" mode
  (`sys.gettrace()`, `PYTHONINSPECT`, known inspector modules) — a deterrent, documented as such.
- Reuse the existing log/metadata concealment so tracebacks and previews never print a hidden name or path.

### B4. Signing + key handling (the owner's "signed vaults")
- A pack/model is usable only if signed by the org key (Ed25519). The private key never ships; the public key pins
  trust. This is also what gates Option B auto-install (ties into the provision design).
- Decryption key delivery: keyring or a short-lived token from the org endpoint; bound to the seat; revocable.

## What we promise, exactly
- Hosted: the files are never on the user's machine — leak-proof.
- Encrypted local: no readable source or weight file on disk, debug routes denied, casual copy/share defeated; a
  determined local attacker with memory access can still extract — stated in the node UI and NOTICE.

## Slice order (ledger L9.300)
1. This design (done).
2. B3 debug-surface denial (pure defence, no behaviour change) + tests.
3. B1 encrypted importer (round-trip test: encrypt a tiny pack, import from bytes, no .py on disk).
4. B2 encrypted model shim (round-trip a small tensor, assert no plaintext written).
5. B4 signing + key delivery.
6. A1–A3 hosted proxy.
Each slice: tests local, pre-push gate, honest status words.
