# ComfyUI-H2Vault

Protect the parts of a ComfyUI workflow you do not want copied, and still share the workflow.

- **Vaults**: select some nodes (or a group, or a subgraph) and protect them. They become one node whose inside is
  encrypted. It runs with ComfyUI's own scheduler like any subgraph, and its outputs feed the rest of the graph as before.
  Opening it for editing needs the vault password and - unless its author chose *Password only* - a second factor:
  an authenticator app, a passkey / security key / Windows Hello, a backup password or a recovery code.
- **Encrypted workflow files**: save the whole workflow as one encrypted file, opened with a key or a password.
  Files are compatible with [ComfyUI-Workflow-Encrypt](https://github.com/jtydhr88/ComfyUI-Workflow-Encrypt).
- **Concealed vaults (model and node identity)**: the person who runs a concealed vault sees only its title, its socket
  labels and the controls its author exposed - sampler, scheduler, steps, cfg, seed, denoise, sizes, prompts and
  "Model A / Model B". No model file name, node type or inner node name reaches their screen, saved workflow, history,
  job list, console or error messages while it runs.

![A protected vault next to ordinary nodes](docs/media/vault_node_classic.png)

## Install

- **ComfyUI Manager / comfy-cli** (once H2Vault is published on the Comfy Registry): search for "H2Vault", or
  `comfy node install ComfyUI-H2Vault`, then restart ComfyUI.
- **git**: in `ComfyUI/custom_nodes`, run `git clone https://github.com/Code2Collapse/ComfyUI-H2Vault`, then
  `<ComfyUI python> -m pip install -r ComfyUI-H2Vault/requirements.txt` and restart ComfyUI.

A git clone creates `custom_nodes/ComfyUI-H2Vault`; ComfyUI Manager and `comfy node install ComfyUI-H2Vault` create
the same folder. Install it once.

Requirements: `cryptography` 44 or newer (the only dependency; it never touches torch or numpy). Optional: `keyring`, to
keep H2Vault's local secrets in the operating system's credential store.

## Protect nodes (artists)

1. Select the nodes, or a group.
2. Right-click one of them and choose **Protect with H2Vault (sealed, authorized installations)** or **Protect with
   H2Vault (locked, password to run)**. The same actions are in the **H2Vault** menu and the command palette.
3. The dialog shows what becomes the vault, lets you name it, and explains who can run it. Type a password twice (or
   let it generate one) and press **Lock**.

![The protect dialog](docs/media/protect_dialog.png)

The nodes become one vault node, wired exactly as before. Protecting is one undo step. If anything fails on the way,
your nodes are put back exactly as they were and the dialog says what happened.

**Run it**: a Sealed vault simply runs on your installation and on the installations you authorized. A Locked vault
asks for its password once per browser tab.

**Open it**: double-click the vault (or press **Open...** on its card) and type the password. If the vault needs a
second factor, the same dialog then asks for one of the methods it accepts that are set up here, starting with the
one you used last. The real nodes open as a subgraph; edit them. When you leave the subgraph, the vault is encrypted
again at once. When a vault needs a second factor and none is set up on this installation, H2Vault asks you to set
one up.

**How should this vault be opened for editing?** One question in the lock dialog, *Lock parameters* and *Manage
access*:

| Choice | The vault accepts |
|---|---|
| Password only | the password alone (see the note below) |
| Password + authenticator app | a code of any authenticator app registered on the editor's computer |
| Password + passkey | a passkey, security key or Windows Hello |
| Password + backup password | the editor's backup password |
| Password + any second factor (most flexible, the default) | any of the three, whatever each editor set up |
| Advanced: build a policy | ANY one or ALL of the ticked factors, the recovery-code rule, and (per vault) particular authenticator apps |

With the five one-click answers, recovery codes are always accepted whenever a second factor is required. **Advanced:
build a policy** covers every combination (authenticator AND passkey, passkey OR backup password, all three ...): tick
the factors, choose *Any one of them (OR)* or *All of them (AND)*, choose what a recovery code may do, and optionally
*Only particular authenticator apps* of this computer. The dialog lists the authenticator apps already registered
here (reused by every vault - no new QR code per vault, with an *Add another authenticator* button), says which
factors are not set up yet, and shows the final policy in plain words before you lock. A recovery code never replaces
the vault password. Under AND it is **not accepted** unless the author chose *May replace ONE missing factor* or
*Emergency override* (a recovery code alone, with the password). The policy is stored inside the vault's encryption;
see [docs/AUTH_POLICY.md](docs/AUTH_POLICY.md). When a vault needs all of several factors, the open dialog asks for
each of them at once; after any successful check H2Vault says which one was used ("Used: Backup phone"), never a
secret. Vaults locked before this question existed
accept the authenticator app and recovery codes (they show as "Password + authenticator app"). **Password only is
weaker**: whoever learns the password can open the vault for editing on any editor installation, and its licence and
author-key actions need only the password too; running is not affected. Switching a vault to Password only (Manage
access) needs its current password and second factor. An H2Vault older than this reads a Password-only vault as
"authenticator + recovery codes" (stricter, never weaker).

**Second factor** (H2Vault menu › Second factor) lists every method with its state on this computer (set up / not
set up / not possible here and why) and one **Add** button each:
- **authenticator apps** (TOTP) - several, each with a name (your phone, a backup phone, a second editor's app):
  add, rename, remove; a code of any of them is accepted, once per app; codes 30 s early or late are accepted, and a
  code from a clock further off is answered with how far the clocks differ. Each app's secret is shown once (QR code
  and setup key) and kept in the secret store, one entry per app, never in a workflow or a log,
- **passkeys / security keys / Windows Hello** (WebAuthn; browsers allow them only on a name, so open ComfyUI as
  `http://localhost:<port>`, not `http://127.0.0.1:<port>`; a passkey belongs to the address it was made on),
- a **backup password** (a second secret, different from your vault passwords),
- **recovery codes** (8 single-use codes, shown once with a .txt download; *New set* first says how many working
  codes will stop working, and the dialog waits for "I saved the recovery codes"). The first authenticator setup
  shows the QR code and setup key, asks for a current code, and is confirmed only after you tick that you saved the
  recovery codes (the server checks this too). Adding another app keeps your recovery codes.
Each app and passkey shows when it was added and last used; after one proof the dialog also shows the last
authentication activity and what each vault this computer knows accepts. Up to 10 authenticator apps per
installation (`H2VAULT_MAX_AUTHENTICATORS` raises it, at most 50; each app is its own small credential-store entry).
Passkeys can be registered as *This device (Windows Hello, Touch ID)*, *Security key (YubiKey...)* or *Any*; why
these and not email / SMS / key files: [docs/AUTH_OPTIONS_EVALUATION.md](docs/AUTH_OPTIONS_EVALUATION.md).
Changing them needs one of your methods first. Removing the last authenticator app warns and asks for one more
proof. Removing a method that a vault needs is refused while that vault would then have no accepted method left on
this installation (not even a recovery code) - the answer names the vault and the fix; with recovery codes left it is
allowed after a warning. (H2Vault knows the vaults this installation locked or opened since 2026-11-23.) Email and SMS
codes are listed as not possible: they need a mail / SMS provider and a server online, and H2Vault works offline.
**Lost every method?** The administrator of the computer starts ComfyUI once
with `H2VAULT_RESET_SECOND_FACTOR=remove-all` (then removes it and restarts): every method is removed, nothing else.

H2Vault's password boxes never make the browser offer to save a password (masked text inputs plus the opt-outs of
1Password, LastPass, Bitwarden and Proton Pass). A Locked vault's password is asked once per browser tab; reloading
the tab keeps the unlock (the server waits 2 minutes before forgetting a tab that unloaded).

| You want | Choose |
|---|---|
| To share a workflow that runs on your machine and on machines you approve, without telling anyone a password | **Sealed - authorized installations** (default) |
| Anyone who knows the password to run it | **Locked - password to run** |
| It to run anywhere, and you accept that a knowledgeable person can extract it | **Portable** (obfuscation only) |

To let another installation run a Sealed vault: on that machine, right-click any vault > **My installation code**
(or H2Vault menu > My installation code), send the code (a public key, safe to share) or the key file, and paste it
under "Other installations" when you protect, or later in **Manage installations & editors**.

When a vault needs custom nodes a machine lacks, the run says how many packs are missing (never their names or
hosts), and offers **Install missing custom nodes** - only after a click, from github.com / gitlab.com /
codeberg.org / bitbucket.org, at the commit the author used. The packs are installed **sealed** (see below); H2Vault
never installs Python requirements and only says how many the packs need - ask the vault's author or your
administrator.

## Concealed vaults: share a pipeline without revealing its models or nodes

A vault can be sealed as **concealed**. Its author chooses the controls to expose; everything else stays inside the
encrypted payload:

- The recipient's vault node shows the title, the socket labels and the exposed controls only. Model choices appear as
  aliases ("Model A", "Model B"); the real file names are resolved on the server, inside the vault. Since 2026-12-01
  the node is compact in Nodes 2.0 too: the vault's hidden data no longer leaves an empty band under the outputs.
- Sealing refuses what would give the inside away: labels that name it, outputs that hand out a model / CLIP / VAE,
  and choice lists that show file names.
- While a concealed vault runs, the server rewrites progress, results, history, job list and errors so they name only
  the vault (errors become a plain sentence without a traceback), and console lines printed by its inner nodes become
  `[H2Vault] concealed output` - in the console, in the log panel and in log files ComfyUI writes with
  `--verbose LEVEL FILE`. An error names only the kind of step that failed ("failed step: Decoding").
- While it runs, the vault node shows **what the current step does in simple words** - "Loading models", "Preparing prompts", "Sampling", "Decoding", "Upscaling", "Saving results" - and "step 2 of 4". The words come from the kind of data a step takes and makes, never from its name, so they cannot reveal a node pack or a model. The step count counts these kinds of work,
  not the nodes inside, so it does not tell how big the inside is.
- **Hosted mode** (`H2VAULT_HOSTED=1`, for a render server you operate): model lists are emptied, the log and model-list
  routes are refused and only vault prompts are accepted.

Checked live (ComfyUI 0.39, frontend 1.53.10, both renderers, at the top level and inside a subgraph): nothing about
the inside reached the recipient, and a concealed run gives the same pixels as the same graph unconcealed.

**Conceal a vault**: in the protect dialog switch on **Conceal models and nodes**. The **Choose what to expose** list
shows every setting inside, grouped as sampler, scheduler, steps, cfg, seed, denoise, sizes, prompts, model choices and
other settings; the usual ones are ticked already. Rename what the recipient sees, tick a model choice to offer it as
named choices ("Model A", "Model B", or names you pick, each mapped to one of your files), and name the sockets.
**Preview as recipient** beside the list shows the vault exactly as the recipient will get it, checked by the same rules
as sealing; a name that would give the inside away is marked and must be changed before **Lock** works. Everything is
reachable with the keyboard. An editor who opens a concealed vault can remove the concealment (right-click inside it ›
**Remove concealment from this vault…**, after a confirmation); copies already sent stay concealed.

![Choose what to expose, with the recipient preview](docs/media/conceal_expose_dialog.png)

What concealment cannot hide on the recipient's own machine: code running in the same Python process (another custom
node, a debugger) can read the decrypted inside; the model files must be on their disk, and a file hash identifies a
public model; run time, step counts and comparing many outputs hint at the model. For real secrecy run the vault in
Hosted mode on a server you operate, behind your own login.

## A vault prepares itself: missing models and extensions arrive by themselves

A vault can carry, inside its encryption, where to download each model file it uses (URL, size, SHA-256). When
someone opens the workflow on a ComfyUI that lacks a model, H2Vault downloads it in the background - over HTTPS only,
resumable, capped at the declared size and checked against the SHA-256 before use. **Every downloaded model is
encrypted as it arrives** (2026-11-30): no readable byte is ever written to disk, not even a partial download. All
of them sit in one store, `models/.h2v/<id>.h2m`, where the id is derived from a secret key, so neither the folder
(checkpoint, LoRA...), the file name nor a public hash tells what a file is. Loaders that read through ComfyUI's
standard model loading decrypt it in memory; loaders that read files their own way (GGUF loaders, for example)
cannot use a store file. Copies kept in plain form by older versions are encrypted into the store and deleted. Model
lists in the browser (node menus, the model library, `/object_info`, `/models`, `/api/assets`) never show these
files, and their metadata is not served. The vault node shows only "Preparing this vault · 42 %"; the browser
never learns a file name, URL or folder.

**Missing extensions install sealed** (2026-11-30), from the commits pinned inside the vault. Each pack is fetched
into a private temporary folder; its Python modules are compiled, encrypted into one file in H2Vault's own user
folder, and the temporary copy is deleted. Nothing appears in `custom_nodes`: no folder, no `.git` remote, no
readable source. At start-up H2Vault loads them from memory (ComfyUI needs a restart after an install), and
`/object_info` never describes their nodes. Limits: a sealed pack carries only Python code, so its web UI and data
files are not available (the install says how many packs had such files); a pack that imports itself by its own
module name cannot load. Setting *H2Vault > Run > Install what a vault needs*: Install automatically (default) / Ask
first / Never.

**Load Video, Load Image and Load Audio inside a vault** (2026-11-30): when the author exposes a loader's file
picker (core, VideoHelperSuite, Load Video (C2C), any pack), the vault does not publish the author's file names.
The person who runs it picks from **their own** input folder (image sequences such as `shot.####.png` count as
video) or uses the **Upload** button, and the server accepts only a file of that kind inside their input folder.

**For authors:** the protect dialog lists the model files your selection uses under *Downloads for people who run
it*; paste an https:// link for each. H2Vault reads the size and SHA-256 from your own copy when it locks the vault.
Someone watching the machine's network or disk can still see download
hosts and sizes, and a public model can be recognised by its hash.

## Lock parameters: keep a node, hide its values

Right-click a node (or a selection, or a group) > **Lock parameters...**. Each node stays where it is, with its title,
colours and sockets; the values you tick are encrypted inside it, the ones you leave open stay editable. By default
every value is locked, and the node shows only its title and *3 values locked* - tick *Show the names of the locked
settings* or *Show what kind of node each one is* only if others may see them (otherwise even an error names only the
vault, and a node whose title is still its kind - "Load Checkpoint" - is shown as *Locked node*). Underneath, a Locked node is a one-node vault, so it uses the same profiles (Sealed, Licensed, Locked), runs on
ComfyUI's own scheduler and keeps its values out of the workflow file, PNG metadata, the queue and history. While it
runs, its locked values are blanked (`•••`) in error messages, progress text, text outputs and the server log. Nodes
locked together share their password: one prompt per browser tab unlocks the set. Right-click > **Unlock parameters
(remove protection)...** (password + authenticator) puts the original node back for good.

![Lock parameters](docs/media/lock_parameters.png)

## Licences: one workflow for everyone, one licence per installation

Protect with **Licensed - one licence per installation**. Share the workflow as widely as you like: it runs only on
installations you send a licence to (yours gets one automatically). Each person sends you their installation code
(right-click a vault > My installation code); right-click the vault > **Issue a licence...** (password +
authenticator) gives a short `h2vl1:` text or a `.h2vlicence` file - valid until a date and/or for a number of runs,
if you like. They add it with right-click > **Add licence...**; the vault node then shows *Licensed on this
installation* with the end date and the runs left. **Revoke licences (new licence key)...** re-seals the vault and
re-issues licences to the people you tick; **H2Vault > Licences issued** lists everything you issued; **Back up my
author key** keeps the key that signs your licences (without it you cannot issue licences for workflows you already
shared). Nothing is sent anywhere: there is no licence server.

What licences are: a way to stop **casual sharing** of the workflow file - passed on without a licence for the
receiving installation, it does not run. What they are not: copy protection. A workflow has ONE licence key, shared
by everyone you licensed; any of them can, with effort, extract it on their own machine and pass it on (a modified
H2Vault then runs the copy anywhere). Revoking someone means a new licence key and sending the new copy only to the
others.

| What a licence does | How |
|---|---|
| The workflow file alone does not run on an installation without a licence for it | The vault's data key is wrapped only under its licence key; the licence key travels only inside licences, wrapped to one installation's own X25519 key. **Not** proof against a licensee: they hold the licence key and can extract it |
| A licence works on one installation and for one workflow only | That installation's private key is needed to unwrap it; the licence names the workflow |
| Only you can issue licences | Ed25519 signature checked against your author key, which is bound into the vault (authenticated, cannot be swapped) |
| After *Revoke licences*, the new copy refuses the old licences | A new licence key |
| **Honour-system only:** end dates, run limits, the clock check, newest licence wins (the newest licence for a copy decides; an older one is never used instead) | Kept by the unmodified H2Vault on the other person's computer. Someone who changes software on their own machine can ignore them, and can keep running a copy they already hold. For limits that are truly enforced, run the vault on your own server (Hosted mode). |

**Revoking resets run limits:** *Revoke licences* re-issues new licences to the people you tick, and a re-issued
licence counts its runs from zero again (same end date, same limit).

**Author key backup and restore** ask for the password of one of your Licensed vaults and your authenticator code,
like issuing a licence; a backup can only be restored for workflows it signed. Replacing a different author key
needs an explicit tick, and the key it replaces is saved first to `ComfyUI/user/h2vault/author-key-backup-<date>-<id>.h2vauthor`
(encrypted with the same backup password). Protecting as Licensed (which creates your author key) and every licence
action answer only the ComfyUI page on this machine.

## Encrypted workflow files

- **H2Vault > Save workflow encrypted...**: choose **A key** (a random key, shown once - copy it or save it as a file;
  this installation can remember it) or **A password**. The file `<name>.h2vault.json` downloads.
- **Open it**: drag the file onto ComfyUI, or **Workflow > Open**, or **H2Vault > Open encrypted workflow...**. If this
  installation remembers the key it opens directly; otherwise it asks for the key or password. The decrypted workflow
  opens in a new, unsaved tab, so saving never overwrites the encrypted file.
- **Workflow-Encrypt files**: an `encrypted_data.txt` made by ComfyUI-Workflow-Encrypt opens with **H2Vault > Open
  encrypted workflow...** and its key; **Export for Workflow-Encrypt** in the key dialog writes a file that extension
  opens.
![The key, shown once](docs/media/workflow_key_dialog.png)

- **H2Vault > Remembered workflow keys...** lists the remembered keys by name (never the key) and forgets them.
- **H2Vault > Save workflow encrypted again (same key)**: after editing a workflow you opened from an encrypted file,
  save it with the same key (only a key this installation remembers; it never travels to the page) or password, so
  the people who have the key can open the new file too.

Once opened, the workflow is an ordinary workflow again. Protect the parts that must stay hidden with a vault.
**Images are not covered:** ComfyUI writes the workflow and the prompt into every PNG it saves, so images rendered
from a decrypted workflow carry it in readable form. Keep a pipeline out of images by protecting its nodes as a vault
(a vault's inside never reaches image metadata), or start ComfyUI with `--disable-metadata`. While a decrypted
workflow is open, the ComfyUI front end keeps a draft of it in this browser's storage.

## What it protects, and what it does not (for a CTO)

| Asset | Protection |
|---|---|
| The inside of a vault (nodes, wiring, values, model names) | AES-256-GCM. Locked: key from Argon2id(password). Sealed: a per-vault key wrapped with X25519 for each authorized installation, and with the password for editing. The header (format, vault id, KDF parameters, interface hashes) is authenticated. |
| Opening a vault for editing | Password + (unless the author chose Password only) a second factor the vault accepts (TOTP RFC 6238 single-use codes, WebAuthn passkeys with signature-counter check, a backup password, single-use recovery codes; backup password and recovery codes stored as scrypt hashes) + the vault's editor list. 5 wrong passwords lock that vault for 5 minutes and each further one doubles the wait (max 1 h); wrong second factors likewise per vault and across vaults; one key derivation at a time. |
| Workflow JSON, PNG metadata, history, logs, the queued prompt | The vault node carries only the encrypted payload and its public sockets / controls. Images and other files saved or previewed INSIDE a vault carry no workflow or prompt metadata. Server messages about inner nodes are rewritten to the vault; errors keep the inner node type and the message, never values or tracebacks (a concealed vault: only the kind of step). |
| Local secrets (install key, TOTP secret, remembered keys) | OS credential store (keyring) or an encrypted file in `ComfyUI/user/h2vault/`. Never in a workflow, log or git. |
| Routes that set up the second factor, manage remembered keys, licences or the author key, or install custom nodes | Answer only the ComfyUI page on the same machine (loopback peer + loopback Host + no cross-site request). |
| Licences (Licensed profile) | Ed25519-signed, offline, bound to one installation's X25519 key; the vault opens only with a licence key unwrapped there. End dates and run limits are honour-system (see *Licences*). |
| Locked nodes | One-node vaults: values only in the ciphertext; blanked in messages and the log while they run. |
| Passwords typed on a remote page over plain http | Every password field warns that the password travels unencrypted (use an SSH tunnel or https). |

### Limits of Lock parameters' blanking

While a Locked node runs, its OWN messages (its error text, progress text, text outputs and history) lose every
locked value - strings in their common spellings (as typed, escaped, with / or \\, any letter case), numbers in any
decimal spelling (7.5, 7.50, 7.5e0), True / False. The rest of the server log (logging records and `print()` output,
through ComfyUI 0.39's stdout / stderr interceptor that feeds `/internal/logs`) loses only locked text values of 3+
characters: blanking a locked `1` in every log line would hide everything else. Not covered: log handlers that
write elsewhere than stdout / stderr (e.g. a file handler another extension adds), encodings other than those above
(hex, base64, a value split across lines), and anything reading process memory. Older H2Vault versions (0.1.x)
refuse a Locked node ("made by a newer H2Vault"), so it never runs there without the blanking.

Honest limits: a machine that runs a vault has to decrypt its inside to run it, so someone who controls that machine
(memory, a debugger, a modified ComfyUI) can read it. A Locked vault can be decrypted by anyone with its password. A
Portable vault is obfuscation only. An opened encrypted workflow file is plaintext in that browser.

Design, module map and threat notes: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Settings

ComfyUI Settings > H2Vault:
- **Protect > Default profile**: which profile the subgraph protect dialog starts on.
- **Encrypted workflows > Remember keys**: whether new workflow keys are remembered by default.

Environment variables: `H2VAULT_NATIVE=off` stops vaults from running; `H2VAULT_INSTALL=off` turns off the consent
install; `H2VAULT_SECRETS_BACKEND=file` keeps secrets in the encrypted file instead of the OS store;
`H2VAULT_SECRETS_PASSPHRASE` sets that file's passphrase.
New encrypted files derive their key with Argon2id; older files (PBKDF2) keep working unchanged, and
`secrets_store.migrate_file_kdf()` upgrades one on request. Writes to the file hold a cross-process lock, so two
ComfyUI processes sharing one user folder do not lose each other's secrets.

## Using it next to ComfyUI-CustomNodePacks (C2C Vault)

H2Vault is a separate product with its own node ids, routes, settings, storage and file format, so both can be
installed together. A vault made by one is opened by that one; H2Vault refuses to put a C2C Vault inside an H2Vault.

## Licence

AGPL-3.0 (see LICENSE). H2Vault ports ComfyUI-Workflow-Encrypt by jtydhr88 (AGPL-3.0) and derives from the C2C Vault of
Code2Collapse ComfyUI-CustomNodePacks (Apache-2.0); see NOTICE.

## Readable in light and dark themes (2026-11-23)

Node panels from this pack were checked in both renderers, light and dark themes, two display scales and three zoom
levels. Dim text, badges and chips now reach the WCAG contrast of 4.5:1, and the C2C colours apply wherever a panel is
shown. Saved workflows are unchanged.

## Lock dialog: outputs judged by what they carry (2026-11-23)

A wildcard (*) output, for example from a switch node, no longer blocks locking when it carries an image or mask; a
real model output (also custom ones like SeC) is caught and named. Every problem sits on its output row with a fix:
remove the output, show it as its real type, or lock without concealment. The vault also checks output values when it
runs and stops if one would hand out a model.

## One protection question, several authenticator apps (2026-11-23)

- The lock dialog, Lock parameters and Manage access ask one question: *How should this vault be opened for
  editing?* - Password only, Password + authenticator app, Password + passkey, Password + backup password, or Password
  + any second factor (default); *Advanced: pick methods* for other combinations. Password only says what it gives up.
- Several authenticator apps per installation, each with a name; the Second factor page lists every method with its
  state and an Add button, explains what is not possible here (passkeys on 127.0.0.1, email, SMS) and refuses to
  remove a method a vault still needs.

## Second factor: your choice per vault, no save-password prompts (2026-11-23)

- Pick which methods may open a vault for editing: authenticator app, passkey / security key / Windows Hello, backup
  password, and recovery codes (always accepted as the fallback). Old vaults keep the authenticator + recovery codes.
- Recovery codes can be entered wherever the second factor is asked; the dialog says how many are left and makes a
  new set (shown once, downloadable). Passkeys need http://localhost:PORT (browsers refuse them on 127.0.0.1).
- Password boxes no longer trigger the browser's "Save password?" prompt, and a page reload no longer asks again for
  a Locked vault's password.

## Previews from inside show on the vault (2026-11-23, viewer 2026-11-24)

Lock preview or save nodes inside a vault and their results appear on the vault node when you queue it, in one
*Previews from inside* viewer (classic and Nodes 2.0, also when the vault sits inside a subgraph):

- **Navigation**: every preview is one entry - previous / next buttons, "3 / 7", and a chip per label that jumps to it.
  Switching never restarts the run, and each video keeps its own position, pause, speed, loop and volume.
- **Images** (Preview Image, Save Image, any node that shows images; PNG, JPEG, WebP, GIF, ...): fit, actual size,
  zoom buttons, + / - / 0 / 1 keys and the mouse wheel once the image is clicked (or Ctrl + wheel), drag to pan, a
  **Large view** over the whole window with previous / next, and *Original* to open the file. Animated GIF / WebP play.
- **Videos** (VHS Video Combine, Save Video, ...): a real player streamed from the file - play / pause, back / forward
  1 s, a draggable seek bar, current / total time, previous / next **frame** at the clip's own frame rate (VHS reports
  it; otherwise it is measured while the clip plays, and "assuming 30" shows until then), **reverse playback**, loop,
  speed 0.25x-2x, mute and volume, fullscreen, *Inspect* (the current frame in the large view) and *Frame* (save the
  current frame as PNG). Keys when the player has focus: Space play / pause, Left / Right (or , / .) frame step, Shift
  +Left / Right 1 s, J reverse, Home / End, L loop, M mute, F fullscreen. A format the browser cannot decode (ProRes in
  Chrome, for example) is said in words, with a link to the file.
- **Audio and text**: an audio player; text with a *Copy* button.
- **Live sampler previews**: while the inside runs, the sampler's frames show at the top of the viewer with
  "step 12 / 30" - core samplers (KSampler, KSampler Advanced, custom samplers), KJNodes' **Model Preview Override**,
  older servers without preview metadata, and Video Helper Suite's animated-preview format (also KJNodes' LTX2
  preview override): VHS draws those itself when its *animated previews* setting is on, else the viewer shows them.
  For a vault inside a subgraph, the subgraph's node also shows the frame.
  A new run clears them; the results replace them; if a run shows no results, the last frame stays, captioned.
- **Progress**: the vault's bar follows the step that runs inside (a sampler's steps).
- **Cached runs**: when ComfyUI serves the vault from its cache, its previews come back too.

How reverse playback works: browsers do not play video backwards reliably (Chrome and Firefox refuse a negative speed),
so the player keeps the video paused and steps it back one frame position at a time against the clock, one seek at a
time (slow decoders drop frames instead of piling up seeks).

ComfyUI's own image preview and live preview are no longer drawn on the vault node (they showed everything twice);
the history, the queue and the assets panel still list the files. Trade-offs: the queue's thumbnail of a running
job shows no live frame for a vault on the main graph (the frame is on the vault), and the vault node has no core
"Open Image" / "Save Image" menu entries (the viewer's *Original* and *Large view* replace them).

Each preview is labelled **Preview 1, Preview 2, ...** (the inner graph's order) or with a name you give in the lock
dialog (*Previews › Preview names*) - never with an inner node's name, type or id. The lock dialog has **Show previews
from inside on the vault** (on by default); off, nothing from inside shows and the vault's card says so. Inside an open
vault, right-click the canvas › *Previews on the vault…* changes it. The setting and the names are stored inside the
encryption.

What a preview can say: saved files keep the file name prefix / folder you set (the person who runs the vault sees
them in their output folder anyway; the dialog warns when a prefix is your own), and a text preview shows its text.
VHS's server file path is not passed on, nor KJNodes' sigma schedule. A file reference that is not a plain file name in
ComfyUI's output / temp / input folders (a path, "..", a drive letter) is never shown or linked: it is counted and
said. Live captions never name a node or an extension. Nothing of the viewer is saved; frames grabbed for *Inspect* /
*Frame* are released when closed. Concealed vaults show only the previews their author ticked, saved under H2Vault's
own neutral file prefix. Kinds the panel cannot show (anything that is not an image, video, audio or text) are named by
label and counted, never dropped silently.

## Downloads and installs (2026-12-02)

- New setting **H2Vault › Vault › Downloads**: when a vault needs models or custom nodes - `auto` (default, as before), `ask` (show the Prepare dialog first) or `never`.
- A running download shows **Cancel** (the partial file is kept and resumes); a failed one shows **Try again** without reloading the page.
- A failed custom-node install now says why; an already installed pack says to restart ComfyUI.
- Two vaults needing the same pack no longer install it twice at once (which could corrupt it).
- Preparing a vault no longer blocks the server while it scans model folders.
