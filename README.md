<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# ZeroTrust Drive

<img src="assets/icon/zerotrust-drive.svg" width="96" alt="ZeroTrust Drive icon: a locked folder">

An encrypted drive for macOS and Linux. You work with ordinary files in the mount directory; on disk
and in the cloud there is only ciphertext. Files are encrypted with AES-256-GCM under a random
256-bit key that only your passphrase unlocks, and connections to cloud providers use post-quantum
key exchange by default (see [Post-quantum security](#post-quantum-security)).

The cloud storage service receives user content and filesystem metadata only as ciphertext.
What it can still see are the passphrase settings and the encrypted data key in `_kdf.json`, the
names, numbers and sizes of the encrypted files, timing, and account metadata. A provider's desktop
sync process runs on your computer and may have access to the separate plaintext mount, so
ordinary endpoint security remains necessary.

Every save writes exactly one new encrypted file that is never changed again. It holds the changed
file data in chunks of at most 4 MiB, the changed pages of the encrypted directory index, and the
list of all earlier saves. The [store format](docs/store-format-v4.md) has the details. Version
0.30 introduced this format; stores of older versions are upgraded with a script, see
[Upgrading from an older version](#upgrading-from-an-older-version).

Point `--encrypted-dir` at a fully local cloud-sync folder and its provider handles replication
of the ciphertext. Placeholder/on-demand storage is not a safe backing filesystem for this tool.
For Google Drive, `zdrive` can instead replicate a store outside any synced folder through the
Drive API itself; see [Native Google Drive API sync](#native-google-drive-api-sync).

Memory for file contents does not depend on file sizes. A read decrypts only the 64 KiB pages it
needs, and unsaved writes hold at most 64 MiB. Holes in sparse files take no space. The index is
held in memory, so memory does grow with the number of files: about 80 MB at 100,000 files.

If the store changes underneath a mounted drive, zerotrust-drive refuses the next save instead of
overwriting the other change. It also stops when it finds conflict copies made by a sync program,
cloud placeholders, or unknown files where only its own belong. The drive is then read-only until
it is mounted again, even if the conflicting file disappears. Preserve every copy before
reconciling. Never mount the same store on two computers at once.

Changes are saved after 5 seconds without another change, after at most 30 seconds of continuous
work, when a changed file is closed, and on every `fsync`. Opening files, or `fsync` without a
change, writes nothing.

### Quick start

1. Install zdrive. On Linux, install the `.deb` or the tarball from a
   [release](https://github.com/loxal/zerotrust-drive/releases), see
   [Linux installation](#linux-installation). On macOS 27 or newer, install and enable macFUSE
   (see [Prerequisites](#prerequisites)) and put the release's `zdrive-macos-aarch64` binary on
   your `PATH` as `zdrive`.
2. Run the guided setup with your Google account:

       zdrive setup --account you@gmail.com

   Setup shows its plan and asks before it changes anything. It asks twice for the drive
   passphrase (a new drive needs at least 12 characters), signs in to Google once in the browser or with a device
   code (see [Setup](#setup)), creates or joins the "ZeroTrust Drive" folder in My Drive, runs the
   first transfer and starts the drive automatically at login (macOS) or boot (Linux), see
   [Auto-start](#auto-start). By default the drive appears at `~/zdrive` and its encrypted store
   lives in `~/.local/share/zerotrust-drive/drive/store`.
3. Work in `~/zdrive`. Google only ever receives ciphertext.

Every question has a flag (`--name`, `--dir`, `--store`, `--passphrase-file`, `--no-autostart`,
`--yes`, ...; see `zdrive setup --help`), so setup also runs unattended. `zdrive doctor` checks an
installation without printing any secret.

**Unencrypted storage is opt-in.** `zdrive setup --plain` keeps an ordinary folder in sync with a
Drive folder of plain files that Google, and anyone with access to the account, can read; see
[Plain mode](#plain-mode). Encrypted storage stays the default.

**Your Google Drive on Linux.** Google offers no Drive app for Linux. `zdrive setup --mirror`
keeps all of My Drive as ordinary files in `~/GoogleDrive`, in both directions, as Drive for
desktop's "Mirror files" does; see [Mirror My Drive](#mirror-my-drive).

**Telemetry is on by default and never leaves your computer.** zdrive records local diagnostics
that help find performance and reliability problems; `zdrive telemetry off` turns them off. See
[Telemetry](#telemetry) and [PRIVACY.md](PRIVACY.md).

### Cloud backend guidance

For a new store on Google Drive, prefer [native Google Drive API sync](#native-google-drive-api-sync)
(beta since 0.17.0): it publishes a save only after everything that save needs, which Drive for
desktop does not guarantee, and it also runs on Linux. The folder-sync guidance below applies when
a desktop client replicates the encrypted folder.

API mode already keeps a complete copy on every side: every computer keeps a complete local
replica and Drive keeps a complete copy, with nothing streamed on demand. A Computers folder of
Drive for desktop is no better target: it backs up one computer and does not sync down to
another, Drive for desktop has no Linux client, and the bundled `drive.file` client cannot write
into a folder Drive for desktop created. In the [benchmark](#benchmark), a store in such a synced folder also took 1.1 to 39 times
as long to reach Drive and exposed incomplete states.

For folder sync, the primary recommended beta backing target is a dedicated folder in Google Drive `My Drive`, with Google
Drive for desktop configured to **Mirror files**. Mirror mode keeps ordinary local files and
best matches the POSIX `fsync` and atomic-rename behavior used here. Do not use Google Drive
Stream mode or a Shared Drive as the backing store.

iCloud Drive is an untested macOS-only target. Mark the complete encrypted folder **Keep
Downloaded** before use, because zdrive refuses placeholders. zdrive does not take part in macOS
file coordination, and iCloud has no general way to pause its sync, so moving to another computer is
less predictable than with Google Drive. Apple says that an iCloud Drive folder or file over 50 GB
is usually not eligible for sync. What counts is the size of the encrypted folder, including data
that nothing uses any more; [compaction](#compaction) sets that aside.

Proton Drive is an experimental macOS backing target. Use a dedicated folder under `My files`,
mark the complete encrypted folder **Make Available Offline**, and verify the client's last
successful synchronization before mounting or moving to another device. Proton's macOS client
uses Apple File Provider, and Proton officially warns that large numbers of small files can take
substantially longer to synchronize. A store has one file per save.
Proton's own end-to-end encryption is welcome defense in depth, but it is not part of this
project's trust argument: `zerotrust-drive` must independently encrypt and authenticate the data
before Proton receives it. Keep the ZeroTrust Drive passphrase separate, retain Proton's recovery
phrase or file outside Proton, and maintain an independent backup. The official Proton CLI is a
transfer tool rather than a mounted or continuously synchronized filesystem; rclone's
reverse-engineered Proton backend is not supported for a writable store.

Yandex Disk is an experimental secondary target. Since 0.25.0 `zdrive` supports native Yandex Disk
REST API replication for encrypted stores (`zdrive remote auth --provider yandex`, using
`https://cloud-api.yandex.net/v1/disk` with `overwrite=false` uploads, size/MD5 confirmation, and
listing-based fork detection; see [Yandex Disk REST API remote](#yandex-disk-rest-api-remote)). For
folder-sync mode, prefer a fully local synchronized folder, not WebDAV. Yandex's documented upload
cap is twice the current storage capacity for a 30-day accounting period that begins with the first
upload and then resets every 30 days. Frequent changes to large files and upgrades use it up
quickly. Yandex also warns that simultaneous multi-device editing can create duplicate
conflict copies or lose files. Keep the same one-writer and independent-backup discipline.

None of these providers supplies a multi-file transaction, a cross-machine writer lock, or a backup.
Use one active mount, wait for sync to finish before switching computers, and keep an independent
versioned snapshot. See the [2026 cloud backend and user-experience review](docs/cloud-storage-backends-2026-08.md)
for the technical tradeoffs, vendor documentation, and reported failure modes.

#### Durability

A save writes one new file, syncs it, gives it its final name in one atomic step, and syncs the
folder. Nothing that already exists is touched. After a crash the store therefore holds exactly the
old or the new state, and no recovery is needed. The
[store format](docs/store-format-v4.md#why-a-crash-is-safe) explains why this holds. The tests
inject an error after every write, sync and rename, and kill the process with a real `SIGKILL` at
the same points on APFS and ext4. Every push to `main` runs them, and mounts the real binary
through the Linux kernel (`tests/live_fuse.rs`).

A mount reads and authenticates the complete index and checks that every file it needs is there and
long enough. A partly synchronized store is therefore refused instead of extended. File contents are
checked on every read, and once a month slowly in the background. `zdrive verify` checks everything
at once. Damage never blocks the rest of the drive: reading the damaged part gives an I/O error,
and `zdrive doctor`, `zdrive remote status` and `zdrive verify` name it. Keep the complete encrypted
folder local, or a sync program will download all of it for these checks.

zdrive also remembers, outside the store, the newest save it has seen. If the store later turns
out to be older, for example because a backup was restored, it refuses to mount and explains
`--accept-older-state`. A computer that never saw the newer state cannot notice this.

The guarantee covers process crashes with one writer. It does not cover power loss on a disk that
lies about a finished sync, or a sync program that replaces directories during a save.

The store is durability-focused beta. Programs that `fsync` after every small write create one
file per `fsync`, at least a few KB each. The order in which cloud providers upload files remains
outside zdrive's control in folder-sync mode.

Retired evidence to recheck before changing the beta status:

- `docs/reliability-investigation-2026-08.md` - ZeroTrust Drive reliability investigation: v2
  durability findings, NSFileCoordinator and Proton Drive evaluations, the small-file measurement
  recipe and inline-`FileRoot` format decision, and APFS/ext4 kill-matrix verification records,
  2026-08-02 to 2026-08-05. Removed on 2026-10-10; read it with
  `git show 3bf59c0ca463:docs/reliability-investigation-2026-08.md`.

#### Files to keep

Back up `_kdf.json` separately with the encrypted store. It holds the encrypted data key: without
this one file nothing can be decrypted, even with the correct passphrase.

A directory with a key file but no save looks the same as a store that has not fully arrived from the
cloud. zdrive opens it only on the computer that created it, and only if nothing was ever saved in
it. Every other computer refuses. Wait until your sync program has finished, or restore the missing
files. Delete such a directory only when you know that no data was ever saved in it.

### Native Google Drive API sync

Since 0.17.0 `zdrive` can replicate a store to Google Drive through the Drive REST API itself, as
rclone does for its encrypted remotes, instead of leaving the upload to Drive for desktop. The
store stays a complete local directory, outside every folder a desktop client syncs, on each
computer that uses it. `zdrive` uploads the files it has already encrypted, so
Google only ever receives ciphertext. This mode also works on Linux, which has no Google desktop
client. It is beta.

Drive for desktop uploads changed files in its own order. In eight of the nine benchmark runs
below, measured with 0.17.0, it made a new `_root.age` visible on Drive while objects that root needs were still
missing: for 24-31 seconds with up to 261 missing objects after writing a 1 GiB file, for 86-89
seconds with up to 654 missing after 200 small edits, and in two of three runs with 2,000 small
files for 504-510 seconds with up to 6,003 missing. A computer that synchronized during such a
window would receive a store it cannot open.
API mode creates a root record only after everything that save needs has been uploaded and
verified, so Drive always holds a complete state.

#### Setup

[`zdrive setup`](#quick-start) runs every step below for you. To run them yourself, authorize a
named remote:

    zdrive remote auth --remote gdrive --account you@gmail.com

- Release builds carry zdrive's own Google OAuth client, listed as "ZeroTrust Drive", with the
  `drive.file` scope: zdrive sees only the files and folders it created itself, from any computer
  that uses this client, and never the rest of your Drive. Only a
  [mirror of My Drive](#mirror-my-drive) asks for full Drive access. It creates the folder "ZeroTrust Drive"
  in My Drive (`--folder-name NAME` chooses another name) or joins the one an earlier
  installation created. Before joining, it prints that folder's name, id, creation time, owner
  and the number of items at its top level; when several such folders exist it refuses and lists
  up to ten of them with the same details.
  `--folder-path A/B` places the remote at a nested path below My Drive instead, joining the
  folders an earlier installation created on that path. Folders you created yourself stay
  invisible to this client, so zdrive creates its own folder beside one of the same name.
- On a desktop the command opens the browser (`open` on macOS, `xdg-open` on Linux) and receives
  Google's answer on a loopback address, with PKCE and a `state` check. Over SSH, and on Linux
  without a graphical session, it prints a short code instead: open https://www.google.com/device
  on any phone or computer, enter the code and sign in. (Google's device sign-in cannot grant full
  Drive access, so a mirror prints an address to open instead and reads back the address the
  browser ends up at.) `--device-code` selects this flow
  anywhere. `--account` is suggested to Google, and a sign-in with another account is refused.
- The prompt asks for the store passphrase: it seals the refresh token with AES-256-GCM
  under an Argon2id key in `~/.config/zerotrust-drive/remotes/gdrive.json` (mode `0600`). Remote
  commands never accept the built-in demo passphrase or an empty one.
  [`zdrive change-passphrase`](#changing-the-passphrase) seals it again. `--passphrase-file FILE` reads it from a file only you can read.

A Google app password cannot reach Drive: app passwords serve older apps that sign in with a
password, such as mail clients, while the Drive API accepts only OAuth. The one-time consent above takes its place;
after it, zdrive refreshes its access on its own.

Google has not yet verified the "ZeroTrust Drive" brand, so its consent screen shows no link to the
privacy policy; the policy is [PRIVACY.md](PRIVACY.md). Sign-in and access work the same. A mirror's
full Drive access is a restricted scope: until Google has verified the app for it, the sign-in
first shows "Google hasn't verified this app" (choose Advanced, then Go to ZeroTrust Drive), and
at most 100 Google accounts can grant it.

#### Bring your own OAuth client

A build from source contains no Google client (release builds receive it at build time), and a
remote in a folder that zdrive did not create, such as a Computers folder of Drive for desktop,
needs the full `drive` scope (a mirror of My Drive gets it through the bundled client). Both use
your own client:

1. In the Google Cloud console, create a project and enable the Google Drive API.
2. Configure the OAuth consent screen as **External** and **publish it to production**. An app
   left in "Testing" receives refresh tokens that expire after seven days.
3. Create an OAuth client of type **Desktop app**, download its JSON, and save it as
   `~/.config/zerotrust-drive/google-oauth-client.json` with mode `0600` (a build without the
   bundled client uses that file by default), or pass it with `--client-file FILE`.

Then authorize with a folder of your choice:

    zdrive remote auth --remote gdrive --client-file ~/client.json --folder-path zerotrust-drive

Google shows an "unverified app" warning at consent; for your own client that is expected.
`--folder-path` is a slash-separated path below My Drive or below `--folder-id ID`; missing
folders are created and duplicate names are refused. On a host without a browser, `--no-browser`
prints the address and reads the redirected address back. A remote configured with your own
client keeps it on later `remote auth` runs, and every token refresh uses the client that issued
the token.

#### Post-quantum connections

Since 0.30.0 every HTTPS connection zdrive makes requires a post-quantum key exchange: it offers
only `X25519MLKEM768` over TLS 1.3. This applies to encrypted, plain and mirror remotes, sign-in,
token refresh and `remote remove`. A server without it is refused during the handshake, before any
request is sent. The error names the command that opts the remote out:

    zdrive remote tls --remote NAME --allow-classical-tls         # allow a classical fallback
    zdrive remote tls --remote NAME --allow-classical-tls=false   # require post-quantum again
    zdrive remote tls --remote NAME                               # show the setting

For a remote that does not exist yet, give `--allow-classical-tls` to `zdrive remote auth` (or
`zdrive setup`) instead. The flag is saved with the remote, so background services and later
sign-ins keep it. Changing it needs no sign-in and no passphrase; a running drive or sync has to be
restarted, and the command names the services that use the remote. With the flag zdrive still
offers `X25519MLKEM768` first, but accepts a classical group or TLS 1.2 when the server chooses it.

A refusal is not retried. A background service that meets one stops, like any
[failure that cannot heal by itself](#auto-start), until the remote is opted out and
`zdrive service install --name NAME` starts it again. A drive that is already mounted stops
syncing and keeps your writes on this computer.

**Google Drive works without the flag. Yandex Disk needs it:** on 2026-12-25 `www.googleapis.com`
and `oauth2.googleapis.com` negotiated `X25519MLKEM768`, while `cloud-api.yandex.net`,
`oauth.yandex.com`, `webdav.yandex.ru` and `downloader.disk.yandex.ru` refused it. A Yandex remote
from an earlier version stops syncing after the update until you opt it out. If you see the error
for Google, a device on your network probably intercepts HTTPS. The flag does not help there,
because zdrive does not trust such a device's certificate.

What this protects, and what it does not:

- Someone who records the connection today cannot decrypt it later with a quantum computer alone:
  they would have to break both X25519 and ML-KEM-768. That covers sign-in tokens, the contents
  of requests and, for plain and mirror remotes, your files on their way to and from Google.
- The files of an encrypted store do not depend on it. They are encrypted with 256-bit symmetric
  keys before they leave the computer. With `--allow-classical-tls` a recorded connection could
  later reveal the tokens and requests, but still only the ciphertext of the files.
- It does not make the connection's authentication post-quantum. The certificates of all providers
  still use classical signatures, so an attacker who already had a quantum computer while you
  connect could impersonate the server.
- It does not cover the sign-in page in your browser. What that connection uses is up to the
  browser and the provider.

`zdrive doctor`, `zdrive remote tls` and, for encrypted remotes, `zdrive remote status` show the
setting and what the last connection with each host negotiated:

    remote gdrive: TLS key exchange: post-quantum required (X25519MLKEM768 over TLS 1.3)
    last negotiated: X25519MLKEM768 over TLS 1.3 with www.googleapis.com (2026-12-25 19:04 UTC)

zdrive notes the group when it computes the shared secret of a connection with it, and reports it
only after the handshake, including the certificate check, has completed. The line is therefore
evidence for that one connection, not for later ones, and says nothing about the certificate's
algorithm.

What it costs, measured with the same zdrive against `X25519` alone, in alternating order:

- Each new connection sends about 1.2 KB and receives about 1.1 KB more. In 400 handshakes per group
  with `www.googleapis.com` on an M3 Max, the median was 22.8 ms against 22.5 ms, and the CPU time
  0.38 ms against 0.33 ms.
- For a whole transfer there was no measurable difference. 40 runs per group pushed and pulled 64 MiB
  in 64 files over 33 connections to a TLS server on the same machine. The push took 640 ms with
  either group on the M3 Max, and 832 ms against 844 ms on an x86 Linux server; the pull 238 ms
  against 235 ms, and 460 ms against 453 ms. Single runs varied by more than that.

An older zdrive reads the settings file of every remote that is not opted out. It refuses to read
one with the flag, so run `zdrive remote tls --remote NAME --allow-classical-tls=false` before you
go back to an earlier version.

#### Yandex Disk REST API remote

Since 0.25.0 `zdrive` also replicates encrypted stores directly to Yandex Disk through its REST
API (`https://cloud-api.yandex.net/v1/disk`, never WebDAV), sharing the same append-only pack/root
layout and listing-based fork detection as Google Drive. Yandex does not support the
[post-quantum key exchange](#post-quantum-connections) that zdrive requires by default, so its
remotes need `--allow-classical-tls`:

    # Authorize with a Yandex OAuth token stored in a private 0600 file
    # (ZDRIVE_YANDEX_TOKEN or a terminal prompt also works):
    zdrive remote auth --remote yandex --provider yandex --allow-classical-tls \
        --token-file ~/.config/zerotrust-drive/yandex.token

    # Or authorize with your own Yandex OAuth client JSON ({"client_id": "...", "client_secret": "..."}):
    zdrive remote auth --remote yandex --provider yandex --allow-classical-tls \
        --client-file ~/.config/zerotrust-drive/yandex-oauth.json

    # Store inside the Yandex Disk app folder (app:/) instead of full Disk (disk:/):
    zdrive remote auth --remote yandex --provider yandex --allow-classical-tls \
        --app-folder --folder-path ZeroTrust-Drive

    # A remote that an earlier version authorized; no new sign-in:
    zdrive remote tls --remote yandex --allow-classical-tls

The credential is sealed with AES-256-GCM under an Argon2id key derived from the store
passphrase in `~/.config/zerotrust-drive/remotes/<name>.json` (mode `0600`). Once authorized,
`zdrive remote push|pull|status|verify|gc|remove`, `zdrive --remote <name>`, and `zdrive doctor` work
the same way as on Google Drive. Yandex Disk remotes are encrypted-store only (`--plain` and
`--mirror` stay Google Drive only), upload packs and root records with `overwrite=false`, confirm
every upload's size and MD5 (including after HTTP `202 Accepted`), and delete advisory lease files
permanently on unmount. Keep Yandex's 30-day upload allowance (twice account capacity) in mind for
write-heavy stores.

If a pull stops partway through a pack, run it again with the same remote and local store.
On Yandex Disk, `zdrive` requests only the missing bytes and checks the entire pack before
using it. If the server ignores the range, the full response replaces the partial copy.
If a resumed pack fails its checksum, `zdrive` can retry once from the beginning within the
existing retry and time limits. A complete, valid staged pack needs no further download.

#### Mounting with automatic sync

Keep the store out of synced folders, then mount it with `--remote`:

    zdrive --remote gdrive --encrypted-dir ~/zerotrust.drive.encrypted --decrypted-dir ~/z.drive

- Before mounting, `zdrive` fast-forwards the store to the remote head. On a new computer an absent
  or empty `--encrypted-dir` becomes a replica of the remote store; with an empty remote folder a
  new store is created there. Diverged histories are refused before anything is mounted.
- If Google Drive is unreachable, the drive mounts offline after a few seconds and uploads once
  Drive is reachable again.
- Every save is uploaded shortly after it is durable locally. Bursts coalesce: the saves travel
  together in packs, and only the newest one gets a root record.
- Every 60 seconds the mount checks whether another replica has published. If one has, this mount
  latches read-only and explains how to recover; both histories stay preserved.
- A mounted replica refreshes an advisory lease every two minutes. Another replica's lease that was
  refreshed within ten minutes makes a new mount read-only.
- On unmount (Ctrl+C, SIGTERM or SIGHUP) the drive first flushes locally as before, then waits up to
  ten minutes for the final upload; another signal stops waiting. It exits with status 0 when
  Drive holds the final state, and with status **75** when it does not. Local data is durable
  in both cases, and the message names the exact `zdrive remote push` command that finishes the
  upload.
- On macOS the volume is named "ZeroTrust Drive - Google Drive" ("ZeroTrust Drive" without
  `--remote`). `assets/icon/zerotrust-drive.icns` can be pasted onto a folder in Finder's Get Info
  window; the mounted volume keeps the macFUSE icon.

#### Explicit commands

    zdrive remote push   --remote gdrive --encrypted-dir DIR   # upload the saves the remote does not have
    zdrive remote pull   --remote gdrive --encrypted-dir DIR   # fast-forward; an empty DIR becomes a replica
    zdrive remote status --remote gdrive --encrypted-dir DIR   # compare heads without changing either
    zdrive remote verify --remote gdrive --encrypted-dir DIR   # audit the remote copy; --full downloads every pack
    zdrive remote gc     --remote gdrive [--encrypted-dir DIR] # dry-run preview of reclaimable packs and roots

`push` and `pull` take the store's transaction lock, so they refuse a mounted store; a mount with
`--remote` already does both. `status` reports one of: in sync, local ahead (push), remote ahead
(pull), no remote store, remote store without a save, a different store, DIVERGED or FORKED, and exits with status 1 for the last three. A push resumes
interrupted uploads, including a resumable upload session that a killed process had begun.

On both providers, `remote verify --full` downloads every pack afresh, even if a local copy
is complete. It uses separate temporary files, so an audit does not consume an interrupted
pull's progress. Allow space for the packs being checked in parallel in addition to any saved
downloads. Omit `--full` to check the metadata, pack headers and that every needed save is there.

`zdrive remote gc` runs in read-only dry-run preview mode by default (with or without a local
`--encrypted-dir` metadata cache). Applying reclamation requires
`--apply --confirm-no-active-writers`; it fails closed on active writer leases, forks, damaged
root/epoch records, or missing saves, publishes a new authenticated epoch record under
`epochs/` to fence concurrent pushers and competing GCs, and deletes old root records before packs.
It reclaims packs that hold nothing the newest save needs, duplicate copies, and the root records of
earlier saves. A push that was interrupted before a cleanup, or that runs during one, uploads its
packs again instead of relying on packs that the cleanup may be deleting. Computers that are behind
can still catch up, because every save lists all earlier ones. Push a [compaction](#compaction)
first to make more packs unused. `--repack` moves what is still needed out of mostly unused packs
into new verified ones, and `--permanent` on Google Drive bypasses the 30-day Drive bin (Yandex Disk
deletes are always permanent).

A provider's listing can lag behind a recent upload, and packs whose root record it omits would
look unused. `remote gc` therefore also looks up the root records that replicas on this computer
have synced or left half-uploaded under the same remote name, and refuses to delete anything when

- the newest root record is older than a save one of those replicas has synced or an earlier GC has
  seen, or
- the remote holds packs but no root record, as after an interrupted first push.

In both cases push from the computer that holds the newest save and run it again. If the
message names the sync state of a replica you have given up, remove that directory. An unreadable
sync state stops `remote gc` too and is named. No check can see a push that another computer
finished moments ago, so run `--apply` only while no computer is pushing or has just pushed.

#### Removing a remote

    zdrive remote remove gdrive            # forget the remote on this computer
    zdrive remote remove gdrive --revoke   # also end the Google sign-in

`remote remove` deletes only this computer's records of the remote: its configuration, its sealed
Google credential, its sync state (or, for a plain remote, its index and lock) and the note of its
last connections. The local
store or folder, a plain folder's local trash and everything on Drive stay; the summary prints the
Drive folder's address so you can move it to the Drive bin yourself. It refuses while a service
definition uses the remote, naming each one, and while a sync or mount holds the replica. It asks
before removing on a terminal and needs `--yes` otherwise.

`--revoke` first revokes the Google grant. Google ends the whole grant of the bundled client,
which signs out **every** zdrive install of that Google account, on every computer; the
confirmation names the other remotes on this computer that share the account. An already revoked
grant counts as done; when the revocation fails, nothing is removed. An encrypted remote needs the
store passphrase to unseal its credential.

#### Remote layout

Inside the chosen Drive folder:

    zdrive-remote.json             plaintext marker: remote format, store format, creating version
    key-<store>-<number>-<md5>.json   exact copies of the store's _kdf.json, one per passphrase change
    packs/<md5>-<size>.zpk         save files, unchanged, in packs of about 64 MiB; names the GC epoch
    roots/<number>-<md5>.zr        names a published save; authenticated with the store's key
    leases/                        advisory leases of mounted replicas, named by random replica ids
    epochs/<epoch>-<id>.ze         append-only authenticated GC epoch fences (created lazily on first GC apply)

Files are created once under an id reserved in advance, so a retried upload cannot create a
duplicate, and normal replication never overwrites or deletes them (`zdrive remote gc --apply`
reclaims unused packs and old root records behind a monotonic authenticated epoch fence that keeps
concurrent pushers from publishing a save whose data is gone). Drive offers no conditional
update, so a push lists `roots/` first and refuses when Drive's newest save is not in the history
of the local one; two different saves with the same number are a fork that every command refuses to
touch. A pull authenticates the root record, requires the local save to be in the history of the new
one, and installs only the save files that are still needed, each checked page by page. Per-replica
sync state lives in `$XDG_STATE_HOME/zerotrust-drive/remotes/<name>/` (default `~/.local/state`), never
inside the store.

#### What Google sees

Google stores ciphertext, the non-secret passphrase settings with the encrypted data key, a random
store id, the number of passphrase changes, the number and sizes of packs, the
numbers and sizes of the saves, upload times, lease heartbeat times, and the OAuth
client that uploaded them. It never receives a passphrase, a key, a file name, or plaintext
content. Anyone holding the Google account can still delete or roll back the remote copy, so
keep an independent backup.

#### Benchmark

Measured with 0.17.0 and its store format, which wrote several files per save; 0.30 has not been
measured against Google Drive again. Same encrypted stores, same Google account and the same home
Internet connection, on an M3 Max
(14 cores, 36 GB RAM). The workloads were generated through
`ZeroTrustFs` without a kernel mount; each arm received byte-identical work. Drive for desktop
mirrored a folder in its normal Mirror configuration; `zdrive` pushed through the API. Times run
from local durability to the moment Drive held what another computer needs to open the final
generation: its root, the key material and every object. For `zdrive` that moment is the
creation and verification of the root record. For Drive for desktop it comes from listing the
folder through the API every two seconds, or as fast as a listing completes (about four seconds
for 6,006 files), until those files matched by size and MD5, so its times may be up to one
listing too long. Medians of three runs, alternating which arm went first:

| Workload | Store files | `zdrive` push | Drive for desktop | Native broken-root window |
|---|---|---|---|---|
| W1: one 1 GiB file | 264 | 35.6 s (21 Drive files) | 39.6 s | 24-31 s in every run, up to 261 objects missing |
| W2: 2,000 files of 4-64 KiB | 6,006 | 13.6 s (5 Drive files) | 528 s | 504-510 s in two of three runs, up to 6,003 objects missing |
| W3: 200 fsync'd edits to a 64 MiB file | 1,624 | 15.6 s (25 Drive files) | 119 s | 86-89 s in every run, up to 654 objects missing |

The W1 runs ranged 35.3-36.3 s for `zdrive` and 39.5-41.6 s for Drive for desktop. For W3 the
clock starts at the last edit's fsync; both arms uploaded while the edits ran. Drive for desktop
also uploads the store's local evidence files, which `zdrive` does not replicate because a
replica does not need them. In four of seven W3 runs, counting an earlier series, it still
lacked one or two files of the store when observation ended after 10-20 minutes; each one
identified was an evidence file. A fresh pull of W1 onto an empty directory took 30 s (median);
of W2, 38 s, which was bounded by one file and directory sync per installed object. Since 0.19.0 a
pull fsyncs each object as it is written and makes them all durable with one directory barrier
before the new root is installed; in interleaved release-build runs of the same 2,000-file pull on
this Mac, four rounds each, the median fell from 35.4 s to 6.0 s. Requests were not counted. The harness is
`src/remote/bench_tests.rs`; it needs a configured remote and runs only when asked.

#### Limits

- Normal replication never deletes a pack or root record. `zdrive remote gc` does, see
  [Explicit commands](#explicit-commands).
- A pull adds the new saves only when all of them are complete, so it needs free disk space for the
  missing data, plus 1 GiB of reserve.
- MD5 only proves the transfer. Corruption on Drive behind a correct MD5 is caught when a pull
  decrypts the pages, or by `zdrive remote verify --full`.
- Leases depend on clocks and on Drive listings, which may lag; they are skipped offline. Two
  computers mounted offline can therefore diverge. The second to push is refused and keeps its
  history; nothing is merged automatically. Use one active mount.
- If two computers create the remote store at the same moment, on Google Drive the store whose
  marker has the smaller id wins and the other is refused. On Yandex Disk both write the same
  files; a computer that finds the other's store there stops before it uploads any data and says
  how to continue. This narrows the race but does not close it: create a store from one computer.
- A remote folder of a version before 0.30 is refused and left alone. See
  [Upgrading from an older version](#upgrading-from-an-older-version).

### Plain mode

Plain mode is the opt-in alternative to encryption: an ordinary local folder kept in two-way sync
with a Drive folder of plain files. **Google, and anyone with access to the account, can read
every file**, and the files are readable in the Drive web interface. It needs no FUSE.

    zdrive setup --plain --account you@gmail.com       # folder ~/zdrive, Drive "ZeroTrust Drive (plain)"
    zdrive sync --remote plain --dir ~/zdrive          # one sync now
    zdrive sync --remote plain --dir ~/zdrive --watch  # keep syncing (local watcher + 15 s Drive poll)

Setup signs in, creates or joins the marked Drive folder, runs the first sync and installs
[auto-start](#auto-start), which runs `zdrive sync --watch`. Joining brings that folder's files to
this computer, so a plain folder found in My Drive is described first and joined only after a
yes on the terminal or with `--yes`; without either, nothing is saved. A folder named with
`--folder-id` or `--folder-path` is joined without asking. With `--watch`, zdrive watches the local
folder with `inotify` on Linux and CoreServices `FSEvents` on macOS, waking promptly after a short
debounce on local changes and skipping full local tree walks on quiet Drive-poll cycles, with a
periodic full local scan every five minutes as a backstop; if the watcher cannot initialize,
overflows, or hits the OS watch limit, it degrades cleanly to periodic full scans. The first SIGINT
or SIGTERM finishes the current cycle and runs a final one; a second stops at once.

Each cycle first applies Drive's change feed, then uploads what changed locally:

- A download lands in a temporary file next to its target, is checked against Drive's size and
  MD5 and flushed to disk, and only then replaces the file, and only if the local file is still
  the version zdrive last synced. The replaced version goes to the local trash described below.
- If a file changed on both sides, both versions are kept: the Drive version is renamed to
  `name (conflict YYYY-MM-DD HHMMSS host).ext` on Drive and locally, and the local version is
  uploaded as a new Drive file.
- An edit updates the Drive file in place, so its sharing and version history stay; a local
  rename or move becomes a move on Drive.
- A local deletion moves the Drive file to the Drive bin, recoverable for 30 days. A deletion on
  Drive moves the local file into `~/.local/share/zerotrust-drive/<name>/trash/`, kept for 30 days;
  zdrive never deletes a synced file outright. If the local file changed meanwhile, it is kept and
  uploaded again instead.
- Files modified less than two seconds ago wait for a later cycle, and an upload whose file
  changes while it is read is retried in the next cycle.
- Large uploads persist their resumable Drive session in the plain state and resume from Drive's
  confirmed offset after an interruption, restarting fresh if the local file changed or the
  session expired.
- Symbolic links, sockets, devices, other file systems and names that are not UTF-8 are skipped
  and counted; `.DS_Store`, `._*`, `Icon\r`, `.Trashes`, `.TemporaryItems`, Office and LibreOffice
  lock files (`~$*`, `.~lock.*#`), Vim swap files (`.*.swp`, `.*.swo`, `.*.swx`), and zdrive's own
  `.zdrive-*` names are ignored on both sides.

The index lives in `~/.local/state/zerotrust-drive/plain/<name>.json` and binds the remote to one
local folder: a remote has one plain replica per computer. The folder may not contain, or lie
inside, zdrive's own configuration, state or data folders, or overlap another auto-start instance's
folder, mount point or store.

Limits:

- With the bundled sign-in (`drive.file`), zdrive sees only the files zdrive itself created, on
  any computer. Files added through the Drive web interface or another app do not sync down;
  with your own OAuth client (full `drive` scope) or in a [mirror](#mirror-my-drive) they do. Google Docs, Sheets and other
  Google-native documents never sync, since they have no file content.
- Concurrent writers resolve through conflict copies, not locks. When both sides rename the same
  item, the local name wins.
- Names that differ only in letter case or Unicode normalization collide on macOS and become
  conflict copies.
- Hard links upload as separate files.
- A Drive edit that lands in the moment between zdrive's check and its upload can be overwritten;
  Drive keeps the overwritten content as an earlier revision of the file, typically for 30 days.

On macOS, if you already run Drive for desktop and only need plain files backed up, adding the
folder there (Computers) works without zdrive.

A sync never empties Drive because the local folder was emptied. A cycle moves nothing to the
Drive bin when it would bin more than 50 synced items that are also more than a tenth of all synced
items, when at least 90% (including all) of ten or more synced items are missing, or when the folder
lost the `.zdrive-root-id` file that binds it to its index (a folder replaced by another file
system, or restored without it). The missing items stay on Drive, the hold is persisted in the plain
state, and the warning (as well as `zdrive doctor` and `zdrive service status`) names the command
that applies the deletions after you checked them: `zdrive sync --remote NAME --dir DIR
--allow-deletions N`. The pull side enforces the same count and ratio thresholds before moving
remote-removed files to the local trash (leaving mirror excluded-store and ignored-item removals
unguarded). In `zdrive doctor --json`, held counts appear as the additive `held_deletions` and
`held_local_removals` fields on plain/mirror remote entries (and on plain service entries). A service
never applies held deletions by itself. A Drive folder is moved to the bin in
one step only while everything in it is synced; otherwise its synced contents go one by one and
the folder stays, so Google Docs or files zdrive never saw are not binned along with it. A file
whose owner does not allow you to download, change or delete it is set aside for an hour (doubling
up to a day) instead of being tried again every cycle, until it changes on Drive.

### Mirror My Drive

Google offers no Drive app for Linux. A mirror keeps all of your My Drive as ordinary files in a
local folder and syncs both ways, as Drive for desktop does with "Mirror files": every file is a
complete local copy, nothing is streamed on demand, and changes on either side reach the other.
**The files are not encrypted** - they are your existing Drive files, which Google can read. On
Ubuntu:

    sudo apt install ./zerotrust-drive_0.30.0_amd64.deb      # or _arm64.deb
    zdrive setup --mirror --account you@gmail.com

Setup explains the plan and asks before it changes anything. It signs in with full Drive access:
Google first warns that "ZeroTrust Drive" is not verified yet; choose Advanced, then Go to
ZeroTrust Drive, and allow access to your Google Drive files. Then it shows what My Drive holds -
files, bytes, and the Google Docs that stay on Drive - against the free space, and asks before the
first download. The folder `~/GoogleDrive` (`--dir DIR` chooses another) must be empty, so that
nothing already in it is uploaded into My Drive by mistake. With auto-start (the default) the
service downloads in the background and keeps syncing from then on; follow it with
`zdrive service status mirror` or `journalctl --user -u zerotrust-drive@mirror -f`. On a server
without a browser, setup prints an address to open on any computer; after the approval, paste the
address the browser ends up at (it starts with `http://127.0.0.1`, and may show an error page).

Without setup, the same takes two steps:

    zdrive remote auth --remote mirror --mirror --account you@gmail.com
    zdrive sync --remote mirror --dir ~/GoogleDrive --watch

A mirror follows the rules of [Plain mode](#plain-mode), including its local trash, conflict copies
and deletion guard, with these differences:

- Nothing is renamed on Drive. Two Drive files with the same name in one folder become
  `name.ext` and `name (2).ext` locally; a Drive name that cannot be a file name keeps its Drive
  name and gets a local one (`/` becomes `／`, too long a name is shortened with a short hash).
  zdrive remembers the Drive name, so edits, moves and deletions reach the right file. Renaming a
  file locally renames it on Drive.
- When a file changed on both sides, the Drive version keeps the name, and the local version
  becomes `name (conflict YYYY-MM-DD HHMMSS host).ext`, uploaded as a new Drive file.
- Google Docs, Sheets, Slides, forms and shortcuts have no file to download; they stay on Drive
  only. Files others shared with you that you did not add to My Drive are left out, and so are
  shared drives and zdrive's own encrypted and plain folders.
- The first listing asks for the contents of up to 50 folders at once, and up to four files
  download or upload at the same time.

`zdrive remote remove mirror` stops the mirror on this computer and keeps both the local files and
My Drive as they are.

### Auto-start

`zdrive setup` installs auto-start unless `--no-autostart` is given; `zdrive service` manages it
afterwards:

    zdrive service install --name drive --remote drive \
        --encrypted-dir ~/.local/share/zerotrust-drive/drive/store --mount-dir ~/zdrive
    zdrive service list                    # every instance with its state
    zdrive service status drive
    zdrive service uninstall drive         # keeps the definition; --purge --yes deletes it

An instance is defined once in `~/.config/zerotrust-drive/services/<name>.json` (mode `0600`).
The service manager only runs `zdrive service run <name>`, which reads that definition, recovers a
stale FUSE mount left by a crash, and then mounts the drive (or, in plain mode, keeps the folder
in sync). Installing an instance whose folder, mount point or store overlaps another auto-start
instance is refused.

- **macOS:** a LaunchAgent `~/Library/LaunchAgents/net.loxal.zerotrust-drive.<name>.plist` starts
  the drive at login and restarts it after a failure. Its log is
  `~/Library/Logs/zerotrust-drive/<name>.log`. The mount needs macFUSE enabled once, see
  [Prerequisites](#prerequisites).
- **Linux:** a systemd user unit `zerotrust-drive@<name>.service` (`Type=notify`, restarted on
  failure) starts the drive at boot. Boot start needs lingering for your user; zdrive enables it
  when polkit allows, and otherwise prints the exact `sudo loginctl enable-linger <user>` to run.
  Logs: `journalctl --user -u zerotrust-drive@<name>`.

A failure that cannot heal by itself stops the service instead of restarting it forever: a wrong
passphrase, a missing remote or service definition, a refused or binned Drive folder, a revoked
Google sign-in, a server without the required
[post-quantum key exchange](#post-quantum-connections) or an invalid mount point. The drive records the cause under
`~/.local/state/zerotrust-drive/services/<name>.refusal.json` and exits with status 78
(`EX_CONFIG`) on Linux, which the unit excludes with `RestartPreventExitStatus=78`, or 0 on macOS,
where the LaunchAgent restarts only after an unsuccessful exit. `zdrive service status <name>` and
`zdrive doctor` show the cause with the exact fix; `zdrive service install --name <name>` clears it
and starts the service again. Network outages, a busy mount point and I/O errors stay transient and
are restarted as before. Plain-sync services also write their last cycle status to
`~/.local/state/zerotrust-drive/services/<name>.cycle.json` whenever it changes, so `zdrive service
status` and `zdrive doctor` surface held mass deletions (with the `--allow-deletions` command) and
repeated sync cycle failures on both macOS and Linux. Since 0.19.0; `zdrive doctor` flags an
auto-start entry an older zdrive generated, and `zdrive service install --name <name>` rewrites it.

An unattended encrypted drive needs its passphrase without a terminal. On Linux with systemd 256 or
newer, zdrive encrypts it with `systemd-creds --user`, bound to the machine's TPM or host key,
into `services/<name>.cred`; systemd hands it to the drive only while it runs. Elsewhere, including
macOS and Ubuntu 24.04, it is kept in a file only you can read (`services/<name>.passphrase`, mode
`0600`, or your own file through `--passphrase-file`). Anyone who can read that file, or a backup
of it, can decrypt the drive, so keep the home directory protected. `--custody` selects the
method explicitly. [`zdrive change-passphrase`](#changing-the-passphrase) also replaces the
passphrase kept here.

On stop, the drive flushes locally and then waits up to 60 seconds (`--final-push-wait SECS`) for
its last upload. Data that missed it is durable locally and is uploaded first on the next start.
If a program still uses the drive, for example a terminal whose current directory is inside it,
the drive keeps serving and retries the unmount every second. After 90 seconds systemd or launchd
kills it. It keeps flushing acknowledged writes within 5 to 30 seconds while it waits, so only
writes from those last seconds can be lost, and the next start clears the stale mount.

At shutdown, systemd stops your user manager, and with it every user unit, within the user
manager's own stop timeout. Ubuntu's systemd package lowers that to 5 seconds
(`/usr/lib/systemd/system/user@.service.d/timeout.conf`) so that a hanging desktop service cannot
delay a shutdown, so on Ubuntu a final upload still running after 5 seconds is cut short. The
drive unmounts and flushes locally before it uploads, which normally takes well under a second,
and the next start uploads the rest; only another computer sees those last writes later. `zdrive
doctor` and `zdrive service install` report a timeout below 90 seconds. To give the final upload
the full 90 seconds, at the cost of shutdowns waiting that long for any hanging user service:

    sudo mkdir -p /etc/systemd/system/user@.service.d
    printf '[Service]\nTimeoutStopSec=90\n' | sudo tee /etc/systemd/system/user@.service.d/zz-zerotrust-drive.conf
    sudo systemctl daemon-reload

### Telemetry

zdrive keeps local diagnostics so that performance, resilience and reliability problems can be
found and fixed from evidence. **Nothing is ever uploaded.** Records are JSON lines in
`~/.local/state/zerotrust-drive/telemetry/<instance>/YYYYMMDD.jsonl`, kept for 30 days and capped
at 64 MiB (256 MiB at `full`).

| Level | Records |
|---|---|
| `off` | nothing; existing records stay until `zdrive telemetry purge --yes` |
| `standard` (default) | start and stop, one snapshot a minute, errors, sync and Google Drive request summaries |
| `full` | also a snapshot every 10 seconds, every operation slower than 250 ms, every Drive request with its status and retries, sync step events, and crash messages with paths removed |

Snapshots carry FUSE operation counts, latency histograms and error codes, store commit and fsync
times, upload and download volumes, retries and rate limits, post-quantum and classical TLS
handshakes, and the process's memory, CPU time and number of open files. Events name the key
exchange group and TLS version that were negotiated, never the host. Records never contain file or folder names, paths inside the drive, file
contents, passphrases, tokens, OAuth client secrets or your email address. A test drives the store,
sync and crash paths at `full` with canary names, paths and contents and searches every recorded
byte for them.

    zdrive telemetry status                # level, where it came from, location and size
    zdrive telemetry report --since 24h    # latency percentiles, errors, retries, restarts, crashes
    zdrive telemetry report --json         # the same as one JSON object, for tools and agents
    zdrive telemetry export --output zdrive-telemetry.tar   # to share manually
    zdrive telemetry off                   # or: telemetry level standard|full, telemetry on
    zdrive telemetry purge --yes

The level comes from `--telemetry LEVEL`, then the `ZDRIVE_TELEMETRY` environment variable, then
`~/.config/zerotrust-drive/telemetry.json` (written by the commands above), then `standard`.
Recording never blocks the drive: a full disk or an unwritable telemetry directory only loses
records, which are counted.

#### Overhead

Recording a file operation costs two clock reads and a few atomic counter updates; all file writes
happen on a separate thread. Before 0.18.0 was released, its cost was measured end to end against
0.17.0 through a real FUSE mount in an arm64 Linux container on an M3 Max, without Google Drive:

* W2 writes 2,000 small files and reads them back.
* W3 makes 200 fsync'd 4 KiB edits to a 64 MiB file.

Each workload ran nine times for each of four variants: 0.17.0, and 0.18.0 with telemetry `off`,
`standard` and `full`. Within each run the variants executed back to back, in a rotating order.
The ratios below pair each 0.18.0 variant with the 0.17.0 run from the same round; the brackets
give a 95% bootstrap interval.

| Workload | 0.17.0 median | `off` | `standard` | `full` |
|---|---|---|---|---|
| W2 | 17.8 s | 0.96 [0.90, 1.12] | 1.09 [0.89, 1.50] | 1.05 [1.00, 1.08] |
| W3 | 11.5 s | 1.04 [0.98, 1.07] | 1.04 [0.97, 1.16] | 1.05 [1.01, 1.21] |

**The result is inconclusive.** The declared margins were at most 3% slower at `standard` and at
most 5% at `full`. No interval fits within its margin, and none lies wholly above it, so neither
non-regression nor a regression is shown.

The host was shared, with a load average of 11 to 15. Back-to-back runs of the same round differed
by up to a factor of two, and the run-to-run spread exceeds the margins. Compared with 0.18.0 at
`off`, which is the same binary, the median cost is between -2% and +8%, with intervals reaching
+35%.

Every 0.18.0 variant's median p99 latency stayed within the range of 0.17.0's runs. All 72 runs
completed and unmounted cleanly, and no telemetry byte contained a canary file name. Telemetry
used at most 8 KiB per run.

A quiet-host rerun is listed in `TODO.md`. The artifacts, by SHA-256 prefix:

* zdrive 0.17.0 (07199d8): 779d9efa
* zdrive 0.18.0 (release tree): 238f3ad1
* harness: 7d93b14d

### Prerequisites

A FUSE implementation is required. Install the one for your OS:

- **macOS** - macOS 27 or newer with [macFUSE](https://macfuse.github.io/) 5.5.0 or newer: run
  `brew install --cask macfuse`, then enable macFUSE in System Settings > General > Login Items &
  Extensions > File System Extensions
- **Linux** - FUSE 3 (the `fuse3` package; the `.deb` below installs it for you)
- **Windows** - not supported (would require [WinFSP](https://winfsp.dev/) and a different FUSE crate)

[Plain mode](#plain-mode) needs no FUSE. `zdrive doctor` reports whether FUSE is ready and which
macFUSE version is installed.

On macOS, zdrive mounts through macFUSE's FSKit module, which runs in user space; no kernel
extension is involved. A mount on an older macOS or macFUSE is refused with the versions it needs.
macOS does not tell whether the module is enabled: `zdrive doctor` then reports macFUSE as
`unconfirmed`, and only a mount can tell. If macOS does not start the module, the mount warns after
30 seconds and fails after two minutes with the setting to check.

#### Linux installation

Every release has packages for x86_64 (`amd64`) and aarch64 (`arm64`) that run on Debian 12,
Ubuntu 22.04 and newer, and other distributions with glibc 2.34 or newer. On Debian and Ubuntu,
download the `.deb` from the [releases page](https://github.com/loxal/zerotrust-drive/releases)
and install it with apt, which also pulls in `fuse3`:

    sudo apt install ./zerotrust-drive_0.30.0_amd64.deb    # or zerotrust-drive_0.30.0_arm64.deb
    zdrive --version

On other distributions, install `fuse3` with the package manager (it provides `fusermount3`,
which mounts the drive for a regular user) and unpack the tarball instead:

    tar -xzf zdrive-0.30.0-linux-x86_64.tar.gz             # or zdrive-0.30.0-linux-aarch64.tar.gz
    sudo install -m 0755 zdrive-0.30.0-linux-x86_64/zdrive /usr/local/bin/zdrive

Each release also lists `SHA256SUMS`; check the downloads with
`sha256sum --check --ignore-missing SHA256SUMS`. Building from source (see
[Building](#building)) needs Rust and a C compiler (`build-essential` on Debian and Ubuntu); the
FUSE crate mounts through `fusermount3`, so neither `libfuse3-dev` nor `pkg-config` is required.

After installing, run `zdrive setup` for the guided first-time configuration.

#### macOS: permissions troubleshooting

On macOS, the privacy framework (TCC) can restrict access when the backing or mount location is
protected. An "Operation not permitted" or "Permission denied" result can also mean that the
mount is absent or ordinary directory permissions are wrong, so verify those conditions first.

If the location is TCC-protected, go to **System Settings > Privacy & Security > Full Disk
Access** and enable access for the terminal or application using the mount.

### Directory Layout

    ~/.local/share/zerotrust-drive/store/   encrypted store of a bare `zdrive` (below $XDG_DATA_HOME)
    ~/z.drive/                              FUSE mount point of a bare `zdrive` - local (you work here)
    ~/.local/share/zerotrust-drive/<name>/  store of a drive set up with `zdrive setup --name <name>`
    ~/.config/zerotrust-drive/              remotes, service definitions, telemetry level (all 0600)
    ~/.local/state/zerotrust-drive/         per-replica sync state and telemetry

The encrypted directory is auto-managed by zerotrust-drive. Do not modify its contents directly.
Both paths are overridable via justfile variables or CLI flags `--encrypted-dir` / `--decrypted-dir`.

Before 0.18 a bare `zdrive` kept its store in `~/g.drive/.zerotrust.drive.encrypted`. It no longer
looks there: pass that directory with `--encrypted-dir`, or move it, while it is not mounted, to
`~/.local/share/zerotrust-drive/store`.

### Usage

    just mount                                          # mount or create; prompts for the passphrase
    just populate                                       # create test files on the mounted filesystem
    just umount                                         # unmount (decrypted dir becomes empty)
    just mount                                          # remount - files reappear from encrypted storage
    just test                                           # run unit tests
    just release                                        # build optimized release binary
    just clean                                          # remove build artifacts (never the store)
    zdrive --version                                    # print the installed version

#### Stopping

Press Ctrl+C in the mounting terminal, or send SIGTERM or SIGHUP, to unmount. The drive then
flushes every acknowledged write to encrypted storage and exits with status 0, or 1 if any write
could not be persisted. If a program still has a file open, the unmount is refused rather than detached: the
drive reports it and keeps serving, and the next Ctrl+C or signal tries again once the file is
closed. A drive run as a service (`--service`, which `zdrive service` instances use) gets no second
signal, so it retries the unmount every second by itself until the file is closed. `just umount` and an external `umount` / `fusermount3 -u` flush the same way. A signal
received before the drive is mounted, for example at the passphrase prompt, restores the terminal
and terminates as usual.

### Upgrading from an older version

Version 0.30 reads only its own store format. It recognises older data, changes nothing, and
prints the commands that upgrade it: `zdrive doctor` prints them for everything it knows,
and so does every command that meets old data. A background drive stops with the same message
instead of starting again and again.

The upgrades are scripts, not part of `zdrive`. You need [Rust](https://rustup.rs). The printed
commands download the script and its lock file from the release, check both against the SHA-256
values built into `zdrive`, install the Rust version the script needs, and run it. The Linux
packages contain the same files, the `.deb` in `/usr/share/zerotrust-drive/upgrade`.

**An encrypted store** (`upgrade-store.rs`, from every earlier version):

1. Unmount it on every computer: `zdrive service uninstall NAME` for a background drive, which
   keeps its settings, or Ctrl+C where it runs. If the store lies in a folder that a sync program
   watches, wait until it is up to date, then pause the program.
2. Run the printed commands. With `--dry-run` before the path the script only checks the store and
   reports the space it needs. It asks for the passphrase, or reads `ZEROTRUST_PASSPHRASE`.
3. Mount as before, with the same passphrase, and check your files. A background drive starts again
   with `zdrive service install --name NAME`.
4. Delete the old store when you no longer need it. It stays unchanged beside the new one, as
   `store.v3-backup` for example. In a synced folder, both are uploaded until you delete it.

The script encrypts everything again into a new store beside the old one, reads it back, compares it,
and swaps the two in one step. It can be stopped at any time and run again. Until you delete the
old store you need space for both; the script checks that first. Earlier states are not carried
over; they stay in the old store. The script refuses a store whose last migration, first download or
passphrase change by an older version is unfinished, and names the version that can finish it.

**Google Drive and Yandex Disk folders of encrypted stores** are not converted. Upload the upgraded
store to a new folder, from the computer with the newest files:

    zdrive remote auth   --remote NEW --folder-name "ZeroTrust Drive 2"     # Yandex: --folder-path
    zdrive remote push   --remote NEW --encrypted-dir DIR
    zdrive remote verify --remote NEW --encrypted-dir DIR --full

On every other computer, sign in to the same folder and pull into an empty directory. Do not
upgrade the store there too: two upgraded copies count as two different stores.

    zdrive remote auth   --remote NEW --folder-name "ZeroTrust Drive 2"
    zdrive remote pull   --remote NEW --encrypted-dir EMPTY_DIR

Then point the background drive at the new remote with `zdrive service install --name NAME ...`,
forget the old one with `zdrive remote remove OLD`, and move its folder to the Drive bin yourself.

**Settings** (`upgrade-settings.rs`): remotes with your own Google OAuth client, and plain or mirror
folders first synced by 0.18. The script converts all of them at once and takes no path. A
plain folder upgraded this way does not yet know which Drive folder it was synced with, so if
files are missing on one side, the next sync holds the deletions until you confirm them.

**Going back.** Move the new store aside, give the old one its name back, and use the version that
wrote it. Changes made since the upgrade are only in the new store. Older versions refuse new
stores and folders and do not change them. One exception is worth knowing: a computer that mirrors
all of My Drive with 0.27.0 does not recognise the new encrypted folder as one, so update all
computers of an account.

**Removed in 0.30:** `--gc`, `--gc-quarantine`, `--gc-restore`, `--keep-generations`,
`--evidence-only`, `--allow-behind-remote` and `remote gc --prune-pre-checkpoint`. `--compact`
does their work. `--fuse-backend` and macFUSE's kernel extension are gone as well.

### Compaction

Old save files stay, so a store grows with each change. Compaction sets aside the files that hold
nothing the current state needs. What is still needed from mostly unused files is copied into a new
save first. Unmount the store everywhere, pause cloud sync, and run:

    zdrive --encrypted-dir DIR --compact --dry-run                  # only reports what it would do
    zdrive --encrypted-dir DIR --compact --confirm-sync-paused

The files move to `_zdrive-v4/quarantine/`. zdrive never deletes them, because it cannot rule out
that a sync program changes one of them at that moment. To free the space, check your files with
`zdrive verify --encrypted-dir DIR` and then delete that directory yourself. Until then, moving the
files back to `_zdrive-v4/saves/` undoes the cleanup. Compaction can be interrupted and run again.

A cloud folder has its own cleanup, `zdrive remote gc`, see [Explicit commands](#explicit-commands).

### Passphrase

The passphrase comes from the first available source:

1. the `ZEROTRUST_PASSPHRASE` environment variable;
2. the systemd credential `$CREDENTIALS_DIRECTORY/zdrive-passphrase` (when `CREDENTIALS_DIRECTORY`
   is an absolute path);
3. `--passphrase-file FILE`, an owner-only regular file (`0600` or stricter) containing a single
   UTF-8 line;
4. a prompt on the controlling terminal with echo off. A new store asks twice so a typo cannot
   lock the data away; mismatched entries change nothing;
5. without any of the above and without a terminal (or with `--allow-default-passphrase`), the
   built-in demo passphrase fallback applies. A new store refuses both the demo passphrase and an
   empty passphrase unless `--allow-default-passphrase` is passed, and `--service` and `zdrive
   remote` never fall back to it.

There is no option that takes the passphrase itself, because other local users can see command
lines. The explicit `--allow-default-passphrase`
override skips the prompt and exists only for throwaway tests. An existing store created with
either insecure value remains accessible but prints a warning.

    just mount                                          # prompt (recommended interactively)
    ZEROTRUST_PASSPHRASE="my-secret" zdrive             # environment, e.g. from a secret manager
    zdrive --passphrase-file ~/.config/zdrive.pass      # owner-only 0600 file, e.g. unattended
    cargo run -- --allow-default-passphrase              # throwaway new store only

The justfile never passes passphrases itself; it leaves the environment and the prompt to the
binary.

### Changing the passphrase

Unmount the drive, then run:

    zdrive change-passphrase --encrypted-dir DIR

It asks for the current passphrase and twice for the new one, which needs at least 12 characters.
Unattended, the new one comes from `ZEROTRUST_NEW_PASSPHRASE`. No file is encrypted again: the
passphrase only unlocks the store's random data key, so this takes a moment and nothing is
uploaded again.

It also updates the saved sign-ins of this store's remotes and the passphrases `zdrive service`
keeps for it. A passphrase file of your own is only named, so change it yourself. If anything could
not be updated, or the command was interrupted, run it again with the same two passphrases.

**Other computers.** The next push publishes the change. Another computer keeps working with the
old passphrase, says that it was changed elsewhere, and never switches by itself: run the
same command there with the same two passphrases.

**This does not lock out someone who already has your old passphrase** and an old copy of
`_kdf.json`, for example from the cloud provider's history. After a real leak, create a new drive
and copy your files into it.

### Performance

Version 0.30 writes one file per save, encrypts with the AES instructions of the processor and
checks only the index when it mounts. Compared with 0.29 on a mounted drive:

| Mounted on Linux | 0.29 | 0.30 |
|---|---|---|
| Write one file of 1 GiB | 9.9 s | 2.3 s |
| Write 300 files of 4 KiB, closing each | 42.0 s | 6.1 s |
| Append one byte and `fsync`, median | 118 ms | 16 ms |
| Mount | 1.85 s | 0.04 s |
| Read 1 GiB in order after a new mount | 1.84 s | 0.21 s |
| Random read of 4 KiB after a new mount, median | 6.3 ms | 0.01 ms |
| CPU time to write 1 GiB | 3.1 s | 0.64 s |
| CPU time to read 1 GiB | 1.73 s | 0.19 s |
| Peak memory while writing | 79 MiB | 76 MiB |
| Peak memory while reading | 32 MiB | 25 MiB |
| Encrypted files after all writes | 4,375 | 717 |

Medians of five alternating runs of release builds on a Ryzen 7 9700X with a btrfs disk and Linux
7.0. The encrypted files were still in the system's file cache when they were read, so the read
times show what zdrive costs, not the disk. How long a save takes depends mostly on how fast the
disk confirms a write: this one needs about 16 ms.

The next table was measured without a mount, on the store alone, on a MacBook with an M3 Max.
macFUSE adds its own time to that.

| Store on macOS | 0.29 | 0.30 |
|---|---|---|
| Save a file of one byte | 49 ms | 5.8 ms |
| Save 2,000 files of 4 KiB at once | 6.6 s | 0.02 s |
| Open a store with 2 GiB | 6.4 s | 0.03 s |
| Open a store with 100,000 empty files | 234 ms | 59 ms |
| CPU time to write and open 2 GiB | 20.6 s | 1.8 s |

What did not improve:

- Many small files that are written at once need up to 17% more memory, for example 35 instead of
  30 MB for 2,000 files of 4 KiB, because zdrive collects them for one save.
- Each changed file is still saved when it is closed, so copying many small files takes one save
  per file. Other requests wait while a save runs.
- A small change inside a large file still writes the whole 4 MiB chunk again.

### Limits

Filenames are limited by this implementation to **255 UTF-8 bytes** on its POSIX targets.
Operations that exceed this limit (create, mkdir, rename) return `ENAMETOOLONG`.

There is no fixed limit on the number of files, but the whole index is held in memory and a mount
reads all of it. The [format](docs/store-format-v4.md#limits) lists every other limit.

One process at a time can open a store. That lock works on one computer only: concurrent computers
remain unsupported, because a cloud folder has no lock that both would see in time.

### Encryption

Files are encrypted at rest with **AES-256-GCM** in pages of 64 KiB. Every page has its own
authentication tag, so a change, a swap or a truncation is noticed when the page is read, and a
small read does not decrypt a whole chunk. Each save file has its own key, derived with
HKDF-SHA256 from the store's data key, the store id, the save number and a random id. Within a file,
the nonce is the page number and a marker for the last page. No key ever encrypts two pages with
the same nonce, because a save file is written once and never changed. The implementation is
[aws-lc-rs](https://github.com/aws/aws-lc-rs), which uses the AES instructions of the processor.

A reference names the save, the position and the length of what it points to, and lives itself in an
authenticated page. An attacker therefore cannot pass off one chunk, index page or save as
another. Replacing the whole store by an older, valid copy is noticed only on a computer that has
seen the newer state, see [Durability](#durability).

Files are encrypted with a random 256-bit data key. The passphrase only unlocks that key: it is
stretched with **Argon2id**, the memory-hard KDF that won the Password Hashing Competition, using a
random 16-byte salt per drive and OWASP-baseline cost parameters (19 MiB memory, 2 iterations). The
salt and parameters are stored in plaintext in `_kdf.json`, next to the encrypted data key. A salt
is not a secret; its job is to defeat precomputation and to make two drives with the same passphrase
derive different keys. Memory-hardness is the primary defense against guessing the passphrase
from the ciphertext in the cloud, so choose a long one.

### Post-quantum security

Someone can record encrypted traffic or files today and try to decrypt them once a large quantum
computer exists. zdrive protects against that in two places:

- **Stored files** use only symmetric cryptography with 256-bit keys: AES-256-GCM, HKDF-SHA256 and
  Argon2id. The best known quantum attack on these, Grover's search, leaves about 128 bits of
  security. Public-key encryption such as ML-KEM would add nothing here, because no public key
  is involved. A weak passphrase stays the weakest link, with or without quantum computers.
  The 256-bit key makes AES 11 to 16% slower than a 128-bit key would. One core still encrypts
  8.8 GB/s on an M3 Max and 29 GB/s on a Ryzen 7 9700X, far more than a drive needs.
- **Connections** to Google Drive and Yandex Disk use only the hybrid key exchange `X25519MLKEM768`
  over TLS 1.3. A server without it is refused.
  `--allow-classical-tls` turns this off for one remote, see
  [Post-quantum connections](#post-quantum-connections). Yandex needs that flag today.

What this does not cover: the certificates of the providers are still signed with classical
algorithms. A quantum computer that exists while the connection is made could therefore pretend to
be the provider. It cannot decrypt connections that were recorded before.

#### On-disk format versions

| Version | Written by | How to recognise it |
|---|---|---|
| **4** | 0.30 and later | `_kdf.json` with `"format_version": 3`, and `_zdrive-v4` |
| **3** | 0.28 and 0.29 | `_root.age`, and `_kdf.json` with `"format_version": 2` |
| **2** | 0.10 to 0.27 | `_root.age`, and `_kdf.json` with `"format_version": 1` |
| **1** | 0.7 and later | `_index.age` and `_kdf.json`, but no `_root.age` |
| **0** | before 0.7 | `_index.age` but no `_kdf.json` |

zdrive opens only version 4. The older ones are recognised, left unchanged, and upgraded by a
script; see [Upgrading from an older version](#upgrading-from-an-older-version).

### Building

Build an optimized release binary and install it as `zdrive`:

    just release                                        # build + install to ~/.cargo/bin/zdrive
    just mount-release                                  # mount using the installed zdrive binary

#### Cross-compilation

Build release binaries for the supported macOS and Linux targets (the Linux cross-build requires
[cross](https://github.com/cross-rs/cross)):

    just release-macos                                  # aarch64-apple-darwin   -> target/dist/zdrive-macos-aarch64
    just release-linux                                  # x86_64-unknown-linux   -> target/dist/zdrive-linux-x86_64
    just release-all                                    # both supported targets

The Linux target uses `cross`, which handles toolchains and sysroot dependencies via Docker.
Install it with `cargo install cross`. Windows does not compile with the current Unix-only
`fuser` backend; `just release-windows` remains only as a fail-fast explanation of that limit.
