<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# Store format v4

This document defines the encrypted store that zdrive 0.30 and later reads and
writes, and explains why a crash cannot damage it. The scripts in `upgrade/`
write this format too, so any change here needs a new format version.

**The idea:** every save is one new file that holds everything the save changed.
A save file never changes after it got its name. The one with the highest number
is the current state of the drive.

## What changed from v3

| Part | v3 | v4 |
|---|---|---|
| A saved change | 5 new files, 15 syncs, one atomic exchange | 1 new file, 2 syncs, one rename |
| Encryption | XChaCha20-Poly1305 | AES-256-GCM |
| Smallest unit that can be read | One chunk of up to 4 MiB | One page of 64 KiB |
| Checksums of encrypted data | BLAKE2s in every reference | None. The encryption authenticates every page |
| Proof of earlier saves | Evidence files, ledger, checkpoints | Each save leads to a list of all earlier save ids |
| Mount | Reads and decrypts all data | Reads the index, checks that the data files are there |
| Deleting old data | Plan, quarantine and restore of single objects | Whole save files that nothing uses |

The index, the content tree and the binary encoding are nearly the same as in v3.
zdrive contains no v3 reader. It recognises older stores by their file names and
prints the upgrade command. `git show v0.28.0:docs/store-format-v3.md`
describes the old format.

## Files

```text
_kdf.json                              passphrase settings, store id, locked data key
_zdrive-v4/saves/<number>-<id>         one save
_zdrive-v4/saves/<number>-<id>.partial a save that was never finished
_zdrive-v4/incoming.partial/           a download that is not complete
_zdrive-v4/incoming-<number>-<id>/     a complete download that is being added;
                                       its name is that of its newest save
_zdrive-v4/quarantine/                 save files that a cleanup set aside
```

The number has 20 decimal digits and starts at 1. The id is 16 random bytes in
hexadecimal.

File names and contents are encrypted, but the store still tells an observer
something: how many saves there were, when, and how large each one was. Size and
time can hint at what was saved. All-zero chunks and trailing zeros are not
stored, so the size of a save also depends on the data. Nothing is padded.

`.DS_Store`, `.localized` and names starting with `._` are ignored. Any other
unknown name in `saves/` stops the mount, because it could be a save that a sync
program renamed or has not finished downloading.

## Keys

`_kdf.json` is the only plaintext file. It is JSON and holds:

| Field | Meaning |
|---|---|
| `format_version` | 3. Earlier versions of zdrive stop at this number and change nothing. |
| `cipher` | `aes-256-gcm`, for the data key and all saves |
| `algorithm`, `salt`, `m_cost`, `t_cost`, `p_cost` | Argon2id settings and a random 16-byte salt |
| `store_id` | Random 16 bytes, fixed for the life of the store |
| `passphrase_check` | 32 bytes that show whether a passphrase is right |
| `locked_data_key` | The random 32-byte data key, encrypted: 48 bytes |
| `replaces` | MD5 of the key files this one replaced, oldest first, at most the last 16. Absent before the first passphrase change. |

Argon2id (version 0x13) turns the passphrase and the salt into 32 bytes. HKDF
turns those into two values: `passphrase_check`, and the key that opens
`locked_data_key`. The table under "Key derivation" has the exact inputs.

The data key is locked with AES-256-GCM and a nonce of 12 zero bytes. That is safe
because every lock has a new random salt, so its key is used once. The associated
data covers all other fields except `passphrase_check`, so parts of two files
cannot be combined. It is the text `zerotrust-drive v4 key file`, then, in the
encoding described under "Binary encoding":

```text
format_version 32, cipher text, algorithm text, salt bytes,
m_cost 32, t_cost 32, p_cost 32, store_id 16 bytes, replaces [md5 16 bytes]
```

The check comes first. If it does not match, the passphrase is wrong or the key
file is damaged, and nobody can tell which. If it matches but the lock does not
open, the key file is damaged. Because of the check, nobody can build a key file
that opens with several passphrases.

Changing the passphrase locks the same data key under a new salt, replaces
`_kdf.json` atomically, and touches no save. `replaces` tells a computer with a
remote whether its key file or the published one is newer. Someone who has the
old passphrase and an old copy of `_kdf.json` can still open the data. After a
real leak, copy the files into a new store.

All keys are symmetric and 256 bits long. No public-key encryption protects
stored files, so there is nothing in them that a quantum computer could break
with Shor's algorithm. A 256-bit key does not mean 256 bits of protection against
forged data: the tag of a page has 128 bits.

## Key derivation

HKDF is HKDF-SHA256 of RFC 5869, always extract and then expand, with 32 bytes of
output. These are all its uses. Integers are little endian, `||` joins bytes, and
an id is 16 random bytes that are new for every message. The authenticator of a
root record is the output itself: only somebody with the data key can compute it,
and it tells nothing about the key.

| Purpose | Key material | Salt | `info` |
|---|---|---|---|
| `passphrase_check` | Argon2id output | store id | `zerotrust-drive v4 passphrase check` |
| Key of the lock | Argon2id output | store id | `zerotrust-drive v4 lock` |
| Key of a save | data key | store id | `zerotrust-drive v4 save` \|\| number 64 \|\| id |
| Authenticator of a root record of a remote | data key | store id | `zerotrust-drive v4 remote head` \|\| number 64 \|\| id of the save |
| Key of a cleanup record of a remote | data key | store id | `zerotrust-drive v4 remote epoch` \|\| epoch 64 \|\| record id \|\| id |
| Key of a saved sign-in | Argon2id output | its Argon2id salt | `zerotrust-drive v4 sign-in ` \|\| name of the remote \|\| id |

A saved sign-in is a setting of one computer and not part of the store. It has its
own random Argon2id salt.

## Encryption of a save

The plaintext is cut into pages of 65,536 bytes. Only the last page may be
shorter, and it holds at least one byte. Each page is encrypted with AES-256-GCM
and followed by its 16-byte tag, so page `i` starts at byte `65,552 * i`. The
12-byte nonce is

```text
three zero bytes || i (8 bytes, big endian) || 1 for the last page, else 0
```

There is no associated data, because the key and nonce already state everything
that has to match.

- **A nonce never repeats under a key.** A page number occurs once per file, and
  each attempt to save draws a new random id. A failed save is never continued.
- **A page cannot be moved,** neither inside a file nor to another one, and a
  save cannot be renamed. The number, the id, the page number and the last-page
  mark are part of the key or the nonce.
- **A file that was cut or extended does not decrypt as a whole.** Its last page
  is then read with the wrong mark. This is noticed when that page is read, not
  before. The mount only notices a file that is too short for the data in use.
- **A page can be checked alone,** so reading 4 KiB decrypts one page, or two if
  the bytes cross a page boundary.

The other encrypted messages in the table use the same pages. Their random id is
stored in front of the first page.

## Contents of a save

The plaintext is a list of objects without gaps or headers, then the save record,
then the length of that record as a 32-bit number. A reader finds the record from
the end of the file.

A reference to an object is 32 bytes:

```text
number 64, id 16 bytes      the save that holds it
offset 32, length 32        its place in the plaintext of that save
```

The length is never 0. A reference may point to the save it is in, or to one with
a lower number, never to a higher one. The place that holds the reference says
what kind of object it must be. Tree nodes state their version and level, index
and history pages also their number, so a wrong reference to one of them is
noticed. Data states nothing: its place in the tree is all that names it.

References are safe without a checksum. A reference names the save by its id,
only that id gives the key, and only the holder of the data key can write
something that this key accepts. Two objects can refer to the same data.

## Binary encoding

- Integers are fixed width and little endian.
- An option is one byte, 0 or 1, then the value.
- A byte string or list starts with a `u32` count.
- Text is valid UTF-8.
- An enum starts with one byte for its variant.

Decoding is strict: unknown tags, trailing bytes, a count larger than the bytes
left, and any version other than 4 are errors. Every record starts with its
version. There is exactly one valid encoding of a record.

In the layouts below, a number is an unsigned integer of that many bits, `ref` is
a reference, `bytes` and `text` are byte strings, `[x]` is a list and `x?` an
option.

### Data

The plain bytes of one chunk of at most 4 MiB, on a fixed 4 MiB grid. zdrive does
not store trailing zeros, and does not store an all-zero chunk at all. A chunk of
fewer than 4 MiB reads as if zeros followed.

A save can hold data that no index refers to. A program can go on writing to a
file that was deleted while it was open, and zdrive saves such data only when it
needs the memory. Compaction removes it later.

### Tree node

```text
version 32, level 8, [slot 8, child ref]
```

A node of level `k` has up to 256 slots, and each slot covers `256^(k-1)`
chunks. Level 1 points to data. Slots are sorted, unique and not empty. A
missing slot reads as zeros.

### Index page

```text
version 32, level 8, number 64, [record]              level 0
version 32, level 8, number 64, [slot 8, child ref]   higher levels

record   slot 8, name text, parent 64, mode 16, owner 32, group 32,
         accessed 64, modified 64, changed 64, kind
kind     0                          directory
         1, size 64, content        file
content  0                          zeros
         1, bytes                   inline
         2, levels 8, ref           stored
```

- A leaf `n` holds the records of inodes `128n` to `128n + 127`. The slot is
  the inode's position in its page.
- A page `n` of level `k` points to the pages `256n` to `256n + 255` of level
  `k - 1`.
- Empty pages do not exist. Records and slots are sorted and unique.

Mode holds the permission bits only. The three times are signed nanoseconds
since 1970; a time outside that range is stored as the nearest one inside. Inode
1 is the root directory: its name is empty and it is its own parent.

| Content | Meaning |
|---|---|
| Zeros | No stored bytes. Every byte up to the size is zero. |
| Inline | The first bytes of the file: 1 to 256, not more than the size, the last one not zero. The rest is zero. |
| Stored | `levels` 0 refers to chunk 0, the only one. A higher level refers to a tree node of that level. |

A file uses as few levels as its last stored chunk needs: 1 up to chunk 255, 2
up to chunk 65,535. A size beyond the last stored chunk needs no levels of its
own, because everything past the tree is zero. Storing a small file inline is
optional for a writer, so a short stored chunk is valid too. Link counts and
directory lists are not stored, because they follow from the records.

Shrinking a file changes its content in the same save: chunks past the new end
leave the tree, the last chunk is stored again without the bytes past the end,
and inline bytes are cut and trimmed. If a file shrinks and grows again between
two saves, the smallest size in between counts. So old bytes can never reappear
when a file grows.

### History

A save leads to the ids of all saves before it. That proves which of two states is
older. The most recent ids are in the save itself, the others in history pages,
which may be in older save files. A save file that holds a history page in use is
therefore still needed.

```text
history        [id 16 bytes], [[ref]]
history page   version 32, level 8, number 64, [id 16 bytes]    level 0
               version 32, level 8, number 64, [ref]            higher levels
```

The number of a save alone decides the length of every list, so there is only one
valid form. Save `N` has `m = N - 1` earlier saves, and `q = m / 256`, rounded
down:

- The first list holds the ids of the last `m mod 256` saves.
- Position `k` of the second list holds the pages of level `k` that no higher page
  covers yet: `(q / 64^k) mod 64` of them, rounded down before the remainder. An
  empty list below a longer one stays, and the last list is never empty.
- Page `n` of level `k` counts from 0 and covers the saves `256 * 64^k * n + 1` to
  `256 * 64^k * (n + 1)`. Its children are the pages `64n` to `64n + 63` of the
  level below.
- All lists are in the order of the saves, oldest first.

So 256 recent ids become a page of level 0, and 64 pages become one of the next
level, in the save that would otherwise hold a full list. A save writes at most
4 KiB of ids and 2 KiB of references per level.

### Save record

```text
version 32, store id 16 bytes, number 64, history, index root

index root  next inode 64, levels 8, [slot 8, child ref]
```

The index root is the next free inode number, the level of the pages it points
to, and up to 256 slots. With 128 inodes per page it points directly to leaves
for the first 32,768 inode numbers, and needs one level in between up to 8.4
million.

A saved file therefore writes its data, one leaf, the page above it in a large
store, and the record: about 20 KB in a store with 100,000 files.

## A new store

1. The [note](#when-the-newest-save-is-missing) on this computer is written and
   synced. It says that this computer created the store and saved nothing yet.
2. `_kdf.json` is written under a staging name and synced, and so is its
   directory. Then it gets its name without ever replacing an existing file, and
   the directory is synced again.
3. `_zdrive-v4/` and `saves/` are created, and `_zdrive-v4/` and the directory
   that holds it are synced (`saves/` is synced on every save and download
   completion).
4. The first save gets number 1.

A crash in between leaves no save. zdrive never sets up such a directory again:
with a `_kdf.json` it opens only with the passphrase chosen then. It also opens
only on the computer whose note says that nothing was saved yet. On another
computer the saves may simply not have arrived yet, and starting with an empty
drive there would create a second save number 1.

## Saving

Let `N` be the current save.

1. Draw a random id. Create `<N+1>-<id>.partial`, which must not exist.
2. Write the changed data, tree nodes, index pages and history pages, then the
   record.
3. Sync the file. On macOS this is `F_BARRIERFSYNC`, which guarantees the order:
   nothing written later becomes durable before the content of this file. Where a
   disk does not support it, `F_FULLFSYNC` takes its place. On Linux it is
   `fsync`.
4. Rename the file to its final name. This is the only step that changes what is
   visible. The name contains the new random id, so no file can have it already.
5. Sync the directory. On macOS this is `F_FULLFSYNC`, which also empties the
   disk's cache. Only now is the save reported as finished.

An error in steps 1 to 3 changes nothing, and the next attempt starts again with
a new id. After an error in step 4 or 5 zdrive cannot know what the disk holds. It
stops writing until the next mount.

zdrive also compares the modification time of `saves/` with the one it left
behind. If it differs, zdrive lists the directory again and stops if another
program added or removed a save. This can miss a change at nearly the same moment.
The checks at the next mount see it.

## Why a crash is safe

This holds on a local file system where rename is atomic and syncing a file or a
directory works, with one writer.

- **Before step 4** save `N` has the highest number, and no file it needs was
  touched. The unfinished file has a name that no reader accepts. The next
  mount removes it.
- **During the rename** the file system keeps either the old or the new name.
- **After step 4** the file has its final name. Its content was already durable
  or ordered before the rename, so the name never appears without the content.
  Save `N+1` is complete, and everything it refers to is part of itself or of
  files that were durable before.

So the save with the highest number is always the complete old or the complete new
state. A save needs no recovery that could itself be interrupted. Adding a
download does, and it can be repeated at any point.

A save that zdrive made in this folder was therefore complete once. If the newest
one cannot be decrypted, it was damaged later, or another program that syncs the
folder has not finished it. zdrive refuses the store. It never falls back to an
older save on its own, because that would silently lose changes.

A partial index write adds one requirement: every page of the new index is
either new or already part of save `N`. The writer keeps the reference of each
page of the current index by level and number, replaces only pages of changed
inodes, drops pages without records, and adds or removes a level when the inode
numbers need it. It takes over the new references only after the save has
succeeded. Debug test builds also read the whole index back after each save and
compare it.

## When the newest save is missing

If the newest file disappears, for example because an older backup was restored,
the save before it looks like a valid drive. zdrive notices this with a small
note in its own state directory, outside the store. The note holds the number and
id of the newest save it has seen in this store at this path.

- The newest save must be the noted one, or have a higher number and the noted
  save in its history. Otherwise zdrive refuses the store and says so.
- `--accept-older-state` skips this one check, once, and writes a new note. It
  skips no other check: a store with two newest saves or a missing file stays
  refused. A store without any save opens only if the note says that
  this computer created it and saved nothing yet: number 0 with an id of zeros.
- The note is written after each mount, save, download and compaction. A save does
  not wait until it is on the disk. That happens within seconds, at each mount and
  at each unmount. After a power failure the note can therefore be a few saves
  behind and miss that exactly those are gone.
- If the note is unreadable or cannot be written, zdrive says so and continues
  without this protection.
- A copy of the store at another path has no note yet and opens normally.

The note protects against losing something, not against an attacker. Someone who
can write to this computer can change the note as well. A computer that never saw
the newer state has no note of it, and notices nothing.

## Checks at mount

1. Finish an interrupted download, as described below. Sync `saves/`, because the
   last save may have been renamed but not synced.
2. List `saves/`. Two files with the same number come from two writers, and
   zdrive refuses to choose between them. Read the record of the highest number.
3. Compare the id in every other file name with the history. A file that is not in
   it also comes from another writer, and is refused in the same way.
4. Read the index. The records must form one directory tree: valid and unique
   names, existing parents, no cycles. Content must fit the file size.
5. Read the tree nodes of all files. Every save that is still needed must exist
   and be long enough for every object in use.
6. Compare the newest save with the note.
7. Only now change something: remove unfinished saves and downloads, and write
   the note.

Only then does the drive accept reads and writes. Mounting does not read file
contents, so it cannot notice that they were changed.

## Damaged data

- Every read checks the pages it uses. A damaged page gives an I/O error for that
  read. The rest of the drive keeps working.
- In the background, zdrive slowly reads all save files that are in use, and
  repeats that after 30 days. `zdrive verify` does the same at once. Both check
  every page, so they also notice a file that was cut, extended or exchanged.
- Damage is recorded outside the store, by the names of the save files. Names of
  your files never appear there. `zdrive doctor`, `zdrive remote status` and the
  telemetry report it, and `zdrive verify` lists the affected files.
- Uploading, downloading and upgrading check everything they copy, so damaged
  data is never passed on.

Damage found at mount, in the index or a missing file, refuses the store.

## Adding a download

A download can consist of many save files, and none of them may be visible before
all are there.

1. Write each file to `incoming.partial/<number>-<id>.partial`, check that every
   page can be decrypted, sync it, and rename it to `<number>-<id>`. When all are
   there, sync the directory.
2. Read the new state from `saves/` and `incoming.partial/` together, with the
   checks 2 to 5 of a mount. The new newest save must have the current one in its
   history. If not, both sides changed, and nothing is added.
3. Rename the directory to `incoming-<number>-<id>/`, the name of the new newest
   save, and sync `_zdrive-v4/`. From here on the download will be finished, even
   after a crash.
4. Move every file to `saves/`, lowest number first, and sync `saves/`. Then remove
   the empty directory and sync `_zdrive-v4/`.

A mount or download that finds `incoming-<number>-<id>/` first repeats step 4. The
named save must be in one of the two directories, otherwise zdrive refuses the
store.

A leftover `incoming.partial/` belongs to a download that was interrupted in step 1.
The next download keeps its finished files, after decrypting them once more, and
fetches only the others. A drive that is mounted without a remote removes it.

## Compaction and cleanup

Over time old save files hold little or nothing that is still in use. `--compact`
is an offline command that takes the store's lock. It

1. finds out how many bytes of each save file the current state uses,
2. copies what is still in use out of files that are mostly unused, with ordinary
   saves of at most 64 MiB of data each,
3. moves the files that nothing uses any more to `quarantine/`.

Each step can be interrupted and run again. Because the history holds all ids, a
removed file leaves no gap that anyone could mistake for damage, and other
computers can still tell that their state is older. `--compact --dry-run` only
reports what would be freed.

zdrive never deletes files in `quarantine/`. To free the space, check the drive
with `zdrive verify`, then delete that directory. Until then, moving the files
back to `saves/` undoes the cleanup.

## Limits

| Limit | Value |
|---|---|
| Chunk | 4 MiB |
| Page of encryption | 64 KiB |
| Save file | Less than 4 GiB. In practice about 64 MiB of data and its index |
| Name | 255 bytes for new names; records may hold 1024, because the first versions accepted them |
| Inline content | 256 bytes |
| Index page | 256 KiB |
| Other metadata objects | 64 KiB |
| Unsaved data in memory | 64 MiB, 4,096 changed inodes |

- Memory grows with the number of files, not with their size, because the whole
  index is held in memory.
- Counters, offsets and levels use checked arithmetic. A store that would
  overflow one refuses the write.
- Inode numbers are never reused. A store in which most files were deleted keeps
  pages with few records. This costs at most one page per remaining file.
- A change inside a chunk stores that whole chunk again.
- AES-256-GCM is fast only with AES instructions in the processor. Without them,
  as on a Raspberry Pi 4, encryption is slower than in v3. `cipher` exists so
  that another one can be added.

## Synced folders and remotes

A folder synced by another program may receive a save before the files it needs.
The checks at mount find that and refuse the store until everything has arrived.
There is no lock between computers: two of them writing at the same time create
two saves with the same number, and zdrive refuses to choose. Both files are kept,
because their names differ. zdrive can only notice what it is shown. If the sync
program or the storage behind it withholds one of the two saves, each computer
sees a valid drive.

`zdrive remote` avoids these problems: it uploads what a save needs first, checks
it, and only then publishes the save. A remote holds the save files unchanged,
collected in packs of about 64 MiB, and one small root record per published save.
The layout is described in `src/remote/format.rs`. The provider can read the names,
numbers and sizes of the save files, as it could in any synced folder. zdrive
believes none of them: a root record counts only with its authenticator, and a save
only once its pages were decrypted.

A remote keeps `_kdf.json` as numbered key records that are never overwritten:
`key-<store_id>-<number>-<md5>.json`, one per passphrase change. The highest
number counts, and if two computers published the same number, the smaller MD5.
A push publishes the local key file when it is newer and only then deletes the
older records. No command switches the local key file by itself. A computer that
sees a newer record says so, and `zdrive change-passphrase` there takes over
exactly those published bytes, provided the same two passphrases are given.

## What the tests must show

- An injected error after each write, sync and rename of a save, a download, a
  compaction and a cleanup ends in exactly the old or the new state.
- So does `SIGKILL` in separate processes, on APFS and ext4.
- Altered, cut, extended, swapped, renamed and missing files are detected: by the
  mount if they hold the index or are too short, otherwise by the first read that
  needs them and by `zdrive verify`.
- A store that became older is detected on a computer that noted the newer state.
- Committed stores in `tests/fixtures/format` open and read back in every build,
  and fixed test vectors pin the key file, the keys, the pages and the records.

Not covered: sudden power loss, a disk that lies about a finished sync, and a
hostile sync client that renames directories during a save.
