<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# Store format v3

This document defines the encrypted store that zdrive 0.28 and later reads and
writes, and explains why a crash cannot damage it. The scripts in `upgrade/`
write this format too, so any change here needs a new format version.

## What changed from v2

| Part | v2 | v3 |
|---|---|---|
| File data | 4 MiB encrypted chunks | Same bytes, same encryption |
| Index | One JSON object, rewritten by every commit | Pages of 128 inodes in a copy-on-write tree |
| Directory lists | Stored | Rebuilt at mount from each inode's name and parent |
| Metadata encoding | JSON | Strict binary encoding |
| File up to 4 MiB | Data, tree node and file root | The inode record points to the data |
| Tiny file | Same three objects | Stored inside the inode record |
| Small save with 100,000 files | 22.6 MB written | 24 KB written |
| Times | Seconds | Nanoseconds |
| Data key | Derived from the passphrase | Random, locked by the passphrase |

zdrive contains no v2 reader. It recognises older stores by their file names
and prints the upgrade command.

## Files

```text
_kdf.json                         passphrase settings, store id, locked data key
_root.age                         encrypted pointer to the current generation
_write.manifest                   exists only while a commit is unfinished
_z3-head-*, _z3-manifest-*        staging files of one commit
_zdrive-v3/objects/<id>.z3        encrypted objects, never changed once written
_zdrive-v3/evidence/*             replaced roots and finished manifests
_zdrive-v3/ledger/*               evidence folded into an authenticated chain
_zdrive-v3/gc/<plan-id>/*         garbage-collection plans and quarantine
```

Object names are random 128-bit ids in hexadecimal. They reveal neither file
names nor the kind of object. The number of objects and their sizes are visible.

## Keys

`_kdf.json` is the only plaintext file. It is JSON and holds:

| Field | Meaning |
|---|---|
| `format_version` | 2. Versions before 0.28 stop at this number without changing anything. |
| `algorithm`, `salt`, `m_cost`, `t_cost`, `p_cost` | Argon2id settings and a random 16-byte salt |
| `store_id` | Random 16 bytes, fixed for the life of the store |
| `locked_data_key` | The 32-byte data key, encrypted with the passphrase key |
| `replaces` | MD5 of the key files this one replaced, oldest first, at most the last 16. Absent before the first passphrase change. |

Argon2id turns the passphrase into the passphrase key. That key only opens
`locked_data_key`. Its associated data covers all other fields, so parts of two
files cannot be combined. The data key is random in a
new store. A store upgraded from v2 keeps its v2 key as data key, locked under a
fresh salt, which is why its data chunks stay valid.

A wrong passphrase fails to open `locked_data_key`. Nothing else is tried.

Changing the passphrase locks the same data key under a new salt, replaces
`_kdf.json` atomically, and touches no object. `replaces` tells a computer with a
remote whether its key file or the published one is newer.
Records that must belong to this store carry `store_id`, not the bytes of
`_kdf.json`, so a passphrase change does not invalidate them. Someone who has
the old passphrase and an old copy of `_kdf.json` can still open the data. After
a real leak, copy the files into a new store.

## Encryption and references

Everything except `_kdf.json` uses XChaCha20-Poly1305 with a random 24-byte
nonce, stored as `nonce || ciphertext || tag`.

The associated data binds each ciphertext to its role:

- Data chunks: `zerotrust-drive\0v2\0object\0data\0` and the 16-byte id. This is
  the v2 value on purpose, so upgrades copy chunks unchanged.
- Other objects: `zerotrust-drive\0v3\0object\0<kind>\0` and the 16-byte id, with
  kind `tree`, `index` or `generation`.
- Control files: `zerotrust-drive\0v3\0<role>`, plus the plan or segment id where
  one exists.

A reference to an object is its id and the BLAKE2s-256 digest of its complete
ciphertext, 48 bytes together. A reader checks the digest before it decrypts.

## Binary encoding

- Integers are fixed width and little endian.
- An option is one byte, 0 or 1, then the value.
- A byte string or list starts with a `u32` count.
- Text is valid UTF-8.
- An enum starts with one byte for its variant.

Decoding is strict: unknown tags, trailing bytes, a count larger than the bytes
left, and any version other than 3 are errors. Every record starts with its
version. There is exactly one valid encoding of a record.

## Objects

In the layouts below, a number is an unsigned integer of that many bits, `ref`
is an object reference (id, then digest), `bytes` and `text` are byte strings,
`[x]` is a list and `x?` an option.

### Data

The plain bytes of one chunk of at most 4 MiB, on a fixed 4 MiB grid. Data has
no version field, so that v2 chunks stay valid. zdrive does not store trailing
zeros, and does not store an all-zero chunk at all. A chunk copied from v2 may
still have trailing zeros, and a chunk of fewer than 4 MiB reads as if zeros
followed.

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

Because a page states its own level and number, a reader notices a page that is
referenced from the wrong place.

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

Shrinking a file changes its content in the same commit: chunks past the new end
leave the tree, the last chunk is stored again without the bytes past the end,
and inline bytes are cut and trimmed. If a file shrinks and grows again between
two commits, the smallest size in between counts. So old bytes can never
reappear when a file grows.

### Generation

```text
version 32, store id 16 bytes, number 64, lineage id 16 bytes,
previous ref?, origin ref?, checkpoint?, index root

checkpoint  sequence 64, prior head ref, prior head number 64,
            prior origin ref, prior origin number 64, genesis origin ref
index root  next inode 64, levels 8, [slot 8, child ref]
```

The index root is part of the generation: the next free inode number, the level
of the pages it points to, and up to 256 slots. With 128 inodes per page it
points directly to leaves for the first 32,768 inode numbers, and needs one
level in between up to 8.4 million. A saved file therefore writes its data, one
leaf and one generation in a small store, and one more page in a large one.

`previous` is the replaced generation, and `origin` the first one of the chain.
A checkpoint generation, written by `--compact`, has neither. It records what it
replaced instead, so older generations can be cleaned up: the replaced head and
origin with their numbers, and the very first generation. `sequence` counts the
checkpoints of a store.

### Root

`version 32, generation ref`. The file `_root.age` alone decides which
generation is visible.

## A new store

1. `_kdf.json` is written under a staging name, synced, and published without
   ever replacing an existing one.
2. The object, evidence and other directories are created and synced.
3. The first commit publishes generation 1 as described below, except that
   `_root.age` must not exist and is never replaced.

A crash in between leaves no root. zdrive never treats such a directory as an
empty drive that it may set up again: with a `_kdf.json` it opens only with the
passphrase chosen then, and anything unexpected in it is refused.

## Commit

Let `H0` be the current root with everything it reaches, and `H1` the new one.

1. Write all new objects under fresh random names: data, tree nodes, index
   pages, then the generation. Existing objects are never touched.
2. Make them durable together: sync every new file, then the object directory.
   Files from an earlier, failed attempt are synced as well.
3. Write the new root under a staging name, and sync it.
4. Write a manifest under a staging name, and sync it. It names the store, the
   old and new root by length and digest, both generations with number, lineage
   and checkpoint, and the staging names.
5. Check that the root, `_kdf.json` and the directory are still as expected.
   Publish the manifest as `_write.manifest`, never replacing one, and sync.
6. Check again. Exchange the staged root with `_root.age` in one atomic step,
   and sync the directory. This is the only step that changes what is visible.
7. Check again. Keep the old root and then the manifest in `evidence/`, sync,
   and only then remove their names in the store directory, the manifest last.
   No content is lost: a manifest in `evidence/` proves a finished commit.

An error after step 5 stops writing until the next mount. Before that the commit
can simply be tried again.

## Why a crash is safe

This holds on a local file system where rename and exchange are atomic and
syncing a file or directory works, with one writer.

- **Before step 5** `_root.age` is `H0`, and everything it reaches is untouched.
  New files are unused and do no harm.
- **Between step 5 and 6** the manifest exists and the root is `H0`. The next
  mount checks the manifest, the complete new generation and the complete old
  one, and then finishes the commit.
- **During the exchange** the file system keeps either the old or the new
  arrangement of names. The manifest recognises both by digest.
- **After step 6** the root is `H1`. Everything it reaches was durable since step
  2. The next mount moves the remaining files to `evidence/`.

Interrupting recovery leads back to one of these cases. So the root is always
the complete old or the complete new one, and because objects are immutable and
authenticated, no mixture can be read.

A partial index write adds one requirement: every page of the new index is
either new or already part of `H0`. The writer keeps the reference of each page
of the current generation by level and number, replaces only pages of changed
inodes, drops pages without records, and adds or removes a level when the inode
numbers need it. It takes over the new references only after the commit has
succeeded, so a failed attempt never leaves a reference to an uncommitted page.
Debug test builds also read the whole index back after each commit and compare
it.

If anything is missing, altered or unexpected, zdrive refuses the store. It
never falls back to an older generation on its own.

## Checks at mount

1. The current generation: every page, then every tree node and every data chunk
   it reaches. The records must form one directory tree: valid and unique names,
   existing parents, no cycles, no content shared between files. Content must
   fit the file size.
2. All older generations back to the origin. Each is compared with the next newer
   one, and only pages that differ are read. Their records and contents are
   checked one by one; the directory tree as a whole is checked for the current
   generation only. A page or chunk that was checked once is not read again, but
   its level, number and bounds are still checked at every place that refers to
   it.
3. All evidence. Every manifest and old root in `evidence/` and in the ledger
   must belong to this store and match the generation it names.
4. After a crash, the unfinished commit as described above.

Only then does the drive accept writes.

## Limits

| Limit | Value |
|---|---|
| Chunk | 4 MiB |
| Name | 255 bytes for new names; records may hold 1024, because the first versions accepted them |
| Inline content | 256 bytes |
| Index page, before encryption | 256 KiB |
| Other metadata objects, before encryption | 64 KiB |
| Unsaved data in memory | 16 chunks of 4 MiB, 256 changed inodes |
| Files in `evidence/` | 250,000, folded automatically from 4,096 |

- Memory grows with the number of files, not with their size, because the whole
  index is held in memory.
- Counters and levels use checked arithmetic. A store that would overflow one
  refuses the write.
- Inode numbers are never reused. A store in which most files were deleted keeps
  pages with few records. This costs at most one page per remaining file.

The page size and the inline limit were measured on APFS with a release build.
At 100,000 files, pages of 64, 128 and 256 inodes make a small save write 19, 24
and 33 KB in the same time, and 128 needs a third fewer files than 64. With
10,000 files of 200 bytes, inline content cuts the number of files from 13,200
to 3,200 and the mount from 0.8 to 0.3 seconds, and does not slow down commits.
`measure_store_at_scale` in `src/fs.rs` repeats this.

## Evidence ledger

Each commit leaves two files in `evidence/`. From 4,096 files on, zdrive folds
finished commits into `ledger/`, outside the root exchange:

1. A segment holds the proof of up to 16,384 commits and at most 16 MiB. It is
   encrypted, and names the digest of the segment before it.
2. `ledger/_tip.age` names the newest segment. It is replaced with the same
   steps as the root: manifest, atomic exchange, manifest removed last.
3. Only then are the folded files moved to `ledger/archive/`, and an
   encrypted marker records that the move is complete.

No file is deleted. The next mount finishes an interrupted fold and checks the
whole chain. A file that an interrupted fold left half written and that nothing
names yet is ignored. `--compact --evidence-only` does the same by hand, and works even
when `evidence/` has passed its limit.

## Compaction and garbage collection

Both are offline commands. They take the store's lock and need
`--confirm-sync-paused`, because no local check can stop a sync client.

- `--compact` publishes a checkpoint generation that reuses the current index.
  Generations before it are no longer needed. `--keep-generations N` protects
  the last `N` of them, together with their objects and the records of their
  commits. This window is stored in `ledger/_tip.age` before the checkpoint is
  published, so an interrupted run protects it too. A later run can widen it only
  while every object of the added generations still exists. If another computer
  has compacted since, the generations between the window and that checkpoint stay
  protected too, until the next compaction here. A compaction refuses to give up
  a generation that a remote of this store still needs, whether it is newly
  replaced or was protected by an earlier compaction, unless
  `--allow-behind-remote` is given.
- `--gc` lists the objects that nothing reaches, and changes nothing. The plan
  covers at most 50,000 objects. Its id is the digest of the plan, which names
  the store, every control file, and digests of all object names, lengths and
  contents. If more objects are unused, the plan takes an object only together
  with every unused object that refers to it, so what remains is complete and the
  next plan can check it.
- `--gc-quarantine PLAN` checks the same plan again and moves its objects to
  `gc/<plan-id>/`. It never overwrites a name. Each object is in one of the two
  places at any time, so an interrupted run can be continued.
- `--gc-restore PLAN` moves them back. Several plans are restored in reverse
  order, the last one first.

An unknown file, a hard link, a missing object or a changed inventory stops all
of them before the first change. One unfinished operation blocks new plans. The
one exception for missing objects is history that a compaction gave up: such a
generation may name an older generation or an index page that an earlier plan
already moved. Anything the current or a protected generation needs must be there.

zdrive never deletes quarantined objects, because it cannot rule out that a sync
client replaces a file at that moment. To free the space, check the drive and
then delete `gc/<plan-id>` yourself while the store is not mounted. That ends the
chance to restore it.

## Synced folders and remotes

Root last is an order on one computer. A folder synced by another program may
receive `_root.age` before the objects it needs. The checks at mount find that
and refuse the store until everything has arrived. There is no lock between
computers: two of them writing at the same time create two valid heads, and
zdrive refuses to choose. A provider that brings back a complete older store
cannot be detected from the files alone.

`zdrive remote` avoids these problems: it uploads objects first, checks them,
and only then publishes the new root. Its layout is described in
`src/remote/format.rs`.

A remote keeps `_kdf.json` as numbered key records that are never overwritten:
`key-<store_id>-<number>-<md5>.json`, one per passphrase change. The highest
number counts, and if two computers published the same number, the smaller MD5.
A push publishes the local key file when it is newer and only then deletes the
older records. No command switches the local key file by itself. A computer that
sees a newer record says so, and `zdrive change-passphrase` there takes over
exactly those published bytes, provided the same two passphrases are given.

## What the tests prove

- An injected error after each write, sync, rename and removal of a commit, a
  recovery, a fold, a compaction, a quarantine and a restore. Each run must end
  in exactly the old or the new state.
- The same with `SIGKILL` in separate processes, on APFS and ext4.
- Committed stores in `tests/fixtures/format` must open and read back in every
  build, and fixed test vectors pin the encoding of records and keys.

Not covered: sudden power loss, a disk that lies about a finished sync, and a
hostile sync client that renames directories during a commit. On macOS the sync
that completes a step uses `F_FULLFSYNC`, which also empties the disk's cache.
