<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

* Live Google Drive validation for store format 4 (still open as 0.31.0 is promoted to Latest at
  the operator's request; needs one Google sign-in): run the live Google Drive tests
  (`src/remote/live_tests.rs` and the live mount test in `src/remote/mount_tests.rs`), a passphrase
  change seen by a second computer, an upgraded store pushed to a new folder, and 0.27.0 and 0.28.0
  against such a folder, which they must refuse.
* Real macOS 27 mount with macFUSE 5.5.0 and its FSKit module enabled (still open as 0.31.0 is
  promoted to Latest at the operator's request; the test Mac had 5.4.0, so only the refusal has
  been tested locally): once macFUSE 5.5.0 is installed, check a write and read back, an unmount
  with an open file by signal and by `umount`, a killed drive restarted as a service, and a first
  mount while the module is disabled.
* After 0.31.0 is published as the Latest release: update the product page in Lifub
  (`sites/www/zerotrust-drive.html` and its contract test) to describe 0.31 as the Latest release
  instead of recommending 0.27.0 with a separate prerelease section.
* Google brand verification of the bundled "ZeroTrust Drive" OAuth client: unverified, the consent
  screen may show a generic name and the privacy link stays hidden. Needs a domain-verified
  homepage and privacy page (github.com cannot be verified by us). Since 0.19.0 a mirror requests
  the restricted full `drive` scope through the bundled desktop client: until restricted-scope
  verification (including an annual CASA security assessment) the consent shows the
  unverified-app warning and at most 100 accounts can grant it. The operator confirmed that the
  full `drive` scope is listed on the project's Data Access page and the app is In production;
  brand and restricted-scope verification remain pending.
* The plain index is one JSON file rewritten whole (now only when it changed): for a mirror of
  100k items about 25 MB per save. Move to an append-only or keyed store if large mirrors appear.
* Mirror: Google Docs, Sheets and shortcuts stay on Drive only. Offer link files (as Drive for
  desktop's `.gdoc`) or an opt-in export.
* A Drive folder kept because it held items zdrive does not sync is forgotten locally; a later
  full relisting (an expired changes token) brings it back as an empty local folder.
* Rerun the telemetry overhead benchmark (README "Telemetry > Overhead") on a quiet host: on a
  shared host at load 11-15 the 0.18.0 result was inconclusive against the declared 3% (`standard`)
  and 5% (`full`) margins. Same arms, workloads and pairing; more repeats if the spread stays wide.
* macOS volume icon for the mount: macFUSE's `volicon` is a high-level libfuse module that fuser's
  low-level mount never runs. Serving a virtual `/.VolumeIcon.icns` plus the root FinderInfo xattr
  from `ZeroTrustFs` would need xattr support and a live macOS mount check.
* FUSE performance on macOS: measure a mount through macFUSE's FSKit module.
* Other requests, also reads, wait while a save is written: `flush_state_locked` in `src/fs.rs`
  holds the locks of the unsaved data and of the index during all of its I/O. A program that wants
  one 4 KiB block every 4 ms next to constant one-byte syncs gets only one or two per save. On the
  Linux test server, where a save takes about 16 ms, it was up to 5.3 s late after 8 s (0.29.0:
  11.2 s); without the syncs it was never more than 1 ms late. Saving from a snapshot would let
  reads go on; more request threads (`FUSE_THREADS` in `src/main.rs`) only help after that.
