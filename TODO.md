<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

* Before 0.28.0 becomes the Latest release: run the live Google Drive tests with the new store
  format (`src/remote/live_tests.rs` and the live mount test in `src/remote/mount_tests.rs`), a
  passphrase change seen by a second computer, an upgraded store pushed to a new folder, and 0.27.0
  against such a folder, which it must refuse. They need one Google sign-in. Then update the
  product page, which still describes 0.25.0.
* Mount once on macOS 27 through `--fuse-backend auto` with macFUSE's FSKit module enabled. Only
  the refusal path was tested with 0.28.0; the same module mounted fine with an explicit
  `--fuse-backend fskit` before the test Mac lost its approval for it.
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
  from `ZeroTrustFs` would need xattr support and a live macOS kernel-mount check.
* FSKit backend performance: 0.19.0 mounts through macFUSE's FSKit module when the kernel
  extension is absent (`--fuse-backend auto`), but W2/W3 were not measured against the kext. The
  macFUSE wiki lists missing features and lower performance; measure, then decide whether `auto`
  should ever prefer FSKit while the kext is loaded.
