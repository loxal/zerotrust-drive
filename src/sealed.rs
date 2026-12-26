// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Encryption of save files and of the records of a remote: AES-256-GCM in
//! pages of 64 KiB, with one HKDF-SHA256 key per file.
//!
//! `docs/store-format-v4.md` defines the format and explains why no nonce can
//! repeat. In short: every file has a random id, the id is part of its key, and
//! a page number occurs once per file.

use std::io;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use crate::crypto::{StoreKey, fill_random};

/// Plaintext bytes of every page but the last.
pub(crate) const PAGE_LEN: usize = 64 * 1024;
pub(crate) const TAG_LEN: usize = 16;
/// Bytes of a full page in a file.
pub(crate) const SEALED_PAGE_LEN: usize = PAGE_LEN + TAG_LEN;

const MESSAGE_ID_LEN: usize = 16;

/// Length of an encrypted file that holds `plain` bytes.
pub(crate) const fn sealed_len(plain: u64) -> u64 {
    plain + plain.div_ceil(PAGE_LEN as u64) * TAG_LEN as u64
}

/// Length of the plaintext in a file of `sealed` bytes. `None` if no file can
/// have that length.
pub(crate) fn plain_len(sealed: u64) -> Option<u64> {
    let last = sealed % SEALED_PAGE_LEN as u64;
    if sealed == 0 || (last != 0 && last <= TAG_LEN as u64) {
        return None;
    }
    Some(sealed - sealed.div_ceil(SEALED_PAGE_LEN as u64) * TAG_LEN as u64)
}

struct KeyLen;

impl KeyType for KeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Derives 32 bytes from input key material that is already uniformly random or
/// comes from Argon2id.
pub(crate) fn derive(secret: &[u8; 32], salt: &[u8], info: &[&[u8]]) -> [u8; 32] {
    expand(&Salt::new(HKDF_SHA256, salt).extract(secret), info)
}

fn expand(prk: &Prk, info: &[&[u8]]) -> [u8; 32] {
    let mut key = [0; 32];
    prk.expand(info, KeyLen)
        .and_then(|output| output.fill(&mut key))
        .expect("HKDF-SHA256 can always produce 32 bytes");
    key
}

/// Makes the keys of all files of one store, or of one saved sign-in.
#[derive(Clone)]
pub(crate) struct KeySource {
    prk: Prk,
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySource")
    }
}

impl KeySource {
    pub(crate) fn new(key: &StoreKey) -> Self {
        Self::from_secret(&key.data_key, &key.store_id)
    }

    pub(crate) fn from_secret(secret: &[u8; 32], salt: &[u8; 16]) -> Self {
        Self {
            prk: Salt::new(HKDF_SHA256, salt).extract(secret),
        }
    }

    /// The key for one file. `info` must name its purpose and contain an id that
    /// is drawn anew for every attempt to write it.
    pub(crate) fn page_key(&self, info: &[&[u8]]) -> PageKey {
        PageKey::new(&self.derive(info))
    }

    /// 32 bytes that prove knowledge of the secret.
    pub(crate) fn derive(&self, info: &[&[u8]]) -> [u8; 32] {
        expand(&self.prk, info)
    }

    /// Encrypts a small message. `purpose` says what it is and where it belongs,
    /// and only the same words open it again.
    pub(crate) fn seal_message(&self, purpose: &[&[u8]], plain: &[u8]) -> Vec<u8> {
        let mut id = [0; MESSAGE_ID_LEN];
        fill_random(&mut id);
        self.seal_message_with_id(purpose, id, plain)
    }

    fn seal_message_with_id(
        &self,
        purpose: &[&[u8]],
        id: [u8; MESSAGE_ID_LEN],
        plain: &[u8],
    ) -> Vec<u8> {
        assert!(!plain.is_empty(), "an encrypted message is never empty");
        let key = self.message_key(purpose, &id);
        let mut sealed = Vec::with_capacity(id.len() + sealed_len(plain.len() as u64) as usize);
        sealed.extend_from_slice(&id);
        let last = plain.len().div_ceil(PAGE_LEN) - 1;
        for (number, page) in plain.chunks(PAGE_LEN).enumerate() {
            let start = sealed.len();
            sealed.extend_from_slice(page);
            let tag = key.seal(number as u64, number == last, &mut sealed[start..]);
            sealed.extend_from_slice(&tag);
        }
        sealed
    }

    pub(crate) fn open_message(&self, purpose: &[&[u8]], sealed: &[u8]) -> io::Result<Vec<u8>> {
        let (id, pages) = sealed
            .split_at_checked(MESSAGE_ID_LEN)
            .ok_or_else(not_authentic)?;
        let len = plain_len(pages.len() as u64).ok_or_else(not_authentic)?;
        let key = self.message_key(purpose, id);
        let mut plain = vec![0; len as usize];
        let last = pages.len().div_ceil(SEALED_PAGE_LEN) - 1;
        for (number, (page, plain)) in pages
            .chunks(SEALED_PAGE_LEN)
            .zip(plain.chunks_mut(PAGE_LEN))
            .enumerate()
        {
            key.open_into(number as u64, number == last, page, plain)?;
        }
        Ok(plain)
    }

    fn message_key(&self, purpose: &[&[u8]], id: &[u8]) -> PageKey {
        let mut info = purpose.to_vec();
        info.push(id);
        self.page_key(&info)
    }
}

/// The key of one file.
pub(crate) struct PageKey(LessSafeKey);

impl PageKey {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let key = UnboundKey::new(&AES_256_GCM, key).expect("AES-256 keys have 32 bytes");
        Self(LessSafeKey::new(key))
    }

    /// Encrypts a page in place and returns the tag that follows it. Each page
    /// number may be used once.
    pub(crate) fn seal(&self, number: u64, last: bool, page: &mut [u8]) -> [u8; TAG_LEN] {
        debug_assert!(!page.is_empty() && page.len() <= PAGE_LEN);
        debug_assert!(last || page.len() == PAGE_LEN);
        self.seal_with(nonce(number, last), &[], page)
    }

    pub(crate) fn seal_with(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        bytes: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let nonce = Nonce::assume_unique_for_key(nonce);
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, Aad::from(aad), bytes)
            .expect("AES-256-GCM accepts every page");
        tag.as_ref().try_into().expect("GCM tags have 16 bytes")
    }

    /// Decrypts a page and its tag in place and returns the plaintext.
    pub(crate) fn open<'p>(
        &self,
        number: u64,
        last: bool,
        sealed: &'p mut [u8],
    ) -> io::Result<&'p [u8]> {
        self.0
            .open_in_place(
                Nonce::assume_unique_for_key(nonce(number, last)),
                Aad::empty(),
                sealed,
            )
            .map(|plain| &*plain)
            .map_err(|_| not_authentic())
    }

    /// Decrypts a page and its tag into `plain`, which has the exact length.
    pub(crate) fn open_into(
        &self,
        number: u64,
        last: bool,
        sealed: &[u8],
        plain: &mut [u8],
    ) -> io::Result<()> {
        self.open_with(nonce(number, last), &[], sealed, plain)
    }

    pub(crate) fn open_with(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
        plain: &mut [u8],
    ) -> io::Result<()> {
        let (sealed, tag) = sealed
            .split_last_chunk::<TAG_LEN>()
            .filter(|(sealed, _)| sealed.len() == plain.len())
            .ok_or_else(not_authentic)?;
        self.0
            .open_separate_gather(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                sealed,
                tag,
                plain,
            )
            .map_err(|_| not_authentic())
    }
}

/// Three zero bytes, the page number, and whether it is the last page.
fn nonce(number: u64, last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0; NONCE_LEN];
    nonce[3..11].copy_from_slice(&number.to_be_bytes());
    nonce[11] = last.into();
    nonce
}

fn not_authentic() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the encrypted data is damaged or belongs somewhere else",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> KeySource {
        KeySource::new(&StoreKey {
            data_key: std::array::from_fn(|i| i as u8),
            store_id: std::array::from_fn(|i| 0x20 + i as u8),
        })
    }

    fn hex(bytes: &[u8]) -> String {
        crate::remote::hex(bytes)
    }

    #[test]
    fn lengths_of_files_and_plaintexts_match() {
        const PAGE: u64 = PAGE_LEN as u64;
        for plain in [1, 17, PAGE - 1, PAGE, PAGE + 1, 5 * PAGE, u32::MAX as u64] {
            assert_eq!(plain_len(sealed_len(plain)), Some(plain), "{plain}");
        }
        for impossible in [0, 1, 16, 65_552 + 16, 3 * 65_552 + 1] {
            assert_eq!(plain_len(impossible), None, "{impossible}");
        }
    }

    #[test]
    fn messages_open_only_for_their_purpose() {
        let source = source();
        for len in [1, PAGE_LEN - 1, PAGE_LEN, PAGE_LEN + 1, 3 * PAGE_LEN] {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let sealed = source.seal_message(&[b"purpose", b"a"], &plain);
            assert_eq!(sealed.len() as u64, 16 + sealed_len(len as u64));
            assert_eq!(
                source.open_message(&[b"purpose", b"a"], &sealed).unwrap(),
                plain
            );
            assert!(source.open_message(&[b"purpose", b"b"], &sealed).is_err());
            assert_ne!(sealed, source.seal_message(&[b"purpose", b"a"], &plain));
            for at in [0, 16, sealed.len() - 1] {
                let mut changed = sealed.clone();
                changed[at] ^= 1;
                assert!(source.open_message(&[b"purpose", b"a"], &changed).is_err());
            }
        }
        assert!(source.open_message(&[b"purpose", b"a"], &[0; 20]).is_err());
    }

    #[test]
    fn pages_cannot_be_moved_cut_off_or_added() {
        let source = source();
        let plain = vec![7; 3 * PAGE_LEN];
        let sealed = source.seal_message(&[b"x"], &plain);
        let pages = &sealed[16..];
        let page = |n: usize| &pages[n * SEALED_PAGE_LEN..(n + 1) * SEALED_PAGE_LEN];
        let with = |parts: &[&[u8]]| [&sealed[..16], &parts.concat()].concat();
        assert_eq!(
            source.open_message(&[b"x"], &with(&[pages])).unwrap(),
            plain
        );
        for changed in [
            with(&[page(1), page(0), page(2)]),
            with(&[page(0), page(1)]),
            with(&[page(0), page(1), page(2), page(2)]),
            with(&[page(0), page(1), page(2), &page(2)[..100]]),
        ] {
            assert!(source.open_message(&[b"x"], &changed).is_err());
        }
    }

    // The expected bytes were computed with an independent implementation
    // (Python's `cryptography`). A failure means that existing stores can no
    // longer be read: never update them without a new format version.
    #[test]
    fn keys_and_pages_match_the_format() {
        let id: [u8; 16] = std::array::from_fn(|i| 0x40 + i as u8);
        let info: [&[u8]; 3] = [b"zerotrust-drive v4 save", &7u64.to_le_bytes(), &id];
        let secret = std::array::from_fn(|i| i as u8);
        let salt: [u8; 16] = std::array::from_fn(|i| 0x20 + i as u8);
        let key = derive(&secret, &salt, &info);
        assert_eq!(hex(&key), KAT_KEY);

        let mut first = vec![0x5a; PAGE_LEN];
        let tag = source().page_key(&info).seal(0, false, &mut first);
        assert_eq!(hex(&first[..16]), KAT_FIRST_PAGE);
        assert_eq!(hex(&tag), KAT_FIRST_TAG);
        let mut last = *b"zerotrust-drive v4";
        let tag = PageKey::new(&key).seal(258, true, &mut last);
        assert_eq!(hex(&last), KAT_LAST_PAGE);
        assert_eq!(hex(&tag), KAT_LAST_TAG);
    }

    #[test]
    fn messages_match_the_format() {
        let id = std::array::from_fn(|i| 0x40 + i as u8);
        let argon2id_output = crate::remote::unhex(
            "6d9d4cd2bf048c1f142287a80b105d85f868b75b4e15f51ba23c513f1ffb4cb1",
        )
        .unwrap();
        let epoch = 5u64.to_le_bytes();
        for (source, purpose, plain, expected) in [
            (
                KeySource::from_secret(&[0x33; 32], &[0x44; 16]),
                vec![&b"zerotrust-drive v4 remote epoch"[..], &epoch, &[0x66; 16]],
                &b"epoch record"[..],
                KAT_EPOCH_RECORD,
            ),
            (
                KeySource::from_secret(&argon2id_output, &[7; 16]),
                vec![b"zerotrust-drive v4 sign-in ", b"gdrive"],
                b"1//refresh",
                KAT_SIGN_IN,
            ),
        ] {
            let sealed = source.seal_message_with_id(&purpose, id, plain);
            assert_eq!(hex(&sealed), expected);
            assert_eq!(source.open_message(&purpose, &sealed).unwrap(), plain);
        }
    }

    const KAT_EPOCH_RECORD: &str =
        "404142434445464748494a4b4c4d4e4fac1d8855663e586592209e2d1d4254d82a9410f84d2886d01ca47f28";
    const KAT_SIGN_IN: &str =
        "404142434445464748494a4b4c4d4e4fed60027540ad4ee9f1f003c0f6a5983f3450deba80322ed16619";

    const KAT_KEY: &str = "63f13fb2580a708e0d5f48dc0e236be0de2ff99b5d3b379f2f3db423d2d01bd0";
    const KAT_FIRST_PAGE: &str = "3326da63be78fc42ee5245f7b6d94fd7";
    const KAT_FIRST_TAG: &str = "c5f40d7c9801205b81d908ffab9c9fa9";
    const KAT_LAST_PAGE: &str = "cc8e95b8b7630e169c9a53719d02c3ee0b01";
    const KAT_LAST_TAG: &str = "403b2734817cb709402912ce43fdaffa";

    /// What the 256-bit key costs against a 128-bit one, in pages as saves use
    /// them.
    #[test]
    #[ignore = "benchmark; run explicitly with --ignored in a release build"]
    fn bench_key_lengths() {
        use aws_lc_rs::aead::AES_128_GCM;

        let keys = [
            PageKey(LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &[7; 32]).unwrap(),
            )),
            PageKey(LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &[7; 16]).unwrap(),
            )),
        ];
        let mut page = vec![0x5a; PAGE_LEN];
        let mut plain = vec![0; PAGE_LEN];
        let mut times: [[Vec<f64>; 2]; 2] = Default::default();
        const PAGES: u64 = 1024;
        for round in 0..60 {
            for mode in [round % 2, 1 - round % 2] {
                let key = &keys[mode];
                let started = std::time::Instant::now();
                for number in 0..PAGES {
                    std::hint::black_box(key.seal(number, false, &mut page));
                }
                let sealing = started.elapsed();
                let mut sealed = page.clone();
                let tag = key.seal(0, true, &mut sealed);
                sealed.extend_from_slice(&tag);
                let started = std::time::Instant::now();
                for _ in 0..PAGES {
                    key.open_into(0, true, &sealed, &mut plain).unwrap();
                    std::hint::black_box(&plain);
                }
                times[mode][0].push(sealing.as_secs_f64());
                times[mode][1].push(started.elapsed().as_secs_f64());
            }
        }
        for (mode, bits) in [256, 128].into_iter().enumerate() {
            for (kind, label) in ["encrypt", "decrypt"].into_iter().enumerate() {
                let values = &mut times[mode][kind];
                values.sort_by(f64::total_cmp);
                let median = values[values.len() / 2];
                let speed = (PAGES as usize * PAGE_LEN) as f64 / median / 1e6;
                println!("AES-{bits}-GCM {label}: {speed:.0} MB/s");
            }
        }
    }
}
