// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! Strict binary encoding of the store's metadata records.
//!
//! Integers are fixed width and little endian, an option is one byte before
//! its value, and a list or byte string starts with a `u32` count. Every
//! record has exactly one valid encoding: unknown tags, trailing bytes and
//! counts larger than the remaining input are errors. See
//! `docs/store-format-v3.md`.

use super::io_invalid;
use crate::crypto::RecoveryFingerprint;

/// Smallest number of bytes any list element occupies. It bounds how much a
/// forged count can make a decoder allocate.
const MIN_ELEMENT_LEN: usize = 1;

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn take(&mut self, len: usize) -> std::io::Result<&'a [u8]> {
        let (head, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or_else(|| io_invalid("metadata record ends too early"))?;
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> std::io::Result<[u8; N]> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// Reads a list count that the remaining input can really hold.
    pub(crate) fn count(&mut self, element_len: usize) -> std::io::Result<usize> {
        let count = usize::try_from(u32::decode(self)?)
            .map_err(|_| io_invalid("metadata list is too long for this platform"))?;
        if count
            .checked_mul(element_len.max(MIN_ELEMENT_LEN))
            .is_none_or(|needed| needed > self.rest.len())
        {
            return Err(io_invalid("metadata list is longer than its record"));
        }
        Ok(count)
    }
}

pub(crate) trait Wire: Sized {
    /// A lower bound of the encoded length, used to reject forged counts.
    const MIN_LEN: usize;
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self>;
}

pub(crate) fn to_bytes<T: Wire>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

pub(crate) fn from_bytes<T: Wire>(bytes: &[u8]) -> std::io::Result<T> {
    let mut input = Reader::new(bytes);
    let value = T::decode(&mut input)?;
    if !input.rest.is_empty() {
        return Err(io_invalid("metadata record has trailing bytes"));
    }
    Ok(value)
}

pub(crate) fn encode_count(len: usize, out: &mut Vec<u8>) {
    // Records are bounded far below 4 GiB, so a longer list is a caller bug.
    u32::try_from(len)
        .expect("metadata list exceeds the encodable length")
        .encode(out);
}

macro_rules! wire_integer {
    ($($integer:ty),+) => {$(
        impl Wire for $integer {
            const MIN_LEN: usize = size_of::<$integer>();
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
            fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
                Ok(Self::from_le_bytes(input.array()?))
            }
        }
    )+};
}

wire_integer!(u8, u16, u32, u64, i64);

impl<const N: usize> Wire for [u8; N] {
    const MIN_LEN: usize = N;
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        input.array()
    }
}

impl Wire for bool {
    const MIN_LEN: usize = 1;
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        match u8::decode(input)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io_invalid("metadata record has an invalid flag")),
        }
    }
}

impl Wire for String {
    const MIN_LEN: usize = u32::MIN_LEN;
    fn encode(&self, out: &mut Vec<u8>) {
        encode_count(self.len(), out);
        out.extend_from_slice(self.as_bytes());
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        let len = input.count(1)?;
        str::from_utf8(input.take(len)?)
            .map(str::to_owned)
            .map_err(|_| io_invalid("metadata record has text that is not UTF-8"))
    }
}

impl<T: Wire> Wire for Option<T> {
    const MIN_LEN: usize = 1;
    fn encode(&self, out: &mut Vec<u8>) {
        self.is_some().encode(out);
        if let Some(value) = self {
            value.encode(out);
        }
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        bool::decode(input)?.then(|| T::decode(input)).transpose()
    }
}

impl<T: Wire> Wire for Vec<T> {
    const MIN_LEN: usize = u32::MIN_LEN;
    fn encode(&self, out: &mut Vec<u8>) {
        encode_count(self.len(), out);
        for value in self {
            value.encode(out);
        }
    }
    fn decode(input: &mut Reader<'_>) -> std::io::Result<Self> {
        let count = input.count(T::MIN_LEN)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOMEM))?;
        for _ in 0..count {
            values.push(T::decode(input)?);
        }
        Ok(values)
    }
}

/// Encodes a struct field by field in the order given. The destructuring
/// pattern makes a forgotten field a compile error.
macro_rules! wire_struct {
    ($name:ident { $($field:ident: $kind:ty),+ $(,)? }) => {
        impl $crate::store::wire::Wire for $name {
            const MIN_LEN: usize = 0 $(+ <$kind as $crate::store::wire::Wire>::MIN_LEN)+;
            fn encode(&self, out: &mut Vec<u8>) {
                let Self { $($field),+ } = self;
                $($crate::store::wire::Wire::encode($field, out);)+
            }
            fn decode(
                input: &mut $crate::store::wire::Reader<'_>,
            ) -> std::io::Result<Self> {
                $(let $field: $kind = $crate::store::wire::Wire::decode(input)?;)+
                Ok(Self { $($field),+ })
            }
        }
    };
}

pub(crate) use wire_struct;

wire_struct!(RecoveryFingerprint {
    len: u64,
    digest: [u8; 32],
});

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct Sample {
        number: u64,
        time: i64,
        name: String,
        parent: Option<[u8; 4]>,
        list: Vec<u16>,
    }

    wire_struct!(Sample {
        number: u64,
        time: i64,
        name: String,
        parent: Option<[u8; 4]>,
        list: Vec<u16>,
    });

    fn sample() -> Sample {
        Sample {
            number: 0x0102_0304_0506_0708,
            time: -2,
            name: "ä".to_owned(),
            parent: Some([9; 4]),
            list: vec![1, 0x0203],
        }
    }

    #[test]
    fn records_have_one_pinned_encoding() {
        let bytes = to_bytes(&sample());
        let mut expected = vec![8, 7, 6, 5, 4, 3, 2, 1];
        expected.extend_from_slice(&[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        expected.extend_from_slice(&[2, 0, 0, 0, 0xc3, 0xa4]);
        expected.extend_from_slice(&[1, 9, 9, 9, 9]);
        expected.extend_from_slice(&[2, 0, 0, 0, 1, 0, 3, 2]);
        assert_eq!(bytes, expected);
        assert_eq!(from_bytes::<Sample>(&bytes).unwrap(), sample());
    }

    #[test]
    fn every_truncation_and_any_trailing_byte_is_refused() {
        let bytes = to_bytes(&sample());
        for len in 0..bytes.len() {
            assert!(from_bytes::<Sample>(&bytes[..len]).is_err(), "length {len}");
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(from_bytes::<Sample>(&longer).is_err());
    }

    #[test]
    fn forged_tags_text_and_counts_are_refused() {
        assert!(from_bytes::<Option<u8>>(&[2, 0]).is_err());
        assert!(from_bytes::<String>(&[1, 0, 0, 0, 0xff]).is_err());
        // A count that would allocate gigabytes fails before any allocation.
        assert!(from_bytes::<Vec<u64>>(&[0xff, 0xff, 0xff, 0xff, 1]).is_err());
        assert!(from_bytes::<Vec<u64>>(&[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
