//! Bounded RFC 8949 deterministic CBOR decoder and encoder.
//!
//! WebAuthn attestation objects and RFC 9052 `COSE_Key` structures travel as
//! Concise Binary Object Representation (CBOR) byte sequences. This module
//! decodes a bounded subset of RFC 8949 deterministically, refusing indefinite
//! lengths, non-minimal integer encodings, tags, floating-point values,
//! unknown simple values, and duplicate map keys.
//!
//! # Termination and Bounds
//!
//! Every recursive step consumes at least one input byte and increases the
//! decoded item count by one, while container nesting is bounded by
//! [`MAX_CBOR_DEPTH`]. Total input length is bounded by [`MAX_CBOR_BYTES`], and
//! total decoded items are bounded by [`MAX_CBOR_ITEMS`]. The decoder checks
//! remaining byte and item budgets before allocating container buffers, so a
//! hostile length prefix cannot trigger unbounded allocation or recursion.
//!
//! # Security invariant
//!
//! Every refused input returns a [`CborError`] that carries no raw input bytes.
//! Duplicate keys inside any map are refused rather than overwritten, so a
//! second entry cannot shadow an authenticated field. Non-minimal integer
//! encodings are refused per RFC 8949 section 4.2.1 so that one integer value
//! has one accepted wire representation.

use thiserror::Error;

/// The maximum accepted CBOR input length, in bytes.
///
/// WebAuthn attestation objects and `COSE_Key` structures fit well within
/// sixteen kibibytes, so refusing larger buffers bounds both parsing work and
/// heap allocation before decoding starts.
pub const MAX_CBOR_BYTES: usize = 16_384;

/// The maximum accepted container nesting depth for arrays and maps.
///
/// A top-level scalar has nesting depth zero, and each nested array or map
/// increases the nesting depth by one up to this limit.
pub const MAX_CBOR_DEPTH: usize = 8;

/// The maximum number of CBOR data items decoded from one input.
///
/// The root item, each array element, each map key, and each map value each
/// count as one item toward this bound.
pub const MAX_CBOR_ITEMS: usize = 256;

/// Major type 0: unsigned integer.
const MAJOR_UNSIGNED: u8 = 0;
/// Major type 1: negative integer.
const MAJOR_NEGATIVE: u8 = 1;
/// Major type 2: byte string.
const MAJOR_BYTES: u8 = 2;
/// Major type 3: UTF-8 text string.
const MAJOR_TEXT: u8 = 3;
/// Major type 4: array of data items.
const MAJOR_ARRAY: u8 = 4;
/// Major type 5: map of data item pairs.
const MAJOR_MAP: u8 = 5;
/// Major type 6: semantic tag.
const MAJOR_TAG: u8 = 6;
/// Major type 7: simple values and floating-point numbers.
const MAJOR_SIMPLE: u8 = 7;

/// Additional information value for a one-byte argument.
const ADDL_ONE_BYTE: u8 = 24;
/// Additional information value for a two-byte argument.
const ADDL_TWO_BYTES: u8 = 25;
/// Additional information value for a four-byte argument.
const ADDL_FOUR_BYTES: u8 = 26;
/// Additional information value for an eight-byte argument.
const ADDL_EIGHT_BYTES: u8 = 27;
/// Additional information value for an indefinite-length item or break code.
const ADDL_INDEFINITE: u8 = 31;

/// Simple value `false` in major type 7.
const SIMPLE_FALSE: u8 = 20;
/// Simple value `true` in major type 7.
const SIMPLE_TRUE: u8 = 21;
/// Simple value `null` in major type 7.
const SIMPLE_NULL: u8 = 22;

/// A decoded RFC 8949 CBOR data item.
///
/// # Security invariant
///
/// Values returned by [`decode_exact`] and [`decode_prefix`] are strictly
/// bounded by [`MAX_CBOR_BYTES`], [`MAX_CBOR_DEPTH`], and [`MAX_CBOR_ITEMS`].
/// Every text string is valid UTF-8, and every map carries unique keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    /// A major type 0 unsigned integer (`0..=u64::MAX`).
    Unsigned(u64),
    /// A major type 1 negative integer (`-2^64..=-1`), computed as `-1 - n`.
    Negative(i128),
    /// A major type 2 byte string.
    Bytes(Vec<u8>),
    /// A major type 3 UTF-8 text string.
    Text(String),
    /// A major type 4 definite-length array.
    Array(Vec<CborValue>),
    /// A major type 5 definite-length map with unique keys.
    Map(Vec<(CborValue, CborValue)>),
    /// A major type 7 boolean (`false` or `true`).
    Bool(bool),
    /// The major type 7 `null` simple value.
    Null,
}

impl CborValue {
    /// Returns the integer value when this item is an unsigned or negative
    /// CBOR integer.
    ///
    /// # Security invariant
    ///
    /// This method performs no lossy narrowing and returns the exact signed
    /// integer value across the full RFC 8949 64-bit unsigned and negative
    /// integer range.
    #[must_use]
    pub fn as_int(&self) -> Option<i128> {
        match *self {
            Self::Unsigned(value) => Some(i128::from(value)),
            Self::Negative(value) => Some(value),
            _ => None,
        }
    }

    /// Returns the unsigned integer value when this item is major type 0.
    ///
    /// # Security invariant
    ///
    /// Negative CBOR integers always return `None` rather than wrapping.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Unsigned(value) => Some(value),
            _ => None,
        }
    }

    /// Returns the borrowed byte slice when this item is a CBOR byte string.
    ///
    /// # Security invariant
    ///
    /// Text strings are not coerced into byte strings, so major types remain
    /// distinct.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Returns the borrowed string slice when this item is a CBOR text string.
    ///
    /// # Security invariant
    ///
    /// Byte strings are not coerced into text strings, and every accepted text
    /// string is validated UTF-8.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Returns the element slice when this item is a CBOR array.
    ///
    /// # Security invariant
    ///
    /// The returned slice preserves the exact decoded element order.
    #[must_use]
    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the entry slice when this item is a CBOR map.
    ///
    /// # Security invariant
    ///
    /// Every decoded map contains unique keys, so no duplicate key exists in
    /// the returned slice.
    #[must_use]
    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Returns the boolean value when this item is a CBOR boolean.
    ///
    /// # Security invariant
    ///
    /// Integers and null values are not coerced into booleans.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(value) => Some(value),
            _ => None,
        }
    }

    /// Looks up a text-string key inside this CBOR map.
    ///
    /// # Security invariant
    ///
    /// Comparison is exact byte-for-byte against CBOR text keys only, and at
    /// most one entry matches because duplicate keys are refused at decode
    /// time. Returns `None` when this item is not a map or when the key is
    /// absent.
    #[must_use]
    pub fn map_get_text(&self, key: &str) -> Option<&CborValue> {
        self.as_map()?.iter().find_map(|(entry_key, value)| {
            matches!(entry_key, Self::Text(text) if text == key).then_some(value)
        })
    }

    /// Looks up an integer key inside this CBOR map.
    ///
    /// # Security invariant
    ///
    /// Matches major type 0 and major type 1 integer keys by exact mathematical
    /// value without narrowing. At most one entry matches because duplicate
    /// keys are refused at decode time. Returns `None` when this item is not a
    /// map or when the key is absent.
    #[must_use]
    pub fn map_get_int(&self, key: i128) -> Option<&CborValue> {
        self.as_map()?
            .iter()
            .find_map(|(entry_key, value)| (entry_key.as_int() == Some(key)).then_some(value))
    }
}

/// The reason that CBOR decoding or deterministic encoding failed.
///
/// # Security invariant
///
/// No variant carries raw input bytes, offsets, or decoded values, so logging
/// or returning this error cannot leak unparsed protocol payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CborError {
    /// The input exceeds [`MAX_CBOR_BYTES`].
    #[error("the CBOR input exceeds the maximum byte limit")]
    TooLarge,
    /// The input ended before the current CBOR item finished.
    #[error("the CBOR input ended unexpectedly")]
    UnexpectedEof,
    /// Unconsumed bytes remain after the decoded CBOR item.
    #[error("the CBOR input contains trailing bytes")]
    TrailingBytes,
    /// Container nesting exceeds [`MAX_CBOR_DEPTH`].
    #[error("the CBOR input exceeds the maximum nesting depth")]
    DepthExceeded,
    /// Total decoded items exceed [`MAX_CBOR_ITEMS`].
    #[error("the CBOR input exceeds the maximum item count")]
    ItemLimitExceeded,
    /// An indefinite-length item or break stop code appeared.
    #[error("indefinite-length CBOR items are not supported")]
    IndefiniteLength,
    /// An integer argument used a non-minimal or reserved encoding.
    #[error("the CBOR input contains a non-canonical integer encoding")]
    NonCanonicalInteger,
    /// A floating-point number or unsupported simple value appeared.
    #[error("unsupported CBOR simple value or floating-point number")]
    UnsupportedSimpleOrFloat,
    /// A major type 6 semantic tag appeared.
    #[error("CBOR semantic tags are not supported")]
    UnsupportedTag,
    /// A major type 3 text string contained invalid UTF-8 bytes.
    #[error("the CBOR text string is not valid UTF-8")]
    InvalidUtf8,
    /// A CBOR map contained two entries with equal keys.
    #[error("the CBOR map contains a duplicate key")]
    DuplicateMapKey,
}

/// Decodes one complete CBOR item and refuses trailing bytes.
///
/// # Security invariant
///
/// This function enforces [`MAX_CBOR_BYTES`], [`MAX_CBOR_DEPTH`],
/// [`MAX_CBOR_ITEMS`], minimal RFC 8949 section 4.2.1 integer encodings, valid
/// UTF-8 text strings, unique map keys, and exact input consumption.
///
/// # Errors
///
/// Returns [`CborError`] when the input violates any structural, canonical, or
/// bound rule, including [`CborError::TrailingBytes`] when bytes remain after
/// the top-level item.
pub fn decode_exact(input: &[u8]) -> Result<CborValue, CborError> {
    let (value, rest) = decode_prefix(input)?;
    if !rest.is_empty() {
        return Err(CborError::TrailingBytes);
    }
    Ok(value)
}

/// Decodes one CBOR item from the start of `input` and returns the item
/// together with the unconsumed trailing slice.
///
/// WebAuthn `authenticatorData` embeds a `COSE_Key` CBOR map followed by
/// optional extension CBOR or the end of the buffer, so this function returns
/// the exact unconsumed tail for the caller to inspect.
///
/// # Security invariant
///
/// This function enforces [`MAX_CBOR_BYTES`], [`MAX_CBOR_DEPTH`],
/// [`MAX_CBOR_ITEMS`], minimal RFC 8949 section 4.2.1 integer encodings, valid
/// UTF-8 text strings, and unique map keys on the decoded prefix.
///
/// # Errors
///
/// Returns [`CborError`] when `input` exceeds [`MAX_CBOR_BYTES`] or when the
/// leading CBOR item is malformed, non-canonical, or exceeds the depth or item
/// bounds.
pub fn decode_prefix(input: &[u8]) -> Result<(CborValue, &[u8]), CborError> {
    if input.len() > MAX_CBOR_BYTES {
        return Err(CborError::TooLarge);
    }
    let mut decoder = Decoder {
        input,
        offset: 0,
        items: 0,
    };
    let value = decoder.decode_item(0)?;
    Ok((value, decoder.remaining()))
}

/// Encodes a [`CborValue`] into RFC 8949 section 4.2.1 deterministic CBOR.
///
/// Every integer uses its shortest big-endian encoding, every container uses a
/// definite length, and every map sorts its entries in bytewise
/// lexicographical order of encoded keys.
///
/// # Security invariant
///
/// Refuses out-of-range negative integers, duplicate map keys, and nesting
/// beyond [`MAX_CBOR_DEPTH`] rather than emitting ambiguous or non-canonical
/// bytes.
///
/// # Errors
///
/// Returns [`CborError::DepthExceeded`] when container nesting exceeds
/// [`MAX_CBOR_DEPTH`], [`CborError::NonCanonicalInteger`] when a
/// [`CborValue::Negative`] value lies outside `-2^64..=-1`, and
/// [`CborError::DuplicateMapKey`] when a map contains duplicate keys.
pub fn encode(value: &CborValue) -> Result<Vec<u8>, CborError> {
    let mut output = Vec::new();
    encode_item(value, 0, &mut output)?;
    Ok(output)
}

/// Cursor-based bounded CBOR decoder state.
struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    items: usize,
}

impl<'a> Decoder<'a> {
    /// Returns the unconsumed tail of the input slice.
    fn remaining(&self) -> &'a [u8] {
        &self.input[self.offset..]
    }

    /// Reads one byte from the cursor.
    fn read_byte(&mut self) -> Result<u8, CborError> {
        let byte = *self
            .input
            .get(self.offset)
            .ok_or(CborError::UnexpectedEof)?;
        self.offset += 1;
        Ok(byte)
    }

    /// Reads exactly `len` bytes from the cursor without allocating.
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(CborError::UnexpectedEof)?;
        if end > self.input.len() {
            return Err(CborError::UnexpectedEof);
        }
        let slice = &self.input[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    /// Decodes a canonical RFC 8949 section 4.2.1 unsigned argument for major
    /// types 0 through 5.
    fn read_argument(&mut self, additional: u8) -> Result<u64, CborError> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            ADDL_ONE_BYTE => {
                let value = self.read_byte()?;
                if value < 24 {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(u64::from(value))
            }
            ADDL_TWO_BYTES => {
                let bytes = self.read_slice(2)?;
                let value = u16::from_be_bytes([bytes[0], bytes[1]]);
                if value < 256 {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(u64::from(value))
            }
            ADDL_FOUR_BYTES => {
                let bytes = self.read_slice(4)?;
                let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if value < 65_536 {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(u64::from(value))
            }
            ADDL_EIGHT_BYTES => {
                let bytes = self.read_slice(8)?;
                let value = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                if value < (1_u64 << 32) {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(value)
            }
            ADDL_INDEFINITE => Err(CborError::IndefiniteLength),
            // Reserved additional information values 28, 29, and 30 are never
            // well-formed in RFC 8949.
            _ => Err(CborError::NonCanonicalInteger),
        }
    }

    /// Decodes one CBOR data item at the given container nesting depth.
    fn decode_item(&mut self, depth: usize) -> Result<CborValue, CborError> {
        if self.items >= MAX_CBOR_ITEMS {
            return Err(CborError::ItemLimitExceeded);
        }
        self.items += 1;

        let initial = self.read_byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        match major {
            MAJOR_UNSIGNED => {
                let value = self.read_argument(additional)?;
                Ok(CborValue::Unsigned(value))
            }
            MAJOR_NEGATIVE => {
                let argument = self.read_argument(additional)?;
                let value = -1_i128 - i128::from(argument);
                Ok(CborValue::Negative(value))
            }
            MAJOR_BYTES => {
                let length = self.read_argument(additional)?;
                let byte_len = self.checked_byte_length(length)?;
                let slice = self.read_slice(byte_len)?;
                Ok(CborValue::Bytes(slice.to_vec()))
            }
            MAJOR_TEXT => {
                let length = self.read_argument(additional)?;
                let byte_len = self.checked_byte_length(length)?;
                let slice = self.read_slice(byte_len)?;
                let text = core::str::from_utf8(slice).map_err(|_| CborError::InvalidUtf8)?;
                Ok(CborValue::Text(text.to_owned()))
            }
            MAJOR_ARRAY => {
                let child_depth = depth + 1;
                if child_depth > MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                let count = self.read_argument(additional)?;
                let remaining_budget = MAX_CBOR_ITEMS - self.items;
                if count > remaining_budget as u64 {
                    return Err(CborError::ItemLimitExceeded);
                }
                let count_usize =
                    usize::try_from(count).map_err(|_| CborError::ItemLimitExceeded)?;
                let capacity = count_usize.min(self.remaining().len());
                let mut elements = Vec::with_capacity(capacity);
                for _ in 0..count_usize {
                    elements.push(self.decode_item(child_depth)?);
                }
                Ok(CborValue::Array(elements))
            }
            MAJOR_MAP => {
                let child_depth = depth + 1;
                if child_depth > MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                let pair_count = self.read_argument(additional)?;
                let remaining_budget = MAX_CBOR_ITEMS - self.items;
                // Each map entry consists of two CBOR items (key and value).
                if pair_count > (remaining_budget / 2) as u64 {
                    return Err(CborError::ItemLimitExceeded);
                }
                let pair_usize =
                    usize::try_from(pair_count).map_err(|_| CborError::ItemLimitExceeded)?;
                let capacity = pair_usize.min(self.remaining().len() / 2);
                let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(capacity);
                for _ in 0..pair_usize {
                    let key = self.decode_item(child_depth)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(CborError::DuplicateMapKey);
                    }
                    let value = self.decode_item(child_depth)?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            MAJOR_TAG => Err(CborError::UnsupportedTag),
            MAJOR_SIMPLE => match additional {
                SIMPLE_FALSE => Ok(CborValue::Bool(false)),
                SIMPLE_TRUE => Ok(CborValue::Bool(true)),
                SIMPLE_NULL => Ok(CborValue::Null),
                ADDL_INDEFINITE => Err(CborError::IndefiniteLength),
                _ => Err(CborError::UnsupportedSimpleOrFloat),
            },
            _ => unreachable!("a three-bit shift always yields a value in 0..=7"),
        }
    }

    /// Validates that a byte or text string length fits within the remaining
    /// input bytes before reading or allocating.
    fn checked_byte_length(&self, length: u64) -> Result<usize, CborError> {
        let remaining = self.remaining().len() as u64;
        if length > remaining {
            return Err(CborError::UnexpectedEof);
        }
        usize::try_from(length).map_err(|_| CborError::UnexpectedEof)
    }
}

/// Encodes a CBOR major type and unsigned argument using minimal RFC 8949
/// section 4.2.1 width.
fn encode_head(major: u8, argument: u64, output: &mut Vec<u8>) {
    let prefix = major << 5;
    if argument < 24 {
        output.push(prefix | (argument as u8));
    } else if let Ok(byte) = u8::try_from(argument) {
        output.push(prefix | ADDL_ONE_BYTE);
        output.push(byte);
    } else if let Ok(short) = u16::try_from(argument) {
        output.push(prefix | ADDL_TWO_BYTES);
        output.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(argument) {
        output.push(prefix | ADDL_FOUR_BYTES);
        output.extend_from_slice(&word.to_be_bytes());
    } else {
        output.push(prefix | ADDL_EIGHT_BYTES);
        output.extend_from_slice(&argument.to_be_bytes());
    }
}

/// Encodes one CBOR item deterministically with a nesting bound.
fn encode_item(value: &CborValue, depth: usize, output: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        CborValue::Unsigned(n) => {
            encode_head(MAJOR_UNSIGNED, *n, output);
            Ok(())
        }
        CborValue::Negative(n) => {
            let argument = (-1_i128)
                .checked_sub(*n)
                .and_then(|diff| u64::try_from(diff).ok())
                .ok_or(CborError::NonCanonicalInteger)?;
            encode_head(MAJOR_NEGATIVE, argument, output);
            Ok(())
        }
        CborValue::Bytes(bytes) => {
            encode_head(MAJOR_BYTES, bytes.len() as u64, output);
            output.extend_from_slice(bytes);
            Ok(())
        }
        CborValue::Text(text) => {
            encode_head(MAJOR_TEXT, text.len() as u64, output);
            output.extend_from_slice(text.as_bytes());
            Ok(())
        }
        CborValue::Array(items) => {
            let child_depth = depth + 1;
            if child_depth > MAX_CBOR_DEPTH {
                return Err(CborError::DepthExceeded);
            }
            encode_head(MAJOR_ARRAY, items.len() as u64, output);
            for item in items {
                encode_item(item, child_depth, output)?;
            }
            Ok(())
        }
        CborValue::Map(entries) => {
            let child_depth = depth + 1;
            if child_depth > MAX_CBOR_DEPTH {
                return Err(CborError::DepthExceeded);
            }
            // RFC 8949 section 4.2.1 sorts map keys by bytewise lexicographic
            // order of their deterministic CBOR encodings.
            let mut encoded_pairs = Vec::with_capacity(entries.len());
            for (key, val) in entries {
                let mut key_bytes = Vec::new();
                encode_item(key, child_depth, &mut key_bytes)?;
                let mut val_bytes = Vec::new();
                encode_item(val, child_depth, &mut val_bytes)?;
                encoded_pairs.push((key_bytes, val_bytes));
            }
            encoded_pairs.sort_by(|(lhs, _), (rhs, _)| lhs.cmp(rhs));
            for window in encoded_pairs.windows(2) {
                if window[0].0 == window[1].0 {
                    return Err(CborError::DuplicateMapKey);
                }
            }
            encode_head(MAJOR_MAP, encoded_pairs.len() as u64, output);
            for (key_bytes, val_bytes) in encoded_pairs {
                output.extend_from_slice(&key_bytes);
                output.extend_from_slice(&val_bytes);
            }
            Ok(())
        }
        CborValue::Bool(false) => {
            output.push((MAJOR_SIMPLE << 5) | SIMPLE_FALSE);
            Ok(())
        }
        CborValue::Bool(true) => {
            output.push((MAJOR_SIMPLE << 5) | SIMPLE_TRUE);
            Ok(())
        }
        CborValue::Null => {
            output.push((MAJOR_SIMPLE << 5) | SIMPLE_NULL);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn canonical_unsigned_and_negative_boundary_values_decode_and_round_trip() {
        let unsigned_cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 0x01, 0x00]),
            (65_535, &[0x19, 0xff, 0xff]),
            (65_536, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
            (u64::from(u32::MAX), &[0x1a, 0xff, 0xff, 0xff, 0xff]),
            (
                u64::from(u32::MAX) + 1,
                &[0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
            ),
            (
                u64::MAX,
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];

        for &(expected, bytes) in unsigned_cases {
            let decoded = decode_exact(bytes).expect("canonical unsigned integer decodes");
            assert_eq!(decoded, CborValue::Unsigned(expected));
            assert_eq!(decoded.as_u64(), Some(expected));
            assert_eq!(decoded.as_int(), Some(i128::from(expected)));
            assert_eq!(encode(&decoded).unwrap(), bytes);
        }

        let negative_cases: &[(i128, &[u8])] = &[
            (-1, &[0x20]),
            (-7, &[0x26]),
            (-8, &[0x27]),
            (-24, &[0x37]),
            (-25, &[0x38, 0x18]),
            (-256, &[0x38, 0xff]),
            (-257, &[0x39, 0x01, 0x00]),
            (-65_536, &[0x39, 0xff, 0xff]),
            (-65_537, &[0x3a, 0x00, 0x01, 0x00, 0x00]),
            (
                -1_i128 - i128::from(u32::MAX),
                &[0x3a, 0xff, 0xff, 0xff, 0xff],
            ),
            (
                -2_i128 - i128::from(u32::MAX),
                &[0x3b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
            ),
            (
                -1_i128 - i128::from(u64::MAX),
                &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];

        for &(expected, bytes) in negative_cases {
            let decoded = decode_exact(bytes).expect("canonical negative integer decodes");
            assert_eq!(decoded, CborValue::Negative(expected));
            assert_eq!(decoded.as_u64(), None);
            assert_eq!(decoded.as_int(), Some(expected));
            assert_eq!(encode(&decoded).unwrap(), bytes);
        }
    }

    #[test]
    fn non_canonical_integers_and_reserved_additional_info_are_rejected() {
        let cases: &[&[u8]] = &[
            // Unsigned non-minimal encodings at each width boundary.
            &[0x18, 0x00],
            &[0x18, 0x17],
            &[0x19, 0x00, 0x18],
            &[0x19, 0x00, 0xff],
            &[0x1a, 0x00, 0x00, 0x01, 0x00],
            &[0x1a, 0x00, 0x00, 0xff, 0xff],
            &[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
            // Negative non-minimal encodings.
            &[0x38, 0x00],
            &[0x38, 0x17],
            &[0x39, 0x00, 0xff],
            // Non-minimal lengths on byte string, text string, array, and map.
            &[0x58, 0x01, 0xaa],
            &[0x78, 0x01, b'a'],
            &[0x98, 0x00],
            &[0xb8, 0x00],
            // Reserved additional info 28, 29, and 30.
            &[0x1c],
            &[0x1d],
            &[0x1e],
            &[0x3c],
            &[0x5d],
            &[0x7e],
            &[0x9c],
            &[0xbe],
        ];

        for &bytes in cases {
            assert_eq!(
                decode_exact(bytes),
                Err(CborError::NonCanonicalInteger),
                "expected NonCanonicalInteger for {bytes:02x?}"
            );
        }
    }

    #[test]
    fn indefinite_lengths_tags_floats_and_unknown_simples_are_rejected() {
        // Indefinite-length items and bare break stop code.
        for &bytes in &[
            &[0x1f][..],
            &[0x3f][..],
            &[0x5f, 0xff][..],
            &[0x7f, 0xff][..],
            &[0x9f, 0xff][..],
            &[0xbf, 0xff][..],
            &[0xff][..],
        ] {
            assert_eq!(
                decode_exact(bytes),
                Err(CborError::IndefiniteLength),
                "expected IndefiniteLength for {bytes:02x?}"
            );
        }

        // Major type 6 tags.
        for &bytes in &[&[0xc0, 0x60][..], &[0xd8, 0x20, 0x60][..], &[0xdf][..]] {
            assert_eq!(
                decode_exact(bytes),
                Err(CborError::UnsupportedTag),
                "expected UnsupportedTag for {bytes:02x?}"
            );
        }

        // Supported simple values.
        assert_eq!(decode_exact(&[0xf4]), Ok(CborValue::Bool(false)));
        assert_eq!(decode_exact(&[0xf5]), Ok(CborValue::Bool(true)));
        assert_eq!(decode_exact(&[0xf6]), Ok(CborValue::Null));
        assert_eq!(CborValue::Bool(true).as_bool(), Some(true));
        assert_eq!(CborValue::Null.as_bool(), None);

        // Unsupported simple values (undefined 0xf7, simple(0) 0xe0, 1-byte simple 0xf8),
        // floats (0xf9, 0xfa, 0xfb), and reserved major-7 additional info (0xfc..=0xfe).
        for &bytes in &[
            &[0xe0][..],
            &[0xf3][..],
            &[0xf7][..],
            &[0xf8, 0x20][..],
            &[0xf9, 0x00, 0x00][..],
            &[0xfa, 0x00, 0x00, 0x00, 0x00][..],
            &[0xfb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
            &[0xfc][..],
            &[0xfd][..],
            &[0xfe][..],
        ] {
            assert_eq!(
                decode_exact(bytes),
                Err(CborError::UnsupportedSimpleOrFloat),
                "expected UnsupportedSimpleOrFloat for {bytes:02x?}"
            );
        }
    }

    #[test]
    fn strings_utf8_trailing_bytes_and_prefix_decoding_work_correctly() {
        // Valid byte string and text string.
        let bytes = decode_exact(&[0x43, 0x01, 0x02, 0x03]).expect("byte string decodes");
        assert_eq!(bytes.as_bytes(), Some(&[0x01, 0x02, 0x03][..]));
        assert_eq!(bytes.as_text(), None);

        let text = decode_exact(&[0x63, b'f', b'm', b't']).expect("text string decodes");
        assert_eq!(text.as_text(), Some("fmt"));
        assert_eq!(text.as_bytes(), None);

        // Invalid UTF-8 in text string.
        assert_eq!(
            decode_exact(&[0x62, 0xff, 0xfe]),
            Err(CborError::InvalidUtf8)
        );

        // Trailing bytes rejected by decode_exact, returned by decode_prefix.
        assert_eq!(decode_exact(&[0x01, 0x02]), Err(CborError::TrailingBytes));
        let (first, tail) = decode_prefix(&[0x01, 0x02, 0x03]).expect("prefix decodes");
        assert_eq!(first, CborValue::Unsigned(1));
        assert_eq!(tail, &[0x02, 0x03]);

        // Empty and truncated inputs return UnexpectedEof.
        assert_eq!(decode_exact(&[]), Err(CborError::UnexpectedEof));
        assert_eq!(decode_exact(&[0x18]), Err(CborError::UnexpectedEof));
        assert_eq!(decode_exact(&[0x19, 0x01]), Err(CborError::UnexpectedEof));
        assert_eq!(
            decode_exact(&[0x44, 0x01, 0x02]),
            Err(CborError::UnexpectedEof)
        );
        assert_eq!(
            decode_exact(&[0x63, b'a', b'b']),
            Err(CborError::UnexpectedEof)
        );
        assert_eq!(decode_exact(&[0x82, 0x00]), Err(CborError::UnexpectedEof));
        assert_eq!(decode_exact(&[0xa1, 0x01]), Err(CborError::UnexpectedEof));
    }

    #[test]
    fn map_lookups_and_duplicate_key_rejection_work() {
        // {1: 2, -1: h'aa', "fmt": "none"}
        let map_cbor = [
            0xa3, // map(3)
            0x01, 0x02, // 1 => 2
            0x20, 0x41, 0xaa, // -1 => h'aa'
            0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', // "fmt" => "none"
        ];
        let decoded = decode_exact(&map_cbor).expect("valid map decodes");
        assert_eq!(decoded.map_get_int(1), Some(&CborValue::Unsigned(2)));
        assert_eq!(decoded.map_get_int(-1), Some(&CborValue::Bytes(vec![0xaa])));
        assert_eq!(
            decoded.map_get_text("fmt"),
            Some(&CborValue::Text("none".to_owned()))
        );
        assert_eq!(decoded.map_get_int(99), None);
        assert_eq!(decoded.map_get_text("missing"), None);

        // Duplicate integer key {1: 2, 1: 3}.
        assert_eq!(
            decode_exact(&[0xa2, 0x01, 0x02, 0x01, 0x03]),
            Err(CborError::DuplicateMapKey)
        );
        // Duplicate text key {"a": 1, "a": 2}.
        assert_eq!(
            decode_exact(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]),
            Err(CborError::DuplicateMapKey)
        );
        // Duplicate nested array key {[1]: 2, [1]: 3}.
        assert_eq!(
            decode_exact(&[0xa2, 0x81, 0x01, 0x02, 0x81, 0x01, 0x03]),
            Err(CborError::DuplicateMapKey)
        );
    }

    #[test]
    fn size_depth_and_item_bounds_are_enforced_without_allocation_bombs() {
        // Input larger than MAX_CBOR_BYTES is rejected immediately.
        let oversized = vec![0x00_u8; MAX_CBOR_BYTES + 1];
        assert_eq!(decode_exact(&oversized), Err(CborError::TooLarge));
        assert_eq!(decode_prefix(&oversized), Err(CborError::TooLarge));

        // Exact MAX_CBOR_DEPTH (8 nested arrays containing 0) succeeds.
        let mut depth_ok = vec![0x81_u8; MAX_CBOR_DEPTH];
        depth_ok.push(0x00);
        assert!(decode_exact(&depth_ok).is_ok());

        // MAX_CBOR_DEPTH + 1 nested empty arrays fails with DepthExceeded.
        let mut depth_too_deep = vec![0x81_u8; MAX_CBOR_DEPTH];
        depth_too_deep.push(0x80);
        assert_eq!(decode_exact(&depth_too_deep), Err(CborError::DepthExceeded));

        // Exact MAX_CBOR_ITEMS (1 root array + 255 zeros = 256 items) succeeds.
        let mut items_ok = vec![0x98, 255];
        items_ok.extend(core::iter::repeat_n(0x00_u8, 255));
        assert!(decode_exact(&items_ok).is_ok());

        // MAX_CBOR_ITEMS + 1 (1 root array + 256 zeros = 257 items) fails.
        let mut items_exceeded = vec![0x99, 0x01, 0x00];
        items_exceeded.extend(core::iter::repeat_n(0x00_u8, 256));
        assert_eq!(
            decode_exact(&items_exceeded),
            Err(CborError::ItemLimitExceeded)
        );

        // Allocation bomb: array claiming u32::MAX elements with no payload.
        assert_eq!(
            decode_exact(&[0x9a, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::ItemLimitExceeded)
        );
        // Allocation bomb: map claiming 1000 pairs with no payload.
        assert_eq!(
            decode_exact(&[0xb9, 0x03, 0xe8]),
            Err(CborError::ItemLimitExceeded)
        );
        // Allocation bomb: byte string claiming 4 GiB with no payload.
        assert_eq!(
            decode_exact(&[0x5a, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::UnexpectedEof)
        );
    }

    #[test]
    fn encoder_sorts_map_keys_deterministically_and_rejects_invalid_values() {
        // RFC 8949 section 4.2.1 bytewise key order: 1 (0x01), 3 (0x03), -1 (0x20), "a" (0x61 0x61).
        let map = CborValue::Map(vec![
            (CborValue::Text("a".to_owned()), CborValue::Bool(true)),
            (CborValue::Negative(-1), CborValue::Null),
            (CborValue::Unsigned(3), CborValue::Unsigned(30)),
            (CborValue::Unsigned(1), CborValue::Unsigned(10)),
        ]);
        let encoded = encode(&map).expect("valid map encodes");
        let decoded = decode_exact(&encoded).expect("encoded map decodes");
        let keys: Vec<CborValue> = decoded
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect();
        assert_eq!(
            keys,
            vec![
                CborValue::Unsigned(1),
                CborValue::Unsigned(3),
                CborValue::Negative(-1),
                CborValue::Text("a".to_owned()),
            ]
        );

        // Out-of-range manual Negative(0) or Negative(i128::MIN) fails cleanly.
        assert_eq!(
            encode(&CborValue::Negative(0)),
            Err(CborError::NonCanonicalInteger)
        );
        assert_eq!(
            encode(&CborValue::Negative(i128::MIN)),
            Err(CborError::NonCanonicalInteger)
        );
        // Duplicate keys fail during encoding as well.
        assert_eq!(
            encode(&CborValue::Map(vec![
                (CborValue::Unsigned(1), CborValue::Null),
                (CborValue::Unsigned(1), CborValue::Bool(false)),
            ])),
            Err(CborError::DuplicateMapKey)
        );
    }

    /// Strategy generating valid bounded CBOR values with unique map keys.
    fn arb_cbor_value() -> impl Strategy<Value = CborValue> {
        let leaf = prop_oneof![
            any::<u64>().prop_map(CborValue::Unsigned),
            any::<u64>().prop_map(|n| CborValue::Negative(-1_i128 - i128::from(n))),
            proptest::collection::vec(any::<u8>(), 0..24).prop_map(CborValue::Bytes),
            "[a-zA-Z0-9_-]{0,16}".prop_map(CborValue::Text),
            any::<bool>().prop_map(CborValue::Bool),
            Just(CborValue::Null),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(CborValue::Array),
                proptest::collection::vec((any::<i16>(), inner), 0..4).prop_map(|pairs| {
                    let mut unique = Vec::new();
                    for (raw_key, val) in pairs {
                        let key = if raw_key >= 0 {
                            CborValue::Unsigned(raw_key as u64)
                        } else {
                            CborValue::Negative(i128::from(raw_key))
                        };
                        if !unique.iter().any(|(existing, _)| existing == &key) {
                            unique.push((key, val));
                        }
                    }
                    CborValue::Map(unique)
                }),
            ]
        })
    }

    proptest! {
        // Arbitrary byte sequences never panic and any accepted value re-encodes
        // to valid CBOR that decodes back to an equal value.
        #[test]
        fn decode_never_panics_on_arbitrary_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            if let Ok(value) = decode_exact(&bytes) {
                let reencoded = encode(&value).expect("any decoded value re-encodes");
                let reparsed = decode_exact(&reencoded).expect("re-encoded CBOR decodes");
                // Re-encoding sorts map entries canonically, so a second
                // encode is byte-for-byte idempotent.
                let reencoded_twice = encode(&reparsed).expect("second encode succeeds");
                prop_assert_eq!(reencoded, reencoded_twice);
            }
        }

        // Every deterministically encoded value decodes cleanly with zero
        // trailing bytes, and re-encoding is byte-for-byte identical.
        #[test]
        fn deterministic_encode_decode_round_trips(value in arb_cbor_value()) {
            let encoded = encode(&value).expect("generated CBOR encodes");
            let decoded = decode_exact(&encoded).expect("encoded CBOR decodes");
            let encoded_again = encode(&decoded).expect("decoded CBOR re-encodes");
            prop_assert_eq!(encoded, encoded_again);
        }
    }
}
