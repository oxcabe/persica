//! Bounded linear Proto3 wire format decoder and encoder.
//!
//! This module implements the Protocol Buffers binary wire specification
//! without external runtime dependencies or generated code. Every decode
//! operation scans bytes linearly inside strict size, nesting-depth,
//! field-count, and repeated-item bounds, and never pre-allocates memory from
//! an attacker-controlled length prefix before verifying that sufficient bytes
//! remain in the input slice.
//!
//! # Security invariant
//!
//! Input payloads larger than [`MAX_PROTO_BYTES`], nesting deeper than
//! [`MAX_PROTO_DEPTH`], messages carrying more than [`MAX_PROTO_FIELDS`]
//! fields, repeated lists carrying more than [`MAX_REPEATED_ITEMS`] items,
//! deprecated group wire types (`3` and `4`), non-boolean varints, invalid
//! UTF-8 sequences, varint overflows, and truncated frames all fail closed with
//! a closed [`ProtoError`] variant carrying zero untrusted bytes and zero
//! secret material. Secret strings decode directly into
//! [`zeroize::Zeroizing<String>`] so sensitive credential verifiers clear from
//! memory on drop even when a subsequent validation step fails.

use core::fmt;

use zeroize::Zeroizing;

/// Maximum serialized Proto3 message size accepted by [`ProtoReader::new`], in
/// bytes.
pub const MAX_PROTO_BYTES: usize = 65_536;

/// Maximum embedded submessage nesting depth admitted by
/// [`ProtoReader::read_nested`].
pub const MAX_PROTO_DEPTH: usize = 8;

/// Maximum number of top-level or nested fields scanned from one message before
/// returning [`ProtoError::TooManyFields`].
pub const MAX_PROTO_FIELDS: usize = 256;

/// Maximum number of elements decoded from a repeated or packed field before
/// returning [`ProtoError::TooManyItems`].
pub const MAX_REPEATED_ITEMS: usize = 256;

/// Valid Proto3 binary wire types.
///
/// # Security invariant
///
/// Excludes deprecated Proto2 group wire types (`3` and `4`) and any value
/// greater than `5`, forcing [`WireType::from_raw`] to reject unsupported wire
/// tags before reading field payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireType {
    /// Base-128 variable-length integer (`int32`, `int64`, `uint32`, `uint64`,
    /// `bool`, and `enum`).
    Varint = 0,
    /// Fixed 64-bit little-endian scalar.
    Fixed64 = 1,
    /// Length-delimited byte sequence (`string`, `bytes`, embedded message, or
    /// packed repeated field).
    LengthDelimited = 2,
    /// Fixed 32-bit little-endian scalar.
    Fixed32 = 5,
}

impl WireType {
    /// Converts a raw 3-bit wire type tag into a closed [`WireType`].
    ///
    /// # Security invariant
    ///
    /// Unconditionally refuses deprecated start-group (`3`), end-group (`4`),
    /// and out-of-range (`> 5`) wire type numbers with
    /// [`ProtoError::InvalidWireType`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::InvalidWireType`] when `raw` is not `0`, `1`,
    /// `2`, or `5`.
    pub const fn from_raw(raw: u8) -> Result<WireType, ProtoError> {
        match raw {
            0 => Ok(WireType::Varint),
            1 => Ok(WireType::Fixed64),
            2 => Ok(WireType::LengthDelimited),
            5 => Ok(WireType::Fixed32),
            _ => Err(ProtoError::InvalidWireType),
        }
    }
}

/// Closed error type returned by Proto3 decoding operations.
///
/// # Security invariant
///
/// Carries zero untrusted input bytes, zero field values, and zero secret
/// material, so transport layers can map every variant safely to a static
/// gRPC status message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Input buffer exceeds [`MAX_PROTO_BYTES`].
    TooLarge,
    /// Embedded submessage nesting exceeds [`MAX_PROTO_DEPTH`].
    DepthExceeded,
    /// Message contains more than [`MAX_PROTO_FIELDS`] fields.
    TooManyFields,
    /// Repeated or packed field contains more than [`MAX_REPEATED_ITEMS`]
    /// elements.
    TooManyItems,
    /// Input ended before the active varint or length-delimited payload
    /// finished.
    UnexpectedEof,
    /// Base-128 varint exceeded 10 bytes or overflowed the target integer type.
    VarintOverflow,
    /// Field tag carried field number zero or overflowed a 32-bit tag.
    InvalidTag,
    /// Field tag carried an unsupported or deprecated wire type.
    InvalidWireType,
    /// String field did not contain valid UTF-8 bytes.
    InvalidUtf8,
    /// Field wire type did not match the expected schema wire type.
    WrongWireType,
    /// Message carried a field number absent from the schema.
    UnknownField,
    /// Message repeated a singular scalar, submessage, or oneof field.
    DuplicateField,
    /// Boolean field carried a varint value other than `0` or `1`.
    InvalidBool,
    /// Enum field carried a value outside the closed schema enumeration.
    InvalidEnum,
}

impl ProtoError {
    /// Returns the closed static ASCII error code for this decode failure.
    ///
    /// # Security invariant
    ///
    /// Always returns a compile-time static ASCII string containing zero
    /// attacker-controlled bytes and zero secret material.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            ProtoError::TooLarge => "proto_too_large",
            ProtoError::DepthExceeded => "proto_depth_exceeded",
            ProtoError::TooManyFields => "proto_too_many_fields",
            ProtoError::TooManyItems => "proto_too_many_items",
            ProtoError::UnexpectedEof => "proto_unexpected_eof",
            ProtoError::VarintOverflow => "proto_varint_overflow",
            ProtoError::InvalidTag => "proto_invalid_tag",
            ProtoError::InvalidWireType => "proto_invalid_wire_type",
            ProtoError::InvalidUtf8 => "proto_invalid_utf8",
            ProtoError::WrongWireType => "proto_wrong_wire_type",
            ProtoError::UnknownField => "proto_unknown_field",
            ProtoError::DuplicateField => "proto_duplicate_field",
            ProtoError::InvalidBool => "proto_invalid_bool",
            ProtoError::InvalidEnum => "proto_invalid_enum",
        }
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ProtoError {}

/// Verifies that `actual` equals `expected` before decoding a field payload.
///
/// # Security invariant
///
/// Prevents wire-type confusion between varint, fixed, and length-delimited
/// fields by failing closed with [`ProtoError::WrongWireType`].
///
/// # Error Conditions
///
/// Returns [`ProtoError::WrongWireType`] when `actual != expected`.
pub const fn expect_wire_type(actual: WireType, expected: WireType) -> Result<(), ProtoError> {
    if actual as u8 == expected as u8 {
        Ok(())
    } else {
        Err(ProtoError::WrongWireType)
    }
}

/// Bounded linear cursor over a Proto3 binary message slice.
///
/// # Security invariant
///
/// Operates exclusively over a validated byte slice bounded by
/// [`MAX_PROTO_BYTES`], tracks nesting depth against [`MAX_PROTO_DEPTH`], and
/// caps parsed field count at [`MAX_PROTO_FIELDS`]. All arithmetic is checked
/// and no allocation happens until remaining input bytes are verified.
#[derive(Debug)]
pub struct ProtoReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    fields: usize,
}

impl<'a> ProtoReader<'a> {
    /// Creates a top-level reader over `bytes`.
    ///
    /// # Security invariant
    ///
    /// Refuses buffers larger than [`MAX_PROTO_BYTES`] before scanning any
    /// byte.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::TooLarge`] when `bytes.len() > MAX_PROTO_BYTES`.
    pub const fn new(bytes: &'a [u8]) -> Result<ProtoReader<'a>, ProtoError> {
        if bytes.len() > MAX_PROTO_BYTES {
            return Err(ProtoError::TooLarge);
        }
        Ok(ProtoReader {
            bytes,
            pos: 0,
            depth: 0,
            fields: 0,
        })
    }

    /// Returns the number of unread bytes remaining in this message slice.
    ///
    /// # Security invariant
    ///
    /// Uses saturating subtraction so cursor inspection never underflows.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    /// Reports whether the cursor has reached the end of this message slice.
    ///
    /// # Security invariant
    ///
    /// Pure read-only inspection of the bounded cursor position.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    /// Reads the next `(field_number, wire_type)` tag pair, or returns
    /// `Ok(None)` when the message slice ends cleanly.
    ///
    /// # Security invariant
    ///
    /// Enforces [`MAX_PROTO_FIELDS`], rejects field number zero, rejects tags
    /// overflowing `u32`, rejects varints exceeding 10 bytes or overflowing 64
    /// bits, and rejects deprecated or invalid wire types.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::TooManyFields`], [`ProtoError::UnexpectedEof`],
    /// [`ProtoError::VarintOverflow`], [`ProtoError::InvalidTag`], or
    /// [`ProtoError::InvalidWireType`].
    pub fn next_tag(&mut self) -> Result<Option<(u32, WireType)>, ProtoError> {
        if self.pos >= self.bytes.len() {
            return Ok(None);
        }
        if self.fields >= MAX_PROTO_FIELDS {
            return Err(ProtoError::TooManyFields);
        }
        self.fields += 1;

        let raw_tag = self.read_varint()?;
        let tag = u32::try_from(raw_tag).map_err(|_| ProtoError::InvalidTag)?;
        let field_number = tag >> 3;
        if field_number == 0 {
            return Err(ProtoError::InvalidTag);
        }
        let wire_type = WireType::from_raw((tag & 0x07) as u8)?;
        Ok(Some((field_number, wire_type)))
    }

    /// Reads one unsigned base-128 varint up to 64 bits.
    ///
    /// # Security invariant
    ///
    /// Reads at most 10 bytes and rejects a tenth byte greater than `0x01`,
    /// preventing shift overflow, unbounded loops, and non-canonical 64-bit
    /// overflow representations.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] when the buffer ends mid-varint
    /// and [`ProtoError::VarintOverflow`] when the varint exceeds 10 bytes or
    /// overflows `u64`.
    pub fn read_varint(&mut self) -> Result<u64, ProtoError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(ProtoError::UnexpectedEof);
            };
            self.pos += 1;
            if shift == 63 {
                if byte > 0x01 {
                    return Err(ProtoError::VarintOverflow);
                }
                value |= u64::from(byte) << 63;
                return Ok(value);
            }
            value |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    /// Reads one `uint64` varint field value.
    ///
    /// # Security invariant
    ///
    /// Delegates to [`ProtoReader::read_varint`] so 64-bit bounds and 10-byte
    /// ceilings apply uniformly.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`].
    pub fn read_u64(&mut self) -> Result<u64, ProtoError> {
        self.read_varint()
    }

    /// Reads one little-endian 64-bit `fixed64` scalar field value.
    ///
    /// # Security invariant
    ///
    /// Checks remaining byte count before slicing exactly 8 bytes so truncated
    /// inputs never panic.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] when fewer than 8 bytes remain.
    pub fn read_fixed64(&mut self) -> Result<u64, ProtoError> {
        if self.remaining() < 8 {
            return Err(ProtoError::UnexpectedEof);
        }
        let end = self.pos + 8;
        let bytes: [u8; 8] = self.bytes[self.pos..end]
            .try_into()
            .expect("verified 8 remaining bytes");
        self.pos = end;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Reads one `uint32` varint field value, rejecting values exceeding
    /// `u32::MAX`.
    ///
    /// # Security invariant
    ///
    /// Rejects silent truncation of 64-bit varints into 32-bit fields.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`].
    pub fn read_u32(&mut self) -> Result<u32, ProtoError> {
        let value = self.read_varint()?;
        u32::try_from(value).map_err(|_| ProtoError::VarintOverflow)
    }

    /// Reads one signed two's-complement `int64` varint field value.
    ///
    /// # Security invariant
    ///
    /// Preserves the exact 64-bit two's-complement bit pattern defined by
    /// Proto3 without signed overflow panics.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`].
    pub fn read_i64(&mut self) -> Result<i64, ProtoError> {
        self.read_varint().map(|raw| raw as i64)
    }

    /// Reads one signed two's-complement `int32` or `enum` varint field value.
    ///
    /// Proto3 encodes negative `int32` and `enum` values as 10-byte
    /// sign-extended 64-bit varints. This method converts the decoded 64-bit
    /// signed integer with checked narrowing so values outside `i32::MIN..=i32::MAX`
    /// fail explicitly.
    ///
    /// # Security invariant
    ///
    /// Rejects silent 32-bit truncation of out-of-range 64-bit varints.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`].
    pub fn read_i32(&mut self) -> Result<i32, ProtoError> {
        let signed = self.read_i64()?;
        i32::try_from(signed).map_err(|_| ProtoError::VarintOverflow)
    }

    /// Reads one `bool` varint field value, accepting only `0` or `1`.
    ///
    /// # Security invariant
    ///
    /// Rejects non-canonical boolean varints greater than `1` so ambiguous
    /// wire representations cannot bypass validation.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`], [`ProtoError::VarintOverflow`],
    /// or [`ProtoError::InvalidBool`].
    pub fn read_bool(&mut self) -> Result<bool, ProtoError> {
        match self.read_varint()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::InvalidBool),
        }
    }

    /// Reads one length-delimited byte slice without copying or allocating.
    ///
    /// # Security invariant
    ///
    /// Verifies that the decoded length fits within [`ProtoReader::remaining`]
    /// before slicing, so an attacker-supplied length prefix cannot cause
    /// integer overflow, panic, or memory allocation.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`].
    pub fn read_bytes(&mut self) -> Result<&'a [u8], ProtoError> {
        let raw_len = self.read_varint()?;
        let len = usize::try_from(raw_len).map_err(|_| ProtoError::UnexpectedEof)?;
        if len > self.remaining() {
            return Err(ProtoError::UnexpectedEof);
        }
        let end = self.pos + len;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads one length-delimited UTF-8 string slice without allocating.
    ///
    /// # Security invariant
    ///
    /// Validates UTF-8 strictly across the length-checked slice before
    /// returning it to callers.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`], [`ProtoError::VarintOverflow`],
    /// or [`ProtoError::InvalidUtf8`].
    pub fn read_str(&mut self) -> Result<&'a str, ProtoError> {
        let slice = self.read_bytes()?;
        core::str::from_utf8(slice).map_err(|_| ProtoError::InvalidUtf8)
    }

    /// Reads one length-delimited UTF-8 string directly into a
    /// [`Zeroizing<String>`] buffer.
    ///
    /// # Security invariant
    ///
    /// Verifies byte bounds and UTF-8 validity before allocating, then copies
    /// directly into a [`Zeroizing<String>`] container so credential verifiers
    /// clear from memory on drop even if a later field fails validation.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::UnexpectedEof`], [`ProtoError::VarintOverflow`],
    /// or [`ProtoError::InvalidUtf8`].
    pub fn read_zeroizing_string(&mut self) -> Result<Zeroizing<String>, ProtoError> {
        let text = self.read_str()?;
        let mut owned = Zeroizing::new(String::with_capacity(text.len()));
        owned.push_str(text);
        Ok(owned)
    }

    /// Reads one length-delimited embedded submessage as a child
    /// [`ProtoReader`].
    ///
    /// # Security invariant
    ///
    /// Increments the nesting depth counter and refuses submessages deeper
    /// than [`MAX_PROTO_DEPTH`] to prevent stack or recursion exhaustion.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::DepthExceeded`], [`ProtoError::UnexpectedEof`], or
    /// [`ProtoError::VarintOverflow`].
    pub fn read_nested(&mut self) -> Result<ProtoReader<'a>, ProtoError> {
        let next_depth = self.depth.checked_add(1).ok_or(ProtoError::DepthExceeded)?;
        if next_depth > MAX_PROTO_DEPTH {
            return Err(ProtoError::DepthExceeded);
        }
        let slice = self.read_bytes()?;
        Ok(ProtoReader {
            bytes: slice,
            pos: 0,
            depth: next_depth,
            fields: 0,
        })
    }

    /// Reads one length-delimited packed repeated varint sequence.
    ///
    /// # Security invariant
    ///
    /// Bounds the decoded item count by [`MAX_REPEATED_ITEMS`] and never
    /// pre-allocates from an untrusted length prefix.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProtoError::TooManyItems`], [`ProtoError::UnexpectedEof`], or
    /// [`ProtoError::VarintOverflow`].
    pub fn read_packed_varints(&mut self) -> Result<Vec<u64>, ProtoError> {
        let slice = self.read_bytes()?;
        let mut sub = ProtoReader {
            bytes: slice,
            pos: 0,
            depth: self.depth,
            fields: 0,
        };
        let mut items = Vec::new();
        while !sub.is_empty() {
            if items.len() >= MAX_REPEATED_ITEMS {
                return Err(ProtoError::TooManyItems);
            }
            items.push(sub.read_varint()?);
        }
        Ok(items)
    }
}

/// Linear Proto3 binary message encoder backed by a byte vector.
///
/// Implicit-presence helpers (`write_u64`, `write_u32`, `write_i64`,
/// `write_i32`, `write_bool`, `write_string`, and `write_bytes`) omit default
/// Proto3 zero or empty values. Explicit-presence helpers
/// (`write_varint_field`, `write_optional_*`, `write_repeated_string`, and
/// `write_message`) always emit the wire tag when invoked.
///
/// # Security invariant
///
/// Encodes only explicitly provided typed fields into a single contiguous byte
/// buffer with zero `unsafe` code and deterministic canonical wire ordering.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    /// Creates an empty [`ProtoWriter`].
    ///
    /// # Security invariant
    ///
    /// Allocates zero bytes until fields are written.
    #[must_use]
    pub const fn new() -> ProtoWriter {
        ProtoWriter { buf: Vec::new() }
    }

    /// Creates an empty [`ProtoWriter`] with an initial byte capacity.
    ///
    /// # Security invariant
    ///
    /// Intended for internal response sizing; callers must never pass an
    /// untrusted external length.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> ProtoWriter {
        ProtoWriter {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Consumes this writer and returns the encoded Proto3 message bytes.
    ///
    /// # Security invariant
    ///
    /// Transfers ownership of the encoded byte vector without extra copies.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the currently encoded Proto3 bytes as a slice.
    ///
    /// # Security invariant
    ///
    /// Read-only view over the encoded buffer.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the number of encoded bytes written so far.
    ///
    /// # Security invariant
    ///
    /// Read-only inspection of the encoded buffer length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// Reports whether zero bytes have been written so far.
    ///
    /// # Security invariant
    ///
    /// Read-only inspection of the encoded buffer length.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Encodes one base-128 unsigned varint directly into the output buffer.
    ///
    /// # Security invariant
    ///
    /// Terminates in at most 10 iterations for any `u64` value.
    pub fn write_varint(&mut self, mut value: u64) {
        loop {
            if value < 0x80 {
                self.buf.push(value as u8);
                return;
            }
            self.buf.push(((value as u8) & 0x7f) | 0x80);
            value >>= 7;
        }
    }

    /// Encodes one Proto3 field tag `(field_number << 3) | wire_type`.
    ///
    /// # Security invariant
    ///
    /// Encodes valid non-zero field numbers with closed [`WireType`] values.
    pub fn write_tag(&mut self, field_number: u32, wire_type: WireType) {
        debug_assert!(field_number > 0 && field_number <= 0x1fff_ffff);
        let tag = (u64::from(field_number) << 3) | u64::from(wire_type as u8);
        self.write_varint(tag);
    }

    /// Unconditionally encodes a varint field tag and value, including zero.
    ///
    /// Use this method for Proto3 `optional` fields with explicit presence or
    /// repeated elements.
    ///
    /// # Security invariant
    ///
    /// Emits a valid [`WireType::Varint`] tag followed by the canonical
    /// base-128 encoding of `value`.
    pub fn write_varint_field(&mut self, field_number: u32, value: u64) {
        self.write_tag(field_number, WireType::Varint);
        self.write_varint(value);
    }

    /// Encodes an implicit-presence Proto3 `uint64` field, omitting `0`.
    ///
    /// # Security invariant
    ///
    /// Produces canonical Proto3 encoding by skipping the implicit default.
    pub fn write_u64(&mut self, field_number: u32, value: u64) {
        if value != 0 {
            self.write_varint_field(field_number, value);
        }
    }

    /// Encodes an implicit-presence Proto3 `fixed64` field in little-endian
    /// byte order, omitting `0`.
    ///
    /// # Security invariant
    ///
    /// Writes a [`WireType::Fixed64`] tag followed by exactly 8 little-endian
    /// bytes matching the Proto3 `fixed64` wire specification (used by OTLP
    /// nanosecond timestamps).
    pub fn write_fixed64(&mut self, field_number: u32, value: u64) {
        if value != 0 {
            self.write_tag(field_number, WireType::Fixed64);
            self.buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    /// Encodes an implicit-presence Proto3 `uint32` field, omitting `0`.
    ///
    /// # Security invariant
    ///
    /// Produces canonical Proto3 encoding by skipping the implicit default.
    pub fn write_u32(&mut self, field_number: u32, value: u32) {
        if value != 0 {
            self.write_varint_field(field_number, u64::from(value));
        }
    }

    /// Encodes an implicit-presence Proto3 `int64` field, omitting `0`.
    ///
    /// Negative values encode as 10-byte two's-complement varints per Proto3.
    ///
    /// # Security invariant
    ///
    /// Preserves signed 64-bit timestamps and counters without overflow.
    pub fn write_i64(&mut self, field_number: u32, value: i64) {
        if value != 0 {
            self.write_varint_field(field_number, value as u64);
        }
    }

    /// Encodes an implicit-presence Proto3 `int32` or `enum` field, omitting
    /// `0`.
    ///
    /// Negative values sign-extend to 64 bits before varint encoding per
    /// Proto3.
    ///
    /// # Security invariant
    ///
    /// Preserves signed 32-bit integers and enums per the Proto3 wire
    /// specification.
    pub fn write_i32(&mut self, field_number: u32, value: i32) {
        if value != 0 {
            self.write_varint_field(field_number, (value as i64) as u64);
        }
    }

    /// Encodes an implicit-presence Proto3 `bool` field, omitting `false`.
    ///
    /// # Security invariant
    ///
    /// Emits only canonical `1` for `true` and omits `false`.
    pub fn write_bool(&mut self, field_number: u32, value: bool) {
        if value {
            self.write_varint_field(field_number, 1);
        }
    }

    /// Encodes an implicit-presence Proto3 `string` field, omitting empty
    /// strings.
    ///
    /// # Security invariant
    ///
    /// Prefixes UTF-8 bytes with their exact length varint.
    pub fn write_string(&mut self, field_number: u32, value: &str) {
        if !value.is_empty() {
            self.write_bytes_explicit(field_number, value.as_bytes());
        }
    }

    /// Encodes an implicit-presence Proto3 `bytes` field, omitting empty
    /// slices.
    ///
    /// # Security invariant
    ///
    /// Prefixes bytes with their exact length varint.
    pub fn write_bytes(&mut self, field_number: u32, value: &[u8]) {
        if !value.is_empty() {
            self.write_bytes_explicit(field_number, value);
        }
    }

    /// Encodes an explicit-presence Proto3 `optional uint64` field when
    /// `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits the field even when the inner value is `0` so wire presence is
    /// preserved across `protoc` and `grpcurl`.
    pub fn write_optional_u64(&mut self, field_number: u32, value: Option<u64>) {
        if let Some(inner) = value {
            self.write_varint_field(field_number, inner);
        }
    }

    /// Encodes an explicit-presence Proto3 `optional uint32` field when
    /// `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits the field even when the inner value is `0` so wire presence is
    /// preserved.
    pub fn write_optional_u32(&mut self, field_number: u32, value: Option<u32>) {
        if let Some(inner) = value {
            self.write_varint_field(field_number, u64::from(inner));
        }
    }

    /// Encodes an explicit-presence Proto3 `optional int64` field when `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits the field even when the inner value is `0` (Unix epoch zero) so
    /// wire presence is preserved.
    pub fn write_optional_i64(&mut self, field_number: u32, value: Option<i64>) {
        if let Some(inner) = value {
            self.write_varint_field(field_number, inner as u64);
        }
    }

    /// Encodes an explicit-presence Proto3 `optional int32` field when `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits the field even when the inner value is `0` so wire presence is
    /// preserved.
    pub fn write_optional_i32(&mut self, field_number: u32, value: Option<i32>) {
        if let Some(inner) = value {
            self.write_varint_field(field_number, (inner as i64) as u64);
        }
    }

    /// Encodes an explicit-presence Proto3 `optional bool` field when `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits `0` for `Some(false)` and `1` for `Some(true)` so wire presence
    /// is preserved.
    pub fn write_optional_bool(&mut self, field_number: u32, value: Option<bool>) {
        if let Some(inner) = value {
            self.write_varint_field(field_number, u64::from(inner));
        }
    }

    /// Encodes an explicit-presence Proto3 `optional string` field when
    /// `Some`.
    ///
    /// # Security invariant
    ///
    /// Emits the tag and zero length prefix when `Some("")` so wire presence
    /// is preserved.
    pub fn write_optional_string(&mut self, field_number: u32, value: Option<&str>) {
        if let Some(inner) = value {
            self.write_bytes_explicit(field_number, inner.as_bytes());
        }
    }

    /// Encodes one element of a `repeated string` field, preserving empty
    /// elements if present.
    ///
    /// # Security invariant
    ///
    /// Prefixes element bytes with their exact length varint.
    pub fn write_repeated_string(&mut self, field_number: u32, value: &str) {
        self.write_bytes_explicit(field_number, value.as_bytes());
    }

    /// Encodes one embedded Proto3 submessage field with explicit presence.
    ///
    /// Always emits the tag and length prefix even when `encode` writes zero
    /// bytes, preserving Proto3 submessage presence and repeated element
    /// cardinality.
    ///
    /// # Security invariant
    ///
    /// Computes the exact byte length of the nested buffer before writing the
    /// length-delimited prefix so outer framing can never disagree with nested
    /// payload bytes.
    pub fn write_message<F>(&mut self, field_number: u32, encode: F)
    where
        F: FnOnce(&mut ProtoWriter),
    {
        let mut nested = ProtoWriter::new();
        encode(&mut nested);
        self.write_bytes_explicit(field_number, nested.as_slice());
    }

    fn write_bytes_explicit(&mut self, field_number: u32, bytes: &[u8]) {
        self.write_tag(field_number, WireType::LengthDelimited);
        let len = u64::try_from(bytes.len()).expect("slice length fits in u64");
        self.write_varint(len);
        self.buf.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_covers_edge_values_and_negative_i64() {
        let u64_cases = [
            0_u64,
            1,
            127,
            128,
            16_383,
            16_384,
            u32::MAX as u64,
            u64::MAX,
        ];
        for expected in u64_cases {
            let mut writer = ProtoWriter::new();
            writer.write_varint(expected);
            let mut reader = ProtoReader::new(writer.as_slice()).expect("within size cap");
            assert_eq!(reader.read_varint(), Ok(expected));
            assert!(reader.is_empty());
        }

        // Negative i64 encodes as a 10-byte two's-complement varint.
        let mut neg_writer = ProtoWriter::new();
        neg_writer.write_varint((-1_i64) as u64);
        assert_eq!(
            neg_writer.as_slice(),
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
        let mut neg_reader = ProtoReader::new(neg_writer.as_slice()).expect("within size cap");
        assert_eq!(neg_reader.read_i64(), Ok(-1_i64));
        assert!(neg_reader.is_empty());

        let i64_cases = [
            i64::MIN,
            -1_000_000_000_000,
            -1,
            0,
            1,
            1_700_000_000_000,
            i64::MAX,
        ];
        for expected in i64_cases {
            let mut writer = ProtoWriter::new();
            writer.write_varint_field(4, expected as u64);
            let mut reader = ProtoReader::new(writer.as_slice()).expect("within size cap");
            assert_eq!(reader.next_tag(), Ok(Some((4, WireType::Varint))));
            assert_eq!(reader.read_i64(), Ok(expected));
            assert_eq!(reader.next_tag(), Ok(None));
        }

        // Negative i32 sign-extends to 10-byte varint and decodes cleanly.
        let mut i32_writer = ProtoWriter::new();
        i32_writer.write_i32(2, -42);
        let mut i32_reader = ProtoReader::new(i32_writer.as_slice()).expect("within size cap");
        assert_eq!(i32_reader.next_tag(), Ok(Some((2, WireType::Varint))));
        assert_eq!(i32_reader.read_i32(), Ok(-42));
    }

    #[test]
    fn writer_skips_implicit_defaults_and_preserves_explicit_optionals() {
        let mut implicit = ProtoWriter::new();
        implicit.write_u64(1, 0);
        implicit.write_u32(2, 0);
        implicit.write_i64(3, 0);
        implicit.write_i32(4, 0);
        implicit.write_bool(5, false);
        implicit.write_string(6, "");
        implicit.write_bytes(7, b"");
        assert!(implicit.is_empty());

        let mut explicit = ProtoWriter::new();
        explicit.write_optional_u64(1, Some(0));
        explicit.write_optional_i64(2, Some(0));
        explicit.write_optional_bool(3, Some(false));
        explicit.write_optional_string(4, Some(""));
        explicit.write_message(5, |_| {});

        let mut reader = ProtoReader::new(explicit.as_slice()).expect("valid message");
        assert_eq!(reader.next_tag(), Ok(Some((1, WireType::Varint))));
        assert_eq!(reader.read_u64(), Ok(0));
        assert_eq!(reader.next_tag(), Ok(Some((2, WireType::Varint))));
        assert_eq!(reader.read_i64(), Ok(0));
        assert_eq!(reader.next_tag(), Ok(Some((3, WireType::Varint))));
        assert_eq!(reader.read_bool(), Ok(false));
        assert_eq!(reader.next_tag(), Ok(Some((4, WireType::LengthDelimited))));
        assert_eq!(reader.read_str(), Ok(""));
        assert_eq!(reader.next_tag(), Ok(Some((5, WireType::LengthDelimited))));
        let mut empty_nested = reader.read_nested().expect("empty nested message");
        assert_eq!(empty_nested.next_tag(), Ok(None));
        assert_eq!(reader.next_tag(), Ok(None));
    }

    #[test]
    fn reader_decodes_nested_messages_packed_varints_and_zeroizing_strings() {
        let mut writer = ProtoWriter::new();
        writer.write_string(1, "$argon2id$v=19$secret");
        writer.write_message(2, |nested| {
            nested.write_string(1, "child");
            nested.write_u32(2, 7);
        });
        // Packed varints on field 3: [1, 2, 3].
        writer.write_bytes(3, &[1, 2, 3]);

        let mut reader = ProtoReader::new(writer.as_slice()).expect("valid message");
        assert_eq!(reader.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
        let secret: Zeroizing<String> = reader
            .read_zeroizing_string()
            .expect("zeroizing string decodes");
        assert_eq!(secret.as_str(), "$argon2id$v=19$secret");

        assert_eq!(reader.next_tag(), Ok(Some((2, WireType::LengthDelimited))));
        let mut child = reader.read_nested().expect("nested decodes");
        assert_eq!(child.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
        assert_eq!(child.read_str(), Ok("child"));
        assert_eq!(child.next_tag(), Ok(Some((2, WireType::Varint))));
        assert_eq!(child.read_u32(), Ok(7));
        assert_eq!(child.next_tag(), Ok(None));

        assert_eq!(reader.next_tag(), Ok(Some((3, WireType::LengthDelimited))));
        assert_eq!(reader.read_packed_varints(), Ok(vec![1, 2, 3]));
        assert_eq!(reader.next_tag(), Ok(None));
    }

    #[test]
    fn rejects_oversized_overflowing_truncated_and_invalid_wire_inputs() {
        // Oversized input.
        let oversized = vec![0_u8; MAX_PROTO_BYTES + 1];
        assert_eq!(
            ProtoReader::new(&oversized).unwrap_err(),
            ProtoError::TooLarge
        );

        // Byte-10 varint overflow (> 0x01).
        let byte10_overflow = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        let mut r = ProtoReader::new(&byte10_overflow).unwrap();
        assert_eq!(r.read_varint(), Err(ProtoError::VarintOverflow));

        // 11-byte varint overflow.
        let eleven_bytes = [
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ];
        let mut r = ProtoReader::new(&eleven_bytes).unwrap();
        assert_eq!(r.read_varint(), Err(ProtoError::VarintOverflow));

        // Truncated varint.
        let mut r = ProtoReader::new(&[0x80]).unwrap();
        assert_eq!(r.read_varint(), Err(ProtoError::UnexpectedEof));

        // Field number zero.
        let mut r = ProtoReader::new(&[0x00]).unwrap();
        assert_eq!(r.next_tag(), Err(ProtoError::InvalidTag));

        // Tag overflowing u32 (field_number > 2^29 - 1).
        let mut huge_tag = ProtoWriter::new();
        huge_tag.write_varint(u64::from(u32::MAX) + 1);
        let mut r = ProtoReader::new(huge_tag.as_slice()).unwrap();
        assert_eq!(r.next_tag(), Err(ProtoError::InvalidTag));

        // Deprecated group wire types 3 and 4, and unsupported wire types 6 and 7.
        for bad_wire in [3_u8, 4, 6, 7] {
            let tag = [(1_u8 << 3) | bad_wire];
            let mut r = ProtoReader::new(&tag).unwrap();
            assert_eq!(r.next_tag(), Err(ProtoError::InvalidWireType));
        }

        // Invalid bool value (2).
        let mut r = ProtoReader::new(&[0x02]).unwrap();
        assert_eq!(r.read_bool(), Err(ProtoError::InvalidBool));

        // Attacker-supplied huge length prefix does not allocate or panic.
        let mut bad_len = ProtoWriter::new();
        bad_len.write_varint(u64::MAX);
        let mut r = ProtoReader::new(bad_len.as_slice()).unwrap();
        assert_eq!(r.read_bytes(), Err(ProtoError::UnexpectedEof));

        // Invalid UTF-8.
        let bad_utf8 = [0x02, 0xff, 0xfe];
        let mut r = ProtoReader::new(&bad_utf8).unwrap();
        assert_eq!(r.read_str(), Err(ProtoError::InvalidUtf8));
        let mut r = ProtoReader::new(&bad_utf8).unwrap();
        assert_eq!(r.read_zeroizing_string(), Err(ProtoError::InvalidUtf8));
    }

    #[test]
    fn rejects_excessive_depth_field_count_and_repeated_items() {
        // Build nested messages deeper than MAX_PROTO_DEPTH.
        let mut nested = Vec::new();
        for _ in 0..=MAX_PROTO_DEPTH {
            let mut outer = ProtoWriter::new();
            outer.write_tag(1, WireType::LengthDelimited);
            outer.write_varint(nested.len() as u64);
            outer.buf.extend_from_slice(&nested);
            nested = outer.into_bytes();
        }
        let mut cursor = ProtoReader::new(&nested).expect("within byte cap");
        for _ in 0..MAX_PROTO_DEPTH {
            assert_eq!(cursor.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
            cursor = cursor.read_nested().expect("within depth cap");
        }
        assert_eq!(cursor.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
        assert_eq!(cursor.read_nested().unwrap_err(), ProtoError::DepthExceeded);

        // Exceed MAX_PROTO_FIELDS.
        let mut many_fields = ProtoWriter::new();
        for _ in 0..=MAX_PROTO_FIELDS {
            many_fields.write_varint_field(1, 1);
        }
        let mut reader = ProtoReader::new(many_fields.as_slice()).expect("within byte cap");
        for _ in 0..MAX_PROTO_FIELDS {
            assert_eq!(reader.next_tag(), Ok(Some((1, WireType::Varint))));
            assert_eq!(reader.read_u64(), Ok(1));
        }
        assert_eq!(reader.next_tag(), Err(ProtoError::TooManyFields));

        // Exceed MAX_REPEATED_ITEMS in packed varints.
        let packed = vec![1_u8; MAX_REPEATED_ITEMS + 1];
        let mut w = ProtoWriter::new();
        w.write_bytes(1, &packed);
        let mut reader = ProtoReader::new(w.as_slice()).expect("within byte cap");
        assert_eq!(reader.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
        assert_eq!(reader.read_packed_varints(), Err(ProtoError::TooManyItems));
    }
}
