//! Strict CBOR (RFC 8949) codec for the `transaction_metadatum` subset.
//!
//! **Decoding** accepts exactly the shapes the Conway CDDL allows for `metadatum` (see
//! [`crate::metadatum`]):
//!
//! * major types 0/1 (integers in `[-2^64, 2^64 - 1]`), with any head length (non-shortest
//!   arguments are accepted, as the ledger's decoder accepts them; re-encoding normalises them);
//! * byte and text strings, definite or indefinite length (RFC 8949 §3.2.3: chunks must be
//!   definite-length strings of the same major type, and each text chunk must be valid UTF-8);
//!   the total length must not exceed 64 bytes;
//! * arrays and maps, definite or indefinite length.
//!
//! Everything else is rejected with a [`CborError`] carrying the byte offset: tags (including
//! the bignum tags 2 and 3, which are not CDDL `int`), floats and simple values, the reserved
//! additional-information values 28–30, indefinite-length integers, a "break" outside an
//! indefinite container, truncated input, invalid UTF-8, and trailing bytes after the item.
//! No input makes the decoder panic, in any build profile. Nesting deeper than [`MAX_DEPTH`] is
//! rejected to bound recursion on hostile input; [`skip_prefix`] steps over an item of any
//! depth without building it.
//!
//! **Encoding** is deterministic per RFC 8949 §4.2.1 ("core deterministic encoding"):
//! shortest-form arguments, definite lengths only, and map entries sorted by the bytewise
//! lexicographic order of their keys' deterministic encodings. For the non-negative integer
//! keys CIP-179 uses this is ascending numeric order, as CIP-179 "Deterministic maps" requires.
//! [`encode_in_order`] is the same encoding without the sorting.

use std::fmt;

use crate::metadatum::{MetaInt, MetadataError, Metadatum, MAX_BOUNDED_LEN};

/// Maximum nesting depth of arrays and maps accepted by [`decode`].
///
/// Well-formed CIP-179 records nest about ten levels deep, but a custom answer
/// (`transaction_metadatum`), the value under an unrecognized key (which decoders ignore) and
/// other metadata labels can nest deeper. The ledger CDDL has no depth bound (only the maximum
/// transaction size limits it), so this is a resource limit of this implementation, not a
/// protocol rule. Other labels are stepped over without a limit
/// ([`crate::metadatum::metadata_label_cbor`]), and a label-17 value beyond the limit is kept
/// raw and reported by the tally rather than failing it
/// ([`crate::chain::ChainTx::set_metadata_17_cbor`]).
pub const MAX_DEPTH: usize = 512;

/// A decoding failure at byte `offset` of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CborError {
    /// Offset of the offending byte.
    pub offset: usize,
    /// What went wrong.
    pub kind: CborErrorKind,
}

/// Kinds of [`CborError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborErrorKind {
    /// Input ended inside an item.
    UnexpectedEof,
    /// Additional information 28, 29 or 30 (reserved).
    ReservedAdditionalInfo(u8),
    /// Indefinite length (additional information 31) on a major type that does not allow it.
    IndefiniteNotAllowed(u8),
    /// A "break" (0xff) outside an indefinite-length container.
    UnexpectedBreak,
    /// A tag (major type 6). Metadata has no tags; bignums (tags 2/3) are not CDDL `int`.
    TagNotAllowed(u64),
    /// A float or simple value (major type 7).
    SimpleOrFloatNotAllowed(u8),
    /// A chunk of an indefinite-length string that is not a definite string of the same type.
    InvalidChunk,
    /// Text that is not valid UTF-8.
    InvalidUtf8,
    /// A byte or text string longer than 64 bytes: the declared total length (for an
    /// indefinite-length string, the chunks so far plus the offending chunk), saturating at
    /// `u64::MAX`.
    StringTooLong(u64),
    /// Bytes left over after the top-level item.
    TrailingBytes(usize),
    /// Nesting deeper than [`MAX_DEPTH`].
    DepthExceeded,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match &self.kind {
            CborErrorKind::UnexpectedEof => "unexpected end of input".to_string(),
            CborErrorKind::ReservedAdditionalInfo(ai) => {
                format!("reserved additional information {ai}")
            }
            CborErrorKind::IndefiniteNotAllowed(m) => {
                format!("indefinite length not allowed for major type {m}")
            }
            CborErrorKind::UnexpectedBreak => "break outside an indefinite-length item".to_string(),
            CborErrorKind::TagNotAllowed(t) => {
                format!("tag {t} is not allowed in metadata (bignums are not CDDL int)")
            }
            CborErrorKind::SimpleOrFloatNotAllowed(ai) => {
                format!("float/simple value (major type 7, additional information {ai}) is not metadata")
            }
            CborErrorKind::InvalidChunk => {
                "indefinite-length string chunk of the wrong type".to_string()
            }
            CborErrorKind::InvalidUtf8 => "text is not valid UTF-8".to_string(),
            CborErrorKind::StringTooLong(n) => {
                format!("string of {n} bytes exceeds the {MAX_BOUNDED_LEN}-byte metadata limit")
            }
            CborErrorKind::TrailingBytes(n) => format!("{n} trailing byte(s) after the item"),
            CborErrorKind::DepthExceeded => format!(
                "nesting deeper than {MAX_DEPTH} (a resource limit of this implementation, not a metadata rule)"
            ),
        };
        write!(f, "CBOR error at byte {}: {}", self.offset, what)
    }
}

impl std::error::Error for CborError {}

/// Decodes exactly one metadatum; trailing bytes are an error.
pub fn decode(bytes: &[u8]) -> Result<Metadatum, CborError> {
    let (m, used) = decode_prefix(bytes)?;
    if used != bytes.len() {
        return Err(CborError {
            offset: used,
            kind: CborErrorKind::TrailingBytes(bytes.len() - used),
        });
    }
    Ok(m)
}

/// Decodes one metadatum from the front of `bytes`, returning it and the number of bytes used.
pub fn decode_prefix(bytes: &[u8]) -> Result<(Metadatum, usize), CborError> {
    let mut d = Decoder { buf: bytes, pos: 0 };
    let m = d.item(0)?;
    Ok((m, d.pos))
}

/// Steps over one metadatum at the front of `bytes` without building it and returns its length
/// in bytes.
///
/// It accepts exactly what [`decode_prefix`] accepts except that nesting depth is unlimited: the
/// walk is iterative, with one small heap frame per open container and no recursion, so any
/// input is safe. Used to step over metadata labels that are not needed
/// ([`crate::metadatum::metadata_label_cbor`]).
pub fn skip_prefix(bytes: &[u8]) -> Result<usize, CborError> {
    let mut d = Decoder { buf: bytes, pos: 0 };
    d.skip()?;
    Ok(d.pos)
}

/// Deterministic encoding (RFC 8949 §4.2.1). Total: every [`Metadatum`] has an encoding; the
/// ledger limits (64-byte strings, unique keys) are checked separately by
/// [`Metadatum::check_limits`]. Entries of a map with duplicate keys keep their relative order.
pub fn encode(m: &Metadatum) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(m, true, &mut out);
    out
}

/// Like [`encode`] (shortest-form heads, definite lengths) but with every map's entries in their
/// stored order, unsorted. A decoded [`Metadatum`] keeps wire order, so
/// `decode(&encode_in_order(m)) == m` for every `m` within the ledger limits and [`MAX_DEPTH`];
/// [`encode`] guarantees that only for maps already in canonical order. The JSON form of
/// [`crate::chain::ChainTx`] uses it.
pub fn encode_in_order(m: &Metadatum) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(m, false, &mut out);
    out
}

/// Locates the value under `label` in a transaction metadata map `{* uint => metadatum}` and
/// returns its CBOR bytes, without decoding any value: every value is stepped over by the
/// iterative walk of [`skip_prefix`]. Labels are decoded (they must be unique unsigned
/// integers), and the whole map must be well-formed metadata with no trailing bytes.
pub(crate) fn metadata_label_slice(
    bytes: &[u8],
    label: u64,
) -> Result<Option<&[u8]>, MetadataError> {
    let Some(&first) = bytes.first() else {
        return Err(CborError {
            offset: 0,
            kind: CborErrorKind::UnexpectedEof,
        }
        .into());
    };
    if first >> 5 != 5 {
        // Not a map. The full decoder reports exactly what `decode_metadata` reports for it; a
        // non-map never decodes as metadata, so this is always an error.
        return crate::metadatum::decode_metadata(bytes).map(|_| None);
    }
    let mut d = Decoder { buf: bytes, pos: 1 };
    let count = d.arg(first & 0x1f, 0)?;
    let mut labels: Vec<u64> = Vec::new();
    let mut found = None;
    let mut read: u64 = 0;
    loop {
        match count {
            Arg::Val(n) if read == n => break,
            Arg::Indefinite if d.peek_break() => {
                d.pos += 1;
                break;
            }
            _ => {}
        }
        let key = d.item(1)?;
        let l = key.as_u64().ok_or_else(|| {
            MetadataError::NotAMetadataMap(format!("label is {}, not a uint", key.kind_name()))
        })?;
        if labels.contains(&l) {
            return Err(MetadataError::NotAMetadataMap(format!(
                "duplicate label {l}"
            )));
        }
        labels.push(l);
        let start = d.pos;
        d.skip()?;
        if l == label {
            found = Some(&bytes[start..d.pos]);
        }
        read += 1;
    }
    if d.pos != bytes.len() {
        return Err(CborError {
            offset: d.pos,
            kind: CborErrorKind::TrailingBytes(bytes.len() - d.pos),
        }
        .into());
    }
    Ok(found)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

/// The argument of a head: a value, or "indefinite" (additional information 31).
enum Arg {
    Val(u64),
    Indefinite,
}

/// An open container of the iterative walk [`Decoder::skip`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    /// Items still expected in a definite-length array or map (a map entry counts as two).
    Definite(u128),
    /// An indefinite-length array.
    IndefiniteList,
    /// An indefinite-length map; `odd` right after a key, before its value.
    IndefiniteMap { odd: bool },
}

impl<'a> Decoder<'a> {
    fn err<T>(&self, offset: usize, kind: CborErrorKind) -> Result<T, CborError> {
        Err(CborError { offset, kind })
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        match self.buf.get(self.pos) {
            Some(b) => {
                self.pos += 1;
                Ok(*b)
            }
            None => self.err(self.pos, CborErrorKind::UnexpectedEof),
        }
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], CborError> {
        let remaining = (self.buf.len() - self.pos) as u64;
        if n > remaining {
            return self.err(self.buf.len(), CborErrorKind::UnexpectedEof);
        }
        let start = self.pos;
        self.pos += n as usize;
        Ok(&self.buf[start..self.pos])
    }

    fn arg(&mut self, ai: u8, head_offset: usize) -> Result<Arg, CborError> {
        let v = match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            28..=30 => return self.err(head_offset, CborErrorKind::ReservedAdditionalInfo(ai)),
            _ => return Ok(Arg::Indefinite),
        };
        Ok(Arg::Val(v))
    }

    fn peek_break(&self) -> bool {
        self.buf.get(self.pos) == Some(&0xff)
    }

    /// Upper bound on how many more items the input can hold (each item is at least 1 byte).
    fn capacity_hint(&self, n: u64, bytes_per_item: usize) -> usize {
        let remaining = (self.buf.len() - self.pos) / bytes_per_item;
        (n as usize).min(remaining)
    }

    fn item(&mut self, depth: usize) -> Result<Metadatum, CborError> {
        let head = self.pos;
        let ib = self.byte()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        match major {
            0 => match self.arg(ai, head)? {
                Arg::Val(v) => Ok(Metadatum::Int(MetaInt::from(v))),
                Arg::Indefinite => self.err(head, CborErrorKind::IndefiniteNotAllowed(0)),
            },
            1 => match self.arg(ai, head)? {
                Arg::Val(v) => {
                    let n = MetaInt::new(-1 - v as i128).expect("-1 - u64 lies in [-2^64, -1]");
                    Ok(Metadatum::Int(n))
                }
                Arg::Indefinite => self.err(head, CborErrorKind::IndefiniteNotAllowed(1)),
            },
            2 => {
                let b = self.string_body(major, ai, head)?;
                Ok(Metadatum::Bytes(b))
            }
            3 => {
                let b = self.string_body(major, ai, head)?;
                // Each chunk was validated as UTF-8 already; the concatenation is then valid too.
                Ok(Metadatum::Text(
                    String::from_utf8(b).expect("validated chunk by chunk"),
                ))
            }
            4 => {
                if depth >= MAX_DEPTH {
                    return self.err(head, CborErrorKind::DepthExceeded);
                }
                match self.arg(ai, head)? {
                    Arg::Val(n) => {
                        let mut xs = Vec::with_capacity(self.capacity_hint(n, 1));
                        for _ in 0..n {
                            xs.push(self.item(depth + 1)?);
                        }
                        Ok(Metadatum::List(xs))
                    }
                    Arg::Indefinite => {
                        let mut xs = Vec::new();
                        loop {
                            if self.peek_break() {
                                self.pos += 1;
                                break;
                            }
                            xs.push(self.item(depth + 1)?);
                        }
                        Ok(Metadatum::List(xs))
                    }
                }
            }
            5 => {
                if depth >= MAX_DEPTH {
                    return self.err(head, CborErrorKind::DepthExceeded);
                }
                match self.arg(ai, head)? {
                    Arg::Val(n) => {
                        let mut entries = Vec::with_capacity(self.capacity_hint(n, 2));
                        for _ in 0..n {
                            let k = self.item(depth + 1)?;
                            let v = self.item(depth + 1)?;
                            entries.push((k, v));
                        }
                        Ok(Metadatum::Map(entries))
                    }
                    Arg::Indefinite => {
                        let mut entries = Vec::new();
                        loop {
                            if self.peek_break() {
                                self.pos += 1;
                                break;
                            }
                            let k = self.item(depth + 1)?;
                            let v = self.item(depth + 1)?;
                            entries.push((k, v));
                        }
                        Ok(Metadatum::Map(entries))
                    }
                }
            }
            6 => {
                let tag = match self.arg(ai, head)? {
                    Arg::Val(t) => t,
                    Arg::Indefinite => {
                        return self.err(head, CborErrorKind::IndefiniteNotAllowed(6))
                    }
                };
                self.err(head, CborErrorKind::TagNotAllowed(tag))
            }
            _ => {
                if ai == 31 {
                    self.err(head, CborErrorKind::UnexpectedBreak)
                } else {
                    self.err(head, CborErrorKind::SimpleOrFloatNotAllowed(ai))
                }
            }
        }
    }

    /// Body of a byte (major 2) or text (major 3) string whose initial byte was just read.
    fn string_body(&mut self, major: u8, ai: u8, head: usize) -> Result<Vec<u8>, CborError> {
        match self.arg(ai, head)? {
            Arg::Val(n) => {
                if n > MAX_BOUNDED_LEN as u64 {
                    return self.err(head, CborErrorKind::StringTooLong(n));
                }
                let chunk = self.take(n)?;
                if major == 3 && std::str::from_utf8(chunk).is_err() {
                    return self.err(head, CborErrorKind::InvalidUtf8);
                }
                Ok(chunk.to_vec())
            }
            Arg::Indefinite => {
                let mut out = Vec::new();
                loop {
                    if self.peek_break() {
                        self.pos += 1;
                        return Ok(out);
                    }
                    let chunk_head = self.pos;
                    let cb = self.byte()?;
                    if cb >> 5 != major || cb & 0x1f == 31 {
                        return self.err(chunk_head, CborErrorKind::InvalidChunk);
                    }
                    let n = match self.arg(cb & 0x1f, chunk_head)? {
                        Arg::Val(n) => n,
                        Arg::Indefinite => unreachable!("excluded above"),
                    };
                    // `out.len() <= MAX_BOUNDED_LEN` holds here (checked before every extend),
                    // so this subtraction cannot underflow and the comparison needs no
                    // addition: `out.len() + n` can exceed u64 for a hostile `n`.
                    let room = (MAX_BOUNDED_LEN - out.len()) as u64;
                    if n > room {
                        let total = (out.len() as u64).saturating_add(n);
                        return self.err(head, CborErrorKind::StringTooLong(total));
                    }
                    let chunk = self.take(n)?;
                    if major == 3 && std::str::from_utf8(chunk).is_err() {
                        return self.err(chunk_head, CborErrorKind::InvalidUtf8);
                    }
                    out.extend_from_slice(chunk);
                }
            }
        }
    }

    /// Iterative counterpart of [`Decoder::item`] that builds nothing and has no depth limit:
    /// the same grammar, the same errors at the same offsets (other than
    /// [`CborErrorKind::DepthExceeded`], which it never reports). Strings are still read and
    /// checked (UTF-8, 64-byte limit); each is at most 64 bytes, so memory stays O(depth).
    fn skip(&mut self) -> Result<(), CborError> {
        let mut open: Vec<Frame> = Vec::new();
        loop {
            // An indefinite-length container ends at a "break".
            let top = open.last().copied();
            if matches!(
                top,
                Some(Frame::IndefiniteList | Frame::IndefiniteMap { .. })
            ) && self.peek_break()
            {
                if top == Some(Frame::IndefiniteMap { odd: true }) {
                    // A key without a value: `item` reads this break as the value and fails.
                    return self.err(self.pos, CborErrorKind::UnexpectedBreak);
                }
                self.pos += 1;
                open.pop();
                if Self::item_done(&mut open) {
                    return Ok(());
                }
                continue;
            }
            let head = self.pos;
            let ib = self.byte()?;
            let (major, ai) = (ib >> 5, ib & 0x1f);
            let opened = match major {
                0 | 1 => match self.arg(ai, head)? {
                    Arg::Val(_) => None,
                    Arg::Indefinite => {
                        return self.err(head, CborErrorKind::IndefiniteNotAllowed(major))
                    }
                },
                2 | 3 => {
                    self.string_body(major, ai, head)?;
                    None
                }
                4 | 5 => match self.arg(ai, head)? {
                    Arg::Val(0) => None,
                    // A map of n entries holds 2n items; u128 cannot overflow.
                    Arg::Val(n) if major == 4 => Some(Frame::Definite(n as u128)),
                    Arg::Val(n) => Some(Frame::Definite(2 * n as u128)),
                    Arg::Indefinite if major == 4 => Some(Frame::IndefiniteList),
                    Arg::Indefinite => Some(Frame::IndefiniteMap { odd: false }),
                },
                6 => {
                    let tag = match self.arg(ai, head)? {
                        Arg::Val(t) => t,
                        Arg::Indefinite => {
                            return self.err(head, CborErrorKind::IndefiniteNotAllowed(6))
                        }
                    };
                    return self.err(head, CborErrorKind::TagNotAllowed(tag));
                }
                _ => {
                    return if ai == 31 {
                        self.err(head, CborErrorKind::UnexpectedBreak)
                    } else {
                        self.err(head, CborErrorKind::SimpleOrFloatNotAllowed(ai))
                    };
                }
            };
            match opened {
                Some(frame) => open.push(frame),
                None => {
                    if Self::item_done(&mut open) {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Records that an item ended inside the innermost open container, closing every
    /// definite-length container this completes. Returns `true` once the top-level item is
    /// complete.
    fn item_done(open: &mut Vec<Frame>) -> bool {
        loop {
            match open.last_mut() {
                None => return true,
                Some(Frame::Definite(left)) => {
                    *left -= 1;
                    if *left > 0 {
                        return false;
                    }
                    open.pop();
                }
                Some(Frame::IndefiniteList) => return false,
                Some(Frame::IndefiniteMap { odd }) => {
                    *odd = !*odd;
                    return false;
                }
            }
        }
    }
}

/// Writes a head with the shortest argument encoding (RFC 8949 §4.2.1 "preferred serialization").
fn head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    if v < 24 {
        out.push(m | v as u8);
    } else if v <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(v as u8);
    } else if v <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Shortest-form, definite-length encoding; `sort` orders map entries canonically.
fn encode_into(m: &Metadatum, sort: bool, out: &mut Vec<u8>) {
    match m {
        Metadatum::Int(i) => {
            let v = i.get();
            if v >= 0 {
                head(out, 0, v as u64);
            } else {
                head(out, 1, (-1 - v) as u64);
            }
        }
        Metadatum::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Metadatum::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Metadatum::List(xs) => {
            head(out, 4, xs.len() as u64);
            for x in xs {
                encode_into(x, sort, out);
            }
        }
        Metadatum::Map(entries) => {
            head(out, 5, entries.len() as u64);
            if !sort {
                for (k, v) in entries {
                    encode_into(k, false, out);
                    encode_into(v, false, out);
                }
                return;
            }
            let mut keyed: Vec<(Vec<u8>, &Metadatum)> =
                entries.iter().map(|(k, v)| (encode(k), v)).collect();
            // Stable sort: entries with equal keys (invalid metadata) keep their order.
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, v) in keyed {
                out.extend_from_slice(&k);
                encode_into(v, true, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: &str) -> Result<Metadatum, CborError> {
        decode(&hex::decode(h).unwrap())
    }

    fn uint(v: u64) -> Metadatum {
        Metadatum::uint(v)
    }

    fn int(v: i128) -> Metadatum {
        Metadatum::Int(MetaInt::new(v).unwrap())
    }

    /// Integer vectors from RFC 8949 Appendix A: decode, and re-encode to the same bytes.
    #[test]
    fn rfc8949_appendix_a_integers() {
        let cases: &[(i128, &str)] = &[
            (0, "00"),
            (1, "01"),
            (10, "0a"),
            (23, "17"),
            (24, "1818"),
            (25, "1819"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
            (18_446_744_073_709_551_615, "1bffffffffffffffff"),
            (-18_446_744_073_709_551_616, "3bffffffffffffffff"),
            (-1, "20"),
            (-10, "29"),
            (-100, "3863"),
            (-1000, "3903e7"),
        ];
        for (v, h) in cases {
            assert_eq!(d(h).unwrap(), int(*v), "decode {h}");
            assert_eq!(hex::encode(encode(&int(*v))), *h, "encode {v}");
        }
    }

    /// String, array and map vectors from RFC 8949 Appendix A (definite length).
    #[test]
    fn rfc8949_appendix_a_containers() {
        let cases: Vec<(Metadatum, &str)> = vec![
            (Metadatum::bytes(vec![]), "40"),
            (Metadatum::bytes(vec![1, 2, 3, 4]), "4401020304"),
            (Metadatum::text(""), "60"),
            (Metadatum::text("a"), "6161"),
            (Metadatum::text("IETF"), "6449455446"),
            (Metadatum::text("\"\\"), "62225c"),
            (Metadatum::text("\u{00fc}"), "62c3bc"),
            (Metadatum::text("\u{6c34}"), "63e6b0b4"),
            (Metadatum::List(vec![]), "80"),
            (Metadatum::List(vec![uint(1), uint(2), uint(3)]), "83010203"),
            (
                Metadatum::List(vec![
                    uint(1),
                    Metadatum::List(vec![uint(2), uint(3)]),
                    Metadatum::List(vec![uint(4), uint(5)]),
                ]),
                "8301820203820405",
            ),
            (Metadatum::Map(vec![]), "a0"),
            (
                Metadatum::Map(vec![(uint(1), uint(2)), (uint(3), uint(4))]),
                "a201020304",
            ),
            (
                Metadatum::Map(vec![
                    (Metadatum::text("a"), uint(1)),
                    (
                        Metadatum::text("b"),
                        Metadatum::List(vec![uint(2), uint(3)]),
                    ),
                ]),
                "a26161016162820203",
            ),
            (
                Metadatum::List(vec![
                    Metadatum::text("a"),
                    Metadatum::Map(vec![(Metadatum::text("b"), Metadatum::text("c"))]),
                ]),
                "826161a161626163",
            ),
        ];
        for (m, h) in cases {
            assert_eq!(d(h).unwrap(), m, "decode {h}");
            assert_eq!(hex::encode(encode(&m)), h, "encode {m:?}");
        }
    }

    /// Indefinite-length vectors from RFC 8949 Appendix A decode to the same values as their
    /// definite counterparts and re-encode in definite form.
    #[test]
    fn rfc8949_appendix_a_indefinite() {
        assert_eq!(
            d("5f42010243030405ff").unwrap(),
            Metadatum::bytes(vec![1, 2, 3, 4, 5])
        );
        assert_eq!(
            d("7f657374726561646d696e67ff").unwrap(),
            Metadatum::text("streaming")
        );
        assert_eq!(d("9fff").unwrap(), Metadatum::List(vec![]));
        let nested = d("9f018202039f0405ffff").unwrap();
        assert_eq!(hex::encode(encode(&nested)), "8301820203820405");
        let m = d("bf61610161629f0203ffff").unwrap();
        assert_eq!(hex::encode(encode(&m)), "a26161016162820203");
        // Mixed: definite outer, indefinite inner (also from Appendix A).
        let mixed = d("83019f0203ff820405").unwrap();
        assert_eq!(hex::encode(encode(&mixed)), "8301820203820405");
    }

    #[test]
    fn non_shortest_heads_are_accepted_and_normalised() {
        assert_eq!(d("1800").unwrap(), uint(0));
        assert_eq!(d("1b0000000000000001").unwrap(), uint(1));
        assert_eq!(d("5900020102").unwrap(), Metadatum::bytes(vec![1, 2]));
        assert_eq!(hex::encode(encode(&d("1900ff").unwrap())), "18ff");
    }

    #[test]
    fn rejects_non_metadata() {
        use CborErrorKind::*;
        let kind = |h: &str| d(h).unwrap_err().kind;
        assert_eq!(kind("c249010000000000000000"), TagNotAllowed(2)); // bignum 2^64
        assert_eq!(kind("c349010000000000000000"), TagNotAllowed(3));
        assert_eq!(kind("d81843a10102"), TagNotAllowed(24)); // embedded CBOR
        assert_eq!(kind("f5"), SimpleOrFloatNotAllowed(21)); // true
        assert_eq!(kind("f6"), SimpleOrFloatNotAllowed(22)); // null
        assert_eq!(kind("fb3ff199999999999a"), SimpleOrFloatNotAllowed(27)); // 1.1
        assert_eq!(kind("ff"), UnexpectedBreak);
        assert_eq!(kind("1c"), ReservedAdditionalInfo(28));
        assert_eq!(kind("1f"), IndefiniteNotAllowed(0));
        assert_eq!(kind("3f"), IndefiniteNotAllowed(1));
        assert_eq!(kind("0000"), TrailingBytes(1));
        assert_eq!(kind("62c3"), UnexpectedEof);
        assert_eq!(kind("83 01 02".replace(' ', "").as_str()), UnexpectedEof);
        assert_eq!(kind("62c328"), InvalidUtf8);
        // An indefinite text whose chunk is a byte string, or a nested indefinite chunk.
        assert_eq!(kind("7f4161ff"), InvalidChunk);
        assert_eq!(kind("7f7f6161ffff"), InvalidChunk);
        // A UTF-8 character split across chunks is invalid (RFC 8949 §3.2.3).
        assert_eq!(kind("7f61c361bcff"), InvalidUtf8);
        // Length limits: 65 definite bytes, 33 + 32 indefinite bytes.
        let long = format!("5841{}", "00".repeat(65));
        assert_eq!(kind(&long), StringTooLong(65));
        let split = format!("5f5821{}5820{}ff", "00".repeat(33), "00".repeat(32));
        assert_eq!(kind(&split), StringTooLong(65));
        let ok64 = format!("5f5820{}5820{}ff", "00".repeat(32), "00".repeat(32));
        assert_eq!(d(&ok64).unwrap(), Metadatum::bytes(vec![0u8; 64]));
        // A chunk declaring 2^64 - 1 bytes after a 1-byte chunk: `1 + n` does not fit in a
        // u64. It must be rejected as too long, never panic (overflow checks are on in the dev
        // and test profiles), for byte and for text strings.
        let huge_chunk = |head: &str| format!("{head}5b{}ff", "ff".repeat(8));
        assert_eq!(kind(&huge_chunk("5f4100")), StringTooLong(u64::MAX));
        assert_eq!(
            kind(&huge_chunk("7f6161").replacen("5b", "7b", 1)),
            StringTooLong(u64::MAX)
        );
        // The same declared length in the first chunk.
        assert_eq!(kind(&huge_chunk("5f")), StringTooLong(u64::MAX));
    }

    #[test]
    fn huge_declared_lengths_do_not_allocate() {
        // An array claiming 2^64-1 elements with no data must fail cleanly.
        assert_eq!(
            d("9bffffffffffffffff").unwrap_err().kind,
            CborErrorKind::UnexpectedEof
        );
        assert_eq!(
            d("bbffffffffffffffff").unwrap_err().kind,
            CborErrorKind::UnexpectedEof
        );
        assert_eq!(
            d("5bffffffffffffffff").unwrap_err().kind,
            CborErrorKind::StringTooLong(u64::MAX)
        );
    }

    #[test]
    fn depth_limit() {
        let ok = format!("{}00", "81".repeat(MAX_DEPTH));
        assert!(d(&ok).is_ok());
        let deep = format!("{}00", "81".repeat(MAX_DEPTH + 1));
        assert_eq!(d(&deep).unwrap_err().kind, CborErrorKind::DepthExceeded);
    }

    #[test]
    fn map_encoding_is_sorted_and_stable() {
        let m = Metadatum::Map(vec![
            (uint(7), uint(0)),
            (uint(0), uint(1)),
            (uint(256), uint(2)),
            (uint(24), uint(3)),
        ]);
        assert_eq!(hex::encode(encode(&m)), "a40001070018180319010002");
        // Encoding a decoded non-canonical map gives the canonical bytes.
        let unsorted = d("a207000000").unwrap(); // {7: 0, 0: 0}
        assert_eq!(hex::encode(encode(&unsorted)), "a200000700");
        // A map truncated after one of its two entries is an error.
        assert_eq!(
            d("a2070000").unwrap_err().kind,
            CborErrorKind::UnexpectedEof
        );
    }

    /// Deterministic pseudo-random metadata for the property tests below.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    fn gen(r: &mut Rng, depth: u32) -> Metadatum {
        let choice = if depth == 0 { r.below(3) } else { r.below(5) };
        match choice {
            0 => {
                let v = match r.below(4) {
                    0 => r.below(30) as i128,
                    1 => r.next() as i128,
                    2 => -(r.next() as i128) - 1,
                    _ => -(r.below(300) as i128),
                };
                Metadatum::Int(MetaInt::new(v).unwrap())
            }
            1 => Metadatum::bytes(
                (0..r.below(65))
                    .map(|_| r.next() as u8)
                    .collect::<Vec<u8>>(),
            ),
            2 => {
                let alphabet = ['a', 'Z', '0', ' ', '\u{e9}', '\u{6c34}', '\u{1f600}'];
                let mut s = String::new();
                loop {
                    let c = alphabet[r.below(alphabet.len() as u64) as usize];
                    if s.len() + c.len_utf8() > 64 || r.below(10) == 0 {
                        break;
                    }
                    s.push(c);
                }
                Metadatum::Text(s)
            }
            3 => Metadatum::List((0..r.below(5)).map(|_| gen(r, depth - 1)).collect()),
            _ => {
                let mut entries: Vec<(Metadatum, Metadatum)> = Vec::new();
                for _ in 0..r.below(5) {
                    let k = gen(r, depth - 1);
                    if entries.iter().all(|(e, _)| e.to_cbor() != k.to_cbor()) {
                        entries.push((k, gen(r, depth - 1)));
                    }
                }
                Metadatum::Map(entries)
            }
        }
    }

    /// decode(encode(m)) == canonical(m), and encoding is idempotent on its own output.
    #[test]
    fn random_round_trips() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..2000 {
            let m = gen(&mut r, 4);
            let bytes = encode(&m);
            let back = decode(&bytes).unwrap();
            assert_eq!(back, m.canonical());
            assert_eq!(encode(&back), bytes);
        }
    }

    /// `encode_in_order` keeps wire order, so decoding gives back the value itself (not its
    /// canonical form), and it equals `encode` exactly on canonical values.
    #[test]
    fn in_order_encoding_round_trips() {
        let mut r = Rng(0x0123_4567_89ab_cdef);
        for _ in 0..2000 {
            let m = gen(&mut r, 4);
            assert_eq!(decode(&encode_in_order(&m)).unwrap(), m);
            assert_eq!(encode_in_order(&m.canonical()), encode(&m));
        }
    }

    /// `skip_prefix` agrees with `decode_prefix`: the same length on success, the same error
    /// (kind and offset) on failure, except where `decode_prefix` stops at the depth limit.
    fn assert_skip_agrees(bytes: &[u8]) {
        let skipped = skip_prefix(bytes);
        match decode_prefix(bytes) {
            Ok((_, n)) => assert_eq!(skipped, Ok(n), "{}", hex::encode(bytes)),
            Err(e) if e.kind == CborErrorKind::DepthExceeded => {}
            Err(e) => assert_eq!(skipped, Err(e), "{}", hex::encode(bytes)),
        }
    }

    #[test]
    fn skip_agrees_with_decode() {
        let vectors = [
            // Valid, including every indefinite-length form.
            "00",
            "3bffffffffffffffff",
            "5f42010243030405ff",
            "7f657374726561646d696e67ff",
            "9fff",
            "9f018202039f0405ffff",
            "bf61610161629f0203ffff",
            "83019f0203ff820405",
            "a26161016162820203",
            "bfff",
            "80",
            "a0",
            "5f4100ff",
            "1800",
            // Invalid: every rejection of `rejects_non_metadata`, and container edge cases.
            "c249010000000000000000",
            "d81843a10102",
            "f5",
            "fb3ff199999999999a",
            "ff",
            "1c",
            "1f",
            "3f",
            "62c3",
            "830102",
            "62c328",
            "7f4161ff",
            "7f7f6161ffff",
            "7f61c361bcff",
            "5f41005bffffffffffffffffff",
            "9bffffffffffffffff",
            "bbffffffffffffffff",
            "5bffffffffffffffff",
            "bf6161ff",
            "bf61610161ff",
            "81ff",
            "a1ff",
            "9f81ff",
            "9f",
            "bf",
            "a2010203",
            "9f01",
            "5f",
            "5f4101",
            "dfff",
            "c0",
            "fc",
            "f8ff",
            "3c",
        ];
        for h in vectors {
            assert_skip_agrees(&hex::decode(h).unwrap());
        }
        // Random encodings, truncated and with random bytes overwritten.
        let mut r = Rng(0xdead_beef_cafe_f00d);
        for _ in 0..3000 {
            let mut bytes = encode(&gen(&mut r, 4));
            assert_skip_agrees(&bytes);
            let cut = r.below(bytes.len() as u64 + 1) as usize;
            assert_skip_agrees(&bytes[..cut]);
            for _ in 0..1 + r.below(3) {
                let i = r.below(bytes.len() as u64) as usize;
                bytes[i] = r.next() as u8;
            }
            assert_skip_agrees(&bytes);
        }
    }

    /// The walk is iterative: nesting far beyond `MAX_DEPTH` is stepped over, where the
    /// recursive decoder stops.
    #[test]
    fn skip_has_no_depth_limit() {
        let deep = hex::decode(format!("{}00", "81".repeat(20_000))).unwrap();
        assert_eq!(skip_prefix(&deep), Ok(deep.len()));
        assert_eq!(
            decode(&deep).unwrap_err().kind,
            CborErrorKind::DepthExceeded
        );
        let indefinite = [vec![0x9f; 20_000], vec![0x00], vec![0xff; 20_000]].concat();
        assert_eq!(skip_prefix(&indefinite), Ok(indefinite.len()));
        // {0: {0: … {0: 0}}}
        let maps = hex::decode(format!("{}00", "a100".repeat(20_000))).unwrap();
        assert_eq!(skip_prefix(&maps), Ok(maps.len()));
        // Truncated inside the nesting: an error, not a panic.
        assert_eq!(
            skip_prefix(&deep[..deep.len() - 1]).unwrap_err().kind,
            CborErrorKind::UnexpectedEof
        );
    }
}
