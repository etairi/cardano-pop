//! Cardano transaction metadata values (`transaction_metadatum`).
//!
//! The Conway ledger CDDL defines
//!
//! ```cddl
//! metadata  = {* metadatum_label => metadatum}
//! metadatum = {* metadatum => metadatum} / [* metadatum] / int
//!           / bytes .size (0 .. 64) / text .size (0 .. 64)
//! ```
//!
//! [`Metadatum`] mirrors that grammar exactly:
//!
//! * `int` is CBOR major type 0 or 1, i.e. every integer in `[-2^64, 2^64 - 1]`; [`MetaInt`] holds
//!   that full range (an `i128`), including the values outside `i64`/`u64`. CBOR bignums
//!   (tags 2/3) are *not* `int` and are not metadata.
//! * byte and text strings are limited to 64 bytes ([`MAX_BOUNDED_LEN`]); longer values are
//!   split into arrays of chunks by the application (CIP-179 "chunked text").
//! * maps keep their entries in wire order as a list of pairs, exactly like the ledger's own
//!   `Map [(Metadatum, Metadatum)]`; [`Metadatum::canonical`] sorts them into the RFC 8949
//!   §4.2.1 deterministic order used by [`Metadatum::to_cbor`].
//!
//! CBOR decoding and encoding live in [`crate::cbor`].

use std::cmp::Ordering;
use std::fmt;

use crate::cbor::{self, CborError};

/// Maximum length in bytes of a metadata byte or text string (`.size (0 .. 64)`).
pub const MAX_BOUNDED_LEN: usize = 64;

/// The CIP-179 metadata label.
pub const CIP179_LABEL: u64 = 17;

/// A metadata integer: any value of CBOR major type 0 or 1, i.e. `[-2^64, 2^64 - 1]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MetaInt(i128);

impl MetaInt {
    /// Smallest representable value, `-2^64` (CBOR `0x3b ff..ff`).
    pub const MIN: i128 = -(1i128 << 64);
    /// Largest representable value, `2^64 - 1` (CBOR `0x1b ff..ff`).
    pub const MAX: i128 = (1i128 << 64) - 1;

    /// Wraps `v` if it lies in `[MIN, MAX]`.
    pub fn new(v: i128) -> Option<Self> {
        (Self::MIN..=Self::MAX).contains(&v).then_some(Self(v))
    }

    /// The value.
    pub fn get(self) -> i128 {
        self.0
    }

    /// The value as `u64`, if it is non-negative.
    pub fn as_u64(self) -> Option<u64> {
        u64::try_from(self.0).ok()
    }

    /// The value as `i64`, if it fits.
    pub fn as_i64(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }
}

impl fmt::Display for MetaInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

macro_rules! metaint_from {
    ($($t:ty),*) => {$(
        impl From<$t> for MetaInt {
            fn from(v: $t) -> Self {
                MetaInt(v as i128)
            }
        }
    )*};
}
metaint_from!(u8, u16, u32, u64, i8, i16, i32, i64);

impl From<usize> for MetaInt {
    fn from(v: usize) -> Self {
        MetaInt(v as i128)
    }
}

/// A transaction metadatum.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Metadatum {
    /// `int`: CBOR major type 0/1.
    Int(MetaInt),
    /// `bytes .size (0 .. 64)`.
    Bytes(Vec<u8>),
    /// `text .size (0 .. 64)` (UTF-8 length).
    Text(String),
    /// `[* metadatum]`.
    List(Vec<Metadatum>),
    /// `{* metadatum => metadatum}`, entries in wire order.
    Map(Vec<(Metadatum, Metadatum)>),
}

/// A metadatum that violates a ledger limit (see [`Metadatum::check_limits`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitError {
    /// A byte string longer than 64 bytes.
    BytesTooLong {
        /// Path of the value (`$` is the root).
        path: String,
        /// Its length.
        len: usize,
    },
    /// A text string longer than 64 UTF-8 bytes.
    TextTooLong {
        /// Path of the value.
        path: String,
        /// Its UTF-8 length.
        len: usize,
    },
    /// Two entries of one map have equal keys.
    DuplicateMapKey {
        /// Path of the map.
        path: String,
    },
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitError::BytesTooLong { path, len } => {
                write!(
                    f,
                    "{path}: byte string of {len} bytes exceeds the 64-byte metadata limit"
                )
            }
            LimitError::TextTooLong { path, len } => {
                write!(
                    f,
                    "{path}: text of {len} UTF-8 bytes exceeds the 64-byte metadata limit"
                )
            }
            LimitError::DuplicateMapKey { path } => write!(f, "{path}: duplicate map key"),
        }
    }
}

impl std::error::Error for LimitError {}

/// Errors of the hex/label helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataError {
    /// Not valid hexadecimal.
    Hex(String),
    /// Not valid metadatum CBOR.
    Cbor(CborError),
    /// The top-level item is not a metadata map (`{* uint => metadatum}`).
    NotAMetadataMap(String),
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetadataError::Hex(e) => write!(f, "invalid hex: {e}"),
            MetadataError::Cbor(e) => write!(f, "invalid metadata CBOR: {e}"),
            MetadataError::NotAMetadataMap(e) => write!(f, "not a metadata map: {e}"),
        }
    }
}

impl std::error::Error for MetadataError {}

impl From<CborError> for MetadataError {
    fn from(e: CborError) -> Self {
        MetadataError::Cbor(e)
    }
}

impl Metadatum {
    /// An unsigned integer.
    pub fn uint(v: u64) -> Self {
        Metadatum::Int(MetaInt::from(v))
    }

    /// An integer from any primitive that converts into [`MetaInt`].
    pub fn int(v: impl Into<MetaInt>) -> Self {
        Metadatum::Int(v.into())
    }

    /// A byte string.
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Metadatum::Bytes(b.into())
    }

    /// A text string.
    pub fn text(s: impl Into<String>) -> Self {
        Metadatum::Text(s.into())
    }

    /// Decodes one metadatum from CBOR (see [`crate::cbor::decode`] for the accepted subset).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CborError> {
        cbor::decode(bytes)
    }

    /// Decodes one metadatum from hex-encoded CBOR.
    pub fn from_cbor_hex(s: &str) -> Result<Self, MetadataError> {
        let bytes = hex::decode(s.trim()).map_err(|e| MetadataError::Hex(e.to_string()))?;
        Ok(cbor::decode(&bytes)?)
    }

    /// Deterministic CBOR encoding (RFC 8949 §4.2.1): shortest-form heads, definite lengths,
    /// map entries sorted by the bytewise order of their encoded keys.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(self)
    }

    /// Hex of [`Metadatum::to_cbor`].
    pub fn to_cbor_hex(&self) -> String {
        hex::encode(self.to_cbor())
    }

    /// Checks the ledger limits that the type does not enforce by construction: strings of at
    /// most 64 bytes and maps without duplicate keys (keys compared by value).
    pub fn check_limits(&self) -> Result<(), LimitError> {
        self.check_limits_at("$")
    }

    fn check_limits_at(&self, path: &str) -> Result<(), LimitError> {
        match self {
            Metadatum::Int(_) => Ok(()),
            Metadatum::Bytes(b) if b.len() > MAX_BOUNDED_LEN => Err(LimitError::BytesTooLong {
                path: path.to_string(),
                len: b.len(),
            }),
            Metadatum::Text(s) if s.len() > MAX_BOUNDED_LEN => Err(LimitError::TextTooLong {
                path: path.to_string(),
                len: s.len(),
            }),
            Metadatum::Bytes(_) | Metadatum::Text(_) => Ok(()),
            Metadatum::List(xs) => {
                for (i, x) in xs.iter().enumerate() {
                    x.check_limits_at(&format!("{path}[{i}]"))?;
                }
                Ok(())
            }
            Metadatum::Map(entries) => {
                let mut keys: Vec<Vec<u8>> = entries.iter().map(|(k, _)| k.to_cbor()).collect();
                keys.sort();
                if keys.windows(2).any(|w| w[0] == w[1]) {
                    return Err(LimitError::DuplicateMapKey {
                        path: path.to_string(),
                    });
                }
                for (i, (k, v)) in entries.iter().enumerate() {
                    k.check_limits_at(&format!("{path}.key[{i}]"))?;
                    v.check_limits_at(&format!("{path}.value[{i}]"))?;
                }
                Ok(())
            }
        }
    }

    /// A copy with every map's entries sorted into deterministic order (bytewise order of the
    /// deterministic encodings of the keys, RFC 8949 §4.2.1). Two metadata values that encode to
    /// the same bytes have equal canonical forms.
    pub fn canonical(&self) -> Metadatum {
        match self {
            Metadatum::List(xs) => Metadatum::List(xs.iter().map(Metadatum::canonical).collect()),
            Metadatum::Map(entries) => {
                let mut keyed: Vec<(Vec<u8>, Metadatum, Metadatum)> = entries
                    .iter()
                    .map(|(k, v)| (k.to_cbor(), k.canonical(), v.canonical()))
                    .collect();
                keyed.sort_by(|a, b| a.0.cmp(&b.0));
                Metadatum::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
            }
            other => other.clone(),
        }
    }

    /// The integer, if this is an `Int`.
    pub fn as_int(&self) -> Option<MetaInt> {
        match self {
            Metadatum::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The integer as `u64`, if this is a non-negative `Int` that fits.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_int().and_then(MetaInt::as_u64)
    }

    /// The bytes, if this is `Bytes`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Metadatum::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The text, if this is `Text`.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Metadatum::Text(s) => Some(s),
            _ => None,
        }
    }

    /// The elements, if this is a `List`.
    pub fn as_list(&self) -> Option<&[Metadatum]> {
        match self {
            Metadatum::List(xs) => Some(xs),
            _ => None,
        }
    }

    /// The entries, if this is a `Map`.
    pub fn as_map(&self) -> Option<&[(Metadatum, Metadatum)]> {
        match self {
            Metadatum::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// The value of the first entry whose key equals `key`, if this is a `Map`.
    pub fn map_get(&self, key: &Metadatum) -> Option<&Metadatum> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Short name of the variant, for error messages.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Metadatum::Int(_) => "integer",
            Metadatum::Bytes(_) => "byte string",
            Metadatum::Text(_) => "text",
            Metadatum::List(_) => "array",
            Metadatum::Map(_) => "map",
        }
    }

    /// Orders two metadata by the bytewise order of their deterministic encodings.
    pub fn cmp_canonical(&self, other: &Metadatum) -> Ordering {
        self.to_cbor().cmp(&other.to_cbor())
    }
}

/// Encodes a transaction metadata map `{label => value}` deterministically. This is the format
/// `cardano-cli ... --metadata-cbor-file` reads.
pub fn encode_metadata(entries: &[(u64, Metadatum)]) -> Vec<u8> {
    let map = Metadatum::Map(
        entries
            .iter()
            .map(|(l, v)| (Metadatum::uint(*l), v.clone()))
            .collect(),
    );
    map.to_cbor()
}

/// Decodes a transaction metadata map `{* uint => metadatum}` (labels must be unsigned
/// integers and unique), returning the entries in wire order.
///
/// Every label is decoded, so nesting beyond [`crate::cbor::MAX_DEPTH`] in *any* label makes
/// this fail; use [`decode_metadata_label`] to read one label regardless of the others.
pub fn decode_metadata(bytes: &[u8]) -> Result<Vec<(u64, Metadatum)>, MetadataError> {
    let m = cbor::decode(bytes)?;
    metadata_entries(m)
}

/// The CBOR bytes of the value under `label` in a transaction metadata map (for example the
/// bytes `cardano-cli ... --metadata-cbor-file` reads), located without decoding any value:
/// values are stepped over by the iterative [`crate::cbor::skip_prefix`], so no nesting depth
/// in another label can make this one unreadable. `Ok(None)` if the label is absent. Fails if
/// the map is not well-formed metadata (unique unsigned-integer labels, the strict grammar of
/// [`crate::cbor::decode`] in every value, no trailing bytes).
pub fn metadata_label_cbor(bytes: &[u8], label: u64) -> Result<Option<&[u8]>, MetadataError> {
    cbor::metadata_label_slice(bytes, label)
}

/// Decodes only the value under `label` of a transaction metadata map: [`metadata_label_cbor`]
/// followed by [`Metadatum::from_cbor`]. Unlike [`decode_metadata`], nesting beyond
/// [`crate::cbor::MAX_DEPTH`] in another label does not prevent it. The value gets the whole
/// depth budget, as if it were decoded on its own.
pub fn decode_metadata_label(bytes: &[u8], label: u64) -> Result<Option<Metadatum>, MetadataError> {
    match metadata_label_cbor(bytes, label)? {
        Some(value) => Ok(Some(cbor::decode(value)?)),
        None => Ok(None),
    }
}

/// Like [`decode_metadata`] for hex input.
pub fn decode_metadata_hex(s: &str) -> Result<Vec<(u64, Metadatum)>, MetadataError> {
    let bytes = hex::decode(s.trim()).map_err(|e| MetadataError::Hex(e.to_string()))?;
    decode_metadata(&bytes)
}

fn metadata_entries(m: Metadatum) -> Result<Vec<(u64, Metadatum)>, MetadataError> {
    let Metadatum::Map(entries) = m else {
        return Err(MetadataError::NotAMetadataMap(format!(
            "top-level item is {}",
            m.kind_name()
        )));
    };
    let mut out: Vec<(u64, Metadatum)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let label = k.as_u64().ok_or_else(|| {
            MetadataError::NotAMetadataMap(format!("label is {}, not a uint", k.kind_name()))
        })?;
        if out.iter().any(|(l, _)| *l == label) {
            return Err(MetadataError::NotAMetadataMap(format!(
                "duplicate label {label}"
            )));
        }
        out.push((label, v));
    }
    Ok(out)
}

/// The value under `label` in decoded metadata entries.
pub fn metadata_label(entries: &[(u64, Metadatum)], label: u64) -> Option<&Metadatum> {
    entries.iter().find(|(l, _)| *l == label).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metaint_range() {
        assert!(MetaInt::new(MetaInt::MAX).is_some());
        assert!(MetaInt::new(MetaInt::MIN).is_some());
        assert!(MetaInt::new(MetaInt::MAX + 1).is_none());
        assert!(MetaInt::new(MetaInt::MIN - 1).is_none());
        assert_eq!(MetaInt::from(u64::MAX).get(), MetaInt::MAX);
        assert_eq!(MetaInt::from(-1i64).as_u64(), None);
        assert_eq!(MetaInt::from(7u8).as_u64(), Some(7));
    }

    #[test]
    fn limits() {
        assert!(Metadatum::bytes(vec![0u8; 64]).check_limits().is_ok());
        assert!(matches!(
            Metadatum::bytes(vec![0u8; 65]).check_limits(),
            Err(LimitError::BytesTooLong { len: 65, .. })
        ));
        // 22 three-byte characters = 66 UTF-8 bytes although only 22 chars.
        let s: String = std::iter::repeat_n('\u{6c34}', 22).collect();
        assert!(matches!(
            Metadatum::text(s).check_limits(),
            Err(LimitError::TextTooLong { len: 66, .. })
        ));
        let dup = Metadatum::Map(vec![
            (Metadatum::uint(1), Metadatum::uint(2)),
            (Metadatum::uint(1), Metadatum::uint(3)),
        ]);
        assert!(matches!(
            dup.check_limits(),
            Err(LimitError::DuplicateMapKey { .. })
        ));
        let nested = Metadatum::List(vec![Metadatum::List(vec![Metadatum::bytes(vec![1u8; 65])])]);
        assert_eq!(
            nested.check_limits().unwrap_err().to_string(),
            "$[0][0]: byte string of 65 bytes exceeds the 64-byte metadata limit"
        );
    }

    #[test]
    fn canonical_sorts_bytewise_by_encoded_key() {
        let m = Metadatum::Map(vec![
            (Metadatum::uint(10), Metadatum::uint(0)),
            (Metadatum::text("a"), Metadatum::uint(0)),
            (Metadatum::uint(2), Metadatum::uint(0)),
            (Metadatum::int(-1i64), Metadatum::uint(0)),
            (Metadatum::uint(24), Metadatum::uint(0)),
        ]);
        let keys: Vec<Metadatum> = m
            .canonical()
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect();
        // 0x02 < 0x0a < 0x1818 < 0x20 (-1) < 0x6161 ("a")
        assert_eq!(
            keys,
            vec![
                Metadatum::uint(2),
                Metadatum::uint(10),
                Metadatum::uint(24),
                Metadatum::int(-1i64),
                Metadatum::text("a")
            ]
        );
    }

    #[test]
    fn metadata_map_helpers() {
        let entries = vec![(
            17u64,
            Metadatum::List(vec![Metadatum::uint(2), Metadatum::List(vec![])]),
        )];
        let bytes = encode_metadata(&entries);
        assert_eq!(hex::encode(&bytes), "a111820280");
        let back = decode_metadata(&bytes).unwrap();
        assert_eq!(back, entries);
        assert!(metadata_label(&back, 17).is_some());
        assert!(metadata_label(&back, 674).is_none());
        // Labels must be uints and unique.
        assert!(decode_metadata(&hex::decode("a1200a").unwrap()).is_err());
        assert!(decode_metadata(&hex::decode("a2110a110b").unwrap()).is_err());
        assert!(decode_metadata(&hex::decode("80").unwrap()).is_err());
    }

    /// Label 17 is read whatever another label of the same transaction contains: nesting beyond
    /// MAX_DEPTH (valid metadata, the CDDL has no depth bound) in label 674 makes the whole-map
    /// decoder fail but not the label decoder.
    #[test]
    fn one_label_regardless_of_the_others() {
        let v17 = Metadatum::List(vec![Metadatum::uint(2), Metadatum::List(vec![])]);
        let deep = hex::decode(format!("{}00", "81".repeat(cbor::MAX_DEPTH + 1))).unwrap();
        // {17: v17, 674: [[…[0]…]]}; 674 = 0x1902a2.
        let bytes = [
            vec![0xa2, 0x11],
            v17.to_cbor(),
            vec![0x19, 0x02, 0xa2],
            deep.clone(),
        ]
        .concat();
        assert!(matches!(
            decode_metadata(&bytes),
            Err(MetadataError::Cbor(e)) if e.kind == cbor::CborErrorKind::DepthExceeded
        ));
        assert_eq!(
            decode_metadata_label(&bytes, 17).unwrap(),
            Some(v17.clone())
        );
        assert_eq!(
            metadata_label_cbor(&bytes, 17).unwrap(),
            Some(v17.to_cbor().as_slice())
        );
        assert_eq!(decode_metadata_label(&bytes, 1).unwrap(), None);
        // The deep label is located; decoding it alone still hits the limit.
        assert_eq!(
            metadata_label_cbor(&bytes, 674).unwrap(),
            Some(deep.as_slice())
        );
        assert!(decode_metadata_label(&bytes, 674).is_err());
        // An indefinite-length metadata map.
        let indefinite = [vec![0xbf, 0x11], v17.to_cbor(), vec![0xff]].concat();
        assert_eq!(decode_metadata_label(&indefinite, 17).unwrap(), Some(v17));
        // What is not metadata is still rejected: a negative or duplicate label, a non-map,
        // truncation, trailing bytes, a non-metadata value under another label, empty input.
        for bad in [
            "a1200a",
            "a2110a110b",
            "80",
            "a111",
            "a1110a00",
            "a2110a1902a2f5",
            "",
        ] {
            let b = hex::decode(bad).unwrap();
            assert!(decode_metadata(&b).is_err(), "{bad}");
            assert!(metadata_label_cbor(&b, 17).is_err(), "{bad}");
        }
    }
}
