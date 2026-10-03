//! Plutus Core parameter application, for re-deriving the accepted verifier (SPEC §8).
//!
//! A tally accepts key 9 only if its `script_hash` is the hash of the published `pop_attest`
//! template applied to `(R, VK)`. CIP "Accepted deployments" item 3 fixes what that means: if
//! `(program v T)` is the template, the applied script is `(program v [[T (con data R)] (con data
//! VK)])`, the program `aiken blueprint apply` produces from the two parameters in this order.
//! [`apply_data_params`] builds it from the template's flat encoding, so the tally can recompute
//! the verifier hash from trusted inputs instead of reading it from a deployment record.
//!
//! The flat encoding (Plutus Core specification, appendix "Flat serialisation") is a bit stream,
//! most significant bit first: the version as three naturals, the term, then a filler `0…01`
//! up to a byte boundary. Byte strings inside the term start with such a filler too, so their
//! encoding depends on the absolute bit position; prefixing `Apply` tags (4 bits each) therefore
//! cannot copy the template's bits verbatim. [`apply_data_params`] instead re-encodes the term
//! token by token ([`Transcoder`]), which also proves that the template is a well-formed
//! program of the supported subset (every term of Plutus V3 with de Bruijn names, constants of
//! the types integer, bytestring, string, unit, bool, data, list and pair). The script hash is
//! BLAKE2b-224(0x03 ‖ s) with `s` the CBOR byte string holding the flat bytes
//! ([`crate::deployment::plutus_v3_hash`]).
//!
//! Cross-checked against Aiken v1.1.24: `testdata/uplc-apply-fixture.json` (a two-parameter
//! validator, one parameter a 300-byte chunked byte string) and the deployed `pop_attest` with
//! the real verifying key (byte-identical, hash `9c5d74e9…`).

use anyhow::{anyhow, bail, ensure, Result};

/// The flat term tags (4 bits).
mod tag {
    pub const VAR: u64 = 0;
    pub const DELAY: u64 = 1;
    pub const LAMBDA: u64 = 2;
    pub const APPLY: u64 = 3;
    pub const CONSTANT: u64 = 4;
    pub const FORCE: u64 = 5;
    pub const ERROR: u64 = 6;
    pub const BUILTIN: u64 = 7;
    pub const CONSTR: u64 = 8;
    pub const CASE: u64 = 9;
}

/// The constant type tags (4 bits) this module reads.
mod ty {
    pub const INTEGER: u8 = 0;
    pub const BYTESTRING: u8 = 1;
    pub const STRING: u8 = 2;
    pub const UNIT: u8 = 3;
    pub const BOOL: u8 = 4;
    pub const LIST: u8 = 5;
    pub const PAIR: u8 = 6;
    pub const APPLY: u8 = 7;
    pub const DATA: u8 = 8;
}

/// Nesting bound for terms and constant types (the Aiken-compiled scripts nest a few hundred
/// levels at most); deeper input is rejected rather than overflowing the stack.
const MAX_DEPTH: usize = 10_000;

/// Reads bits, most significant first.
struct BitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn bit(&mut self) -> Result<bool> {
        let byte = *self.bytes.get(self.pos / 8).ok_or_else(|| anyhow!("flat: unexpected end of the program"))?;
        let b = byte >> (7 - self.pos % 8) & 1 == 1;
        self.pos += 1;
        Ok(b)
    }

    fn bits(&mut self, n: u32) -> Result<u64> {
        debug_assert!(n <= 64);
        let mut v = 0;
        for _ in 0..n {
            v = v << 1 | self.bit()? as u64;
        }
        Ok(v)
    }

    /// A filler `0…01`, which must end on a byte boundary.
    fn filler(&mut self) -> Result<()> {
        while !self.bit()? {}
        ensure!(self.pos.is_multiple_of(8), "flat: a filler does not end on a byte boundary (bit {})", self.pos);
        Ok(())
    }
}

/// Writes bits, most significant first.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    len: usize,
}

impl BitWriter {
    fn bit(&mut self, b: bool) {
        if self.len.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if b {
            *self.bytes.last_mut().expect("pushed above") |= 1 << (7 - self.len % 8);
        }
        self.len += 1;
    }

    fn bits(&mut self, v: u64, n: u32) {
        for i in (0..n).rev() {
            self.bit(v >> i & 1 == 1);
        }
    }

    /// `0…01` up to the next byte boundary (a whole byte when already aligned).
    fn filler(&mut self) {
        while self.len % 8 != 7 {
            self.bit(false);
        }
        self.bit(true);
    }

    /// A byte string: filler, then chunks of at most 255 bytes, then an empty chunk.
    fn byte_string(&mut self, b: &[u8]) {
        self.filler();
        for chunk in b.chunks(255) {
            self.bits(chunk.len() as u64, 8);
            self.bytes.extend_from_slice(chunk);
            self.len += 8 * chunk.len();
        }
        self.bits(0, 8);
    }

    fn finish(self) -> Vec<u8> {
        debug_assert!(self.len.is_multiple_of(8));
        self.bytes
    }
}

/// A constant type.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Type {
    Integer,
    ByteString,
    String,
    Unit,
    Bool,
    Data,
    List(Box<Type>),
    Pair(Box<Type>, Box<Type>),
}

/// Parses the type tag list of a constant (`list a` = `7 5 a`, `pair a b` = `7 7 6 a b`).
fn parse_type(tags: &[u8], i: &mut usize, depth: usize) -> Result<Type> {
    ensure!(depth < MAX_DEPTH, "flat: constant type nested too deeply");
    let next = |i: &mut usize| -> Result<u8> {
        let t = *tags.get(*i).ok_or_else(|| anyhow!("flat: truncated constant type {tags:?}"))?;
        *i += 1;
        Ok(t)
    };
    Ok(match next(i)? {
        ty::INTEGER => Type::Integer,
        ty::BYTESTRING => Type::ByteString,
        ty::STRING => Type::String,
        ty::UNIT => Type::Unit,
        ty::BOOL => Type::Bool,
        ty::DATA => Type::Data,
        ty::APPLY => match next(i)? {
            ty::LIST => Type::List(Box::new(parse_type(tags, i, depth + 1)?)),
            ty::APPLY => {
                ensure!(next(i)? == ty::PAIR, "flat: unsupported constant type {tags:?}");
                let a = parse_type(tags, i, depth + 1)?;
                Type::Pair(Box::new(a), Box::new(parse_type(tags, i, depth + 1)?))
            }
            _ => bail!("flat: unsupported constant type {tags:?}"),
        },
        other => bail!("flat: unsupported constant type tag {other} in {tags:?}"),
    })
}

/// Re-encodes a flat stream token by token at a (possibly) different bit position.
struct Transcoder<'a> {
    r: BitReader<'a>,
    w: BitWriter,
}

impl Transcoder<'_> {
    fn copy_bits(&mut self, n: u32) -> Result<u64> {
        let v = self.r.bits(n)?;
        self.w.bits(v, n);
        Ok(v)
    }

    /// A natural (also a zigzag-encoded integer): 8-bit groups, a continuation bit then 7 bits.
    fn natural(&mut self) -> Result<()> {
        while self.copy_bits(8)? & 0x80 != 0 {}
        Ok(())
    }

    /// A byte string: the filler is re-emitted at the output position, the chunks are copied.
    fn byte_string(&mut self) -> Result<()> {
        self.r.filler()?;
        self.w.filler();
        loop {
            let n = self.copy_bits(8)?;
            if n == 0 {
                return Ok(());
            }
            for _ in 0..n {
                self.copy_bits(8)?;
            }
        }
    }

    /// A list: each element is preceded by a 1 bit, the end is a 0 bit.
    fn list(&mut self, mut element: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        while self.copy_bits(1)? == 1 {
            element(self)?;
        }
        Ok(())
    }

    fn value(&mut self, t: &Type, depth: usize) -> Result<()> {
        ensure!(depth < MAX_DEPTH, "flat: constant nested too deeply");
        match t {
            Type::Integer => self.natural(),
            Type::ByteString | Type::String | Type::Data => self.byte_string(),
            Type::Unit => Ok(()),
            Type::Bool => self.copy_bits(1).map(|_| ()),
            Type::List(e) => self.list(|s| s.value(e, depth + 1)),
            Type::Pair(a, b) => {
                self.value(a, depth + 1)?;
                self.value(b, depth + 1)
            }
        }
    }

    fn term(&mut self, depth: usize) -> Result<()> {
        ensure!(depth < MAX_DEPTH, "flat: term nested too deeply");
        match self.copy_bits(4)? {
            tag::VAR => self.natural(),
            // de Bruijn binders are not encoded
            tag::DELAY | tag::LAMBDA | tag::FORCE => self.term(depth + 1),
            tag::APPLY => {
                self.term(depth + 1)?;
                self.term(depth + 1)
            }
            tag::CONSTANT => {
                let mut tags = Vec::new();
                self.list(|s| {
                    tags.push(s.copy_bits(4)? as u8);
                    Ok(())
                })?;
                let mut i = 0;
                let t = parse_type(&tags, &mut i, 0)?;
                ensure!(i == tags.len(), "flat: trailing tags in constant type {tags:?}");
                self.value(&t, depth + 1)
            }
            tag::ERROR => Ok(()),
            tag::BUILTIN => self.copy_bits(7).map(|_| ()),
            tag::CONSTR => {
                self.natural()?;
                self.list(|s| s.term(depth + 1))
            }
            tag::CASE => {
                self.term(depth + 1)?;
                self.list(|s| s.term(depth + 1))
            }
            other => bail!("flat: unknown term tag {other} at bit {}", self.r.pos - 4),
        }
    }
}

/// The bytes of a CBOR byte string (definite length; the form of a blueprint's `compiledCode`).
fn cbor_bytes_content(cbor: &[u8]) -> Result<&[u8]> {
    let (&head, rest) = cbor.split_first().ok_or_else(|| anyhow!("empty script"))?;
    ensure!(head >> 5 == 2, "a script is a CBOR byte string");
    let (len, rest) = match head & 0x1f {
        n @ 0..=23 => (n as usize, rest),
        24 => (*rest.first().ok_or_else(|| anyhow!("truncated CBOR head"))? as usize, &rest[1..]),
        25 => (u16::from_be_bytes(rest.get(..2).ok_or_else(|| anyhow!("truncated CBOR head"))?.try_into()?) as usize, &rest[2..]),
        26 => (u32::from_be_bytes(rest.get(..4).ok_or_else(|| anyhow!("truncated CBOR head"))?.try_into()?) as usize, &rest[4..]),
        _ => bail!("a script must be a definite-length CBOR byte string"),
    };
    ensure!(rest.len() == len, "the script's CBOR byte string has {} bytes, its head says {len}", rest.len());
    Ok(rest)
}

/// The definite-length CBOR byte string of `b`.
pub fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let n = b.len();
    let mut out = match n {
        0..=23 => vec![0x40 | n as u8],
        24..=0xff => vec![0x58, n as u8],
        0x100..=0xffff => vec![0x59, (n >> 8) as u8, n as u8],
        _ => {
            let mut h = vec![0x5a];
            h.extend_from_slice(&(n as u32).to_be_bytes());
            h
        }
    };
    out.extend_from_slice(b);
    out
}

/// Applies Plutus Data parameters, given as their CBOR, to a script (a CBOR byte string holding
/// the flat program, as in a blueprint's `compiledCode`): `(program v T)` becomes `(program v
/// [[T (con data p₁)] … (con data pₙ)])`, in that order, as `aiken blueprint apply` does. The
/// parameters' CBOR is embedded as given, so it must be the canonical encoding Aiken produces
/// (pop-core's [`pop_core::ToPlutusData::to_cbor`] is). Returns the applied script in the same
/// form. Fails on a template that is not a well-formed flat program of the supported subset.
pub fn apply_data_params(script: &[u8], params: &[Vec<u8>]) -> Result<Vec<u8>> {
    let flat = cbor_bytes_content(script)?;
    let mut t = Transcoder { r: BitReader { bytes: flat, pos: 0 }, w: BitWriter::default() };
    for _ in 0..3 {
        t.natural()?; // version
    }
    for _ in params {
        t.w.bits(tag::APPLY, 4);
    }
    t.term(0)?;
    t.r.filler()?;
    ensure!(t.r.pos == flat.len() * 8, "flat: {} bytes after the program", flat.len() - t.r.pos / 8);
    for p in params {
        // (con data p): the type list [data], then the CBOR as a byte string
        t.w.bits(tag::CONSTANT, 4);
        t.w.bit(true);
        t.w.bits(ty::DATA as u64, 4);
        t.w.bit(false);
        t.w.byte_string(p);
    }
    t.w.filler();
    Ok(cbor_bytes(&t.w.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::plutus_v3_hash;
    use serde_json::Value;

    /// The always-failing script of `deploy` (`(program 1.1.0 (lam ctx (error)))`).
    const ALWAYS_FAIL: &str = "450101002601";

    #[test]
    fn re_encoding_without_parameters_is_the_identity() {
        let af = hex::decode(ALWAYS_FAIL).unwrap();
        assert_eq!(apply_data_params(&af, &[]).unwrap(), af);
        // one parameter shifts the term by 4 bits: [(lam ctx (error)) (con data #)]
        assert_eq!(hex::encode(apply_data_params(&af, &[vec![0x40]]).unwrap()), "4a0101003264c101400001");
    }

    /// `testdata/uplc-apply-fixture.json`: a two-parameter Aiken v1.1.24 validator before and
    /// after `aiken blueprint apply` of both parameters (the second one holds a 300-byte byte
    /// string in five CBOR chunks, so its flat encoding needs two chunks).
    #[test]
    fn applies_parameters_exactly_as_aiken_does() {
        let f: Value = serde_json::from_str(include_str!("../testdata/uplc-apply-fixture.json")).unwrap();
        let h = |k: &str| hex::decode(f[k].as_str().unwrap()).unwrap();
        let params: Vec<Vec<u8>> = f["params_cbor"].as_array().unwrap().iter().map(|p| hex::decode(p.as_str().unwrap()).unwrap()).collect();
        let template = h("template");
        assert_eq!(plutus_v3_hash(&template).to_hex(), f["template_hash"].as_str().unwrap());
        let applied = apply_data_params(&template, &params).unwrap();
        assert_eq!(hex::encode(&applied), f["applied"].as_str().unwrap());
        assert_eq!(plutus_v3_hash(&applied).to_hex(), f["applied_hash"].as_str().unwrap());
        assert_eq!(apply_data_params(&template, &[]).unwrap(), template);
        // the order of the parameters matters
        let swapped = apply_data_params(&template, &[params[1].clone(), params[0].clone()]).unwrap();
        assert_ne!(swapped, applied);
    }

    #[test]
    fn malformed_programs_are_rejected() {
        let af = hex::decode(ALWAYS_FAIL).unwrap();
        // not a byte string; wrong length; trailing byte after the filler; truncated term
        assert!(apply_data_params(&[0x80], &[]).is_err());
        assert!(apply_data_params(&[0x46, 1, 1, 0, 0x26, 1], &[]).is_err());
        assert!(apply_data_params(&cbor_bytes(&[1, 1, 0, 0x26, 1, 0]), &[]).is_err());
        assert!(apply_data_params(&cbor_bytes(&[1, 1, 0, 0x20]), &[]).is_err());
        // an unknown term tag (15)
        assert!(apply_data_params(&cbor_bytes(&[1, 1, 0, 0xf1]), &[]).is_err());
        assert_eq!(apply_data_params(&af, &[]).unwrap(), af);
        assert_eq!(cbor_bytes(&[7; 300])[..3], [0x59, 0x01, 0x2c]);
    }
}
