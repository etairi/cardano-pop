//! Plutus Data: a minimal [`PlutusData`] type with CBOR encoding/decoding and the cardano-cli
//! "ScriptData detailed JSON schema", plus the typed on-chain records of SPEC §6.
//!
//! **CBOR encoding** (byte-identical to the Haskell `encodeData` of plutus-core, which Aiken's
//! `builtin.serialise_data` and cardano-node use):
//! * `Constr i fs`: tag `121 + i` for `i < 7`, `1280 + (i − 7)` for `7 ≤ i < 128`, otherwise tag
//!   `102` followed by the definite 2-array `[i, fs]`;
//! * lists (also constructor fields): empty → `0x80`; non-empty → indefinite-length array
//!   (`0x9f … 0xff`);
//! * maps: definite-length map;
//! * integers in `[−2⁶⁴, 2⁶⁴ − 1]`: CBOR major types 0/1; otherwise bignum tag 2 (positive, the
//!   big-endian magnitude) or 3 (negative, `−1 − n`) around a byte string;
//! * byte strings of at most 64 bytes: definite; longer: indefinite-length, 64-byte chunks.
//!
//! The decoder is lenient (definite or indefinite lists, maps and byte strings with any chunking;
//! the alternative and general constructor tags; bignums), so it also reads data produced by
//! other encoders; re-encoding yields the canonical form above.
//!
//! **Detailed JSON schema** (cardano-cli `--*-redeemer-file`, `--tx-out-inline-datum-file`,
//! `query utxo --output-json`): `{"constructor": n, "fields": [..]}`, `{"map": [{"k": .., "v":
//! ..}]}`, `{"list": [..]}`, `{"int": n}` (a JSON integer of any size), `{"bytes": "<hex>"}`.
//!
//! **Typed records** (field order is normative, SPEC §6):
//! * [`OutputReference`] = `Constr 0 [transaction_id: ByteArray, output_index: Int]` (Plutus V3);
//! * [`IssuerDatum`] = `Constr 0 [ipk_x, ipk_y, prf_base_x, prf_base_y, revocation_root: Int,
//!   admin: ByteArray(28), info: ByteArray]`;
//! * [`RegistryMint`] = `Register { seed, prf_hint }` (`Constr 0 [seed: OutputReference,
//!   prf_hint: H2CHint]`, SPEC v1.1) | `Retire` (`Constr 1 []`);
//! * [`RegistrySpend`] = `Update` (`Constr 0 []`) | `Close` (`Constr 1 []`);
//! * [`PlutusVerifyingKey`] = `Constr 0 [alpha: 48 B, beta: 96 B, gamma: 96 B, delta: 96 B,
//!   ic: List<48 B>]` (`len(ic) = 9`);
//! * [`H2CHint`] = `Constr 0 [counter, skips: List<Int>, x, x2, y2, x4, y4, x8, y8]`;
//! * [`Attestation`] = `Constr 0 [survey_tx_id: 32 B, survey_index, issuer: 32 B, voter: 28 B,
//!   today, nullifier, h2c: H2CHint, proof_a: 48 B, proof_b: 96 B, proof_c: 48 B]`;
//! * the `pop_attest` withdraw redeemer = `List<Attestation>` (non-empty), see
//!   [`redeemer_to_plutus`].
//!
//! **Files for cardano-cli.** [`PlutusData::write_json_file`] (detailed schema, for
//! `--tx-out-inline-datum-file`, `--mint-redeemer-file`, `--withdrawal-redeemer-file`) and
//! [`PlutusData::write_cbor_file`] (binary CBOR, for the `--…-cbor-file` variants);
//! [`PlutusData::read_file`] reads either. Every record also has `to_cbor`, `to_cbor_hex` and
//! `to_json_detailed` through [`ToPlutusData`].

use std::path::Path;

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{ToPrimitive, Zero};

use crate::consts::{q, ASSET_NAME_LEN, KEY_HASH_LEN, MAX_SURVEY_INDEX, NUM_PUBLIC_INPUTS};
use crate::groth16::{proof_from_parts, proof_to_parts, vk_from_parts, vk_to_parts, Proof, VerifyingKey};
use crate::h2c::H2CHint;
use crate::issuance::IssuerPublic;
use crate::{PopError, Result};

/// A Plutus `Data` value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PlutusData {
    /// `Constr i fields`.
    Constr(u64, Vec<PlutusData>),
    Map(Vec<(PlutusData, PlutusData)>),
    List(Vec<PlutusData>),
    Int(BigInt),
    Bytes(Vec<u8>),
}

fn perr(msg: impl Into<String>) -> PopError {
    PopError::Plutus(msg.into())
}

impl PlutusData {
    pub fn int<T: Into<BigInt>>(v: T) -> Self {
        PlutusData::Int(v.into())
    }

    pub fn biguint(v: &BigUint) -> Self {
        PlutusData::Int(BigInt::from_biguint(Sign::Plus, v.clone()))
    }

    pub fn bytes(b: &[u8]) -> Self {
        PlutusData::Bytes(b.to_vec())
    }

    pub fn constr(i: u64, fields: Vec<PlutusData>) -> Self {
        PlutusData::Constr(i, fields)
    }

    // ---------------------------------------------------------------- accessors

    /// The fields of `Constr i`, checking the constructor index and the arity.
    pub fn as_constr(&self, index: u64, arity: usize) -> Result<&[PlutusData]> {
        match self {
            PlutusData::Constr(i, fs) if *i == index && fs.len() == arity => Ok(fs),
            PlutusData::Constr(i, fs) => {
                Err(perr(format!("expected Constr {index} with {arity} fields, got Constr {i} with {}", fs.len())))
            }
            _ => Err(perr(format!("expected Constr {index}, got {}", self.kind()))),
        }
    }

    pub fn as_int(&self) -> Result<&BigInt> {
        match self {
            PlutusData::Int(i) => Ok(i),
            _ => Err(perr(format!("expected Int, got {}", self.kind()))),
        }
    }

    /// A non-negative integer.
    pub fn as_biguint(&self) -> Result<BigUint> {
        self.as_int()?.to_biguint().ok_or_else(|| perr("expected a non-negative Int"))
    }

    pub fn as_u64(&self) -> Result<u64> {
        self.as_int()?.to_u64().ok_or_else(|| perr("Int out of u64 range"))
    }

    pub fn as_bytes(&self) -> Result<&[u8]> {
        match self {
            PlutusData::Bytes(b) => Ok(b),
            _ => Err(perr(format!("expected ByteArray, got {}", self.kind()))),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub fn as_array<const N: usize>(&self) -> Result<[u8; N]> {
        let b = self.as_bytes()?;
        b.try_into().map_err(|_| perr(format!("expected {N} bytes, got {}", b.len())))
    }

    pub fn as_list(&self) -> Result<&[PlutusData]> {
        match self {
            PlutusData::List(xs) => Ok(xs),
            _ => Err(perr(format!("expected List, got {}", self.kind()))),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            PlutusData::Constr(..) => "Constr",
            PlutusData::Map(_) => "Map",
            PlutusData::List(_) => "List",
            PlutusData::Int(_) => "Int",
            PlutusData::Bytes(_) => "ByteArray",
        }
    }

    // ---------------------------------------------------------------- CBOR

    /// Canonical CBOR (see the module documentation).
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Hex of [`PlutusData::to_cbor`].
    pub fn to_cbor_hex(&self) -> String {
        hex::encode(self.to_cbor())
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            PlutusData::Constr(i, fields) => {
                if *i < 7 {
                    head(out, 6, 121 + i);
                } else if *i < 128 {
                    head(out, 6, 1280 + i - 7);
                } else {
                    head(out, 6, 102);
                    head(out, 4, 2);
                    head(out, 0, *i);
                }
                encode_list(out, fields);
            }
            PlutusData::Map(kvs) => {
                head(out, 5, kvs.len() as u64);
                for (k, v) in kvs {
                    k.encode(out);
                    v.encode(out);
                }
            }
            PlutusData::List(xs) => encode_list(out, xs),
            PlutusData::Int(i) => encode_int(out, i),
            PlutusData::Bytes(b) => encode_bytes(out, b),
        }
    }

    /// Decodes one data item; the whole input must be consumed.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder { b: bytes, pos: 0 };
        let v = d.data(0)?;
        if d.pos != bytes.len() {
            return Err(perr(format!("{} trailing bytes after the data item", bytes.len() - d.pos)));
        }
        Ok(v)
    }

    /// Decodes hex-encoded CBOR.
    pub fn from_cbor_hex(h: &str) -> Result<Self> {
        Self::from_cbor(&hex::decode(h.trim()).map_err(|e| perr(format!("bad hex: {e}")))?)
    }

    // ---------------------------------------------------------------- JSON

    /// The cardano-cli detailed JSON schema (compact, one line).
    pub fn to_json_detailed(&self) -> String {
        let mut s = String::new();
        self.write_json(&mut s);
        s
    }

    fn write_json(&self, s: &mut String) {
        match self {
            PlutusData::Constr(i, fs) => {
                s.push_str(&format!("{{\"constructor\":{i},\"fields\":["));
                for (k, f) in fs.iter().enumerate() {
                    if k > 0 {
                        s.push(',');
                    }
                    f.write_json(s);
                }
                s.push_str("]}");
            }
            PlutusData::Map(kvs) => {
                s.push_str("{\"map\":[");
                for (n, (k, v)) in kvs.iter().enumerate() {
                    if n > 0 {
                        s.push(',');
                    }
                    s.push_str("{\"k\":");
                    k.write_json(s);
                    s.push_str(",\"v\":");
                    v.write_json(s);
                    s.push('}');
                }
                s.push_str("]}");
            }
            PlutusData::List(xs) => {
                s.push_str("{\"list\":[");
                for (k, x) in xs.iter().enumerate() {
                    if k > 0 {
                        s.push(',');
                    }
                    x.write_json(s);
                }
                s.push_str("]}");
            }
            PlutusData::Int(i) => s.push_str(&format!("{{\"int\":{i}}}")),
            PlutusData::Bytes(b) => s.push_str(&format!("{{\"bytes\":\"{}\"}}", hex::encode(b))),
        }
    }

    /// Writes the cardano-cli detailed JSON schema to `path` (atomically, with a trailing
    /// newline): the form `--tx-out-inline-datum-file`, `--mint-redeemer-file` and
    /// `--withdrawal-redeemer-file` read.
    pub fn write_json_file(&self, path: &Path) -> Result<()> {
        crate::files::write_atomic(path, (self.to_json_detailed() + "\n").as_bytes(), false)
    }

    /// Writes the binary canonical CBOR to `path` (atomically): the form the `--…-cbor-file`
    /// options of cardano-cli read (`--tx-out-inline-datum-cbor-file`, `--mint-redeemer-cbor-file`,
    /// `--withdrawal-redeemer-cbor-file`, `hash-script-data --script-data-cbor-file`).
    pub fn write_cbor_file(&self, path: &Path) -> Result<()> {
        crate::files::write_atomic(path, &self.to_cbor(), false)
    }

    /// Reads a file written by [`PlutusData::write_json_file`] or [`PlutusData::write_cbor_file`]:
    /// detailed JSON if the first non-whitespace byte is `{` (no CBOR data item starts with it:
    /// `0x7b` is a text string), binary CBOR otherwise.
    pub fn read_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| PopError::in_file(path, e.into()))?;
        let parsed = match bytes.iter().find(|b| !b.is_ascii_whitespace()) {
            Some(b'{') => std::str::from_utf8(&bytes).map_err(|e| perr(format!("JSON: {e}"))).and_then(Self::from_json_detailed),
            _ => Self::from_cbor(&bytes),
        };
        parsed.map_err(|e| PopError::in_file(path, e))
    }

    /// Parses the detailed JSON schema (integers of any size are read exactly).
    pub fn from_json_detailed(s: &str) -> Result<Self> {
        let mut p = JsonParser { s: s.as_bytes(), pos: 0 };
        let v = p.value(0)?;
        p.ws();
        if p.pos != p.s.len() {
            return Err(perr("trailing characters after the JSON value"));
        }
        Self::from_json_value(&v)
    }

    fn from_json_value(v: &Json) -> Result<Self> {
        let Json::Object(kv) = v else { return Err(perr("detailed schema: expected an object")) };
        let get = |k: &str| kv.iter().find(|(key, _)| key == k).map(|(_, v)| v);
        if kv.len() == 2 {
            if let (Some(Json::Number(c)), Some(Json::Array(fs))) = (get("constructor"), get("fields")) {
                let c = c.parse::<u64>().map_err(|_| perr("constructor must be a u64"))?;
                return Ok(PlutusData::Constr(c, fs.iter().map(Self::from_json_value).collect::<Result<_>>()?));
            }
        }
        if kv.len() != 1 {
            return Err(perr("detailed schema: unexpected keys"));
        }
        match (kv[0].0.as_str(), &kv[0].1) {
            ("int", Json::Number(n)) => Ok(PlutusData::Int(n.parse::<BigInt>().map_err(|_| perr("int: not an integer"))?)),
            ("bytes", Json::String(h)) => Ok(PlutusData::Bytes(hex::decode(h).map_err(|e| perr(format!("bytes: {e}")))?)),
            ("list", Json::Array(xs)) => Ok(PlutusData::List(xs.iter().map(Self::from_json_value).collect::<Result<_>>()?)),
            ("map", Json::Array(xs)) => {
                let mut kvs = Vec::with_capacity(xs.len());
                for e in xs {
                    let Json::Object(o) = e else { return Err(perr("map entries must be objects")) };
                    let k = o.iter().find(|(key, _)| key == "k").ok_or_else(|| perr("map entry without k"))?;
                    let v = o.iter().find(|(key, _)| key == "v").ok_or_else(|| perr("map entry without v"))?;
                    if o.len() != 2 {
                        return Err(perr("map entries have exactly k and v"));
                    }
                    kvs.push((Self::from_json_value(&k.1)?, Self::from_json_value(&v.1)?));
                }
                Ok(PlutusData::Map(kvs))
            }
            (k, _) => Err(perr(format!("detailed schema: unexpected key {k:?}"))),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CBOR primitives
// ---------------------------------------------------------------------------------------------

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 1 << 8 {
        out.push(m | 24);
        out.push(n as u8);
    } else if n < 1 << 16 {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < 1 << 32 {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode_bytes(out: &mut Vec<u8>, b: &[u8]) {
    if b.len() <= 64 {
        head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    } else {
        out.push(0x5f);
        for chunk in b.chunks(64) {
            head(out, 2, chunk.len() as u64);
            out.extend_from_slice(chunk);
        }
        out.push(0xff);
    }
}

fn encode_list(out: &mut Vec<u8>, xs: &[PlutusData]) {
    if xs.is_empty() {
        out.push(0x80);
    } else {
        out.push(0x9f);
        for x in xs {
            x.encode(out);
        }
        out.push(0xff);
    }
}

fn encode_int(out: &mut Vec<u8>, i: &BigInt) {
    let two64 = BigInt::from(1u128 << 64);
    if i.sign() != Sign::Minus {
        if i < &two64 {
            head(out, 0, i.to_u64().expect("< 2^64"));
        } else {
            out.push(0xc2);
            encode_bytes(out, &i.magnitude().to_bytes_be());
        }
    } else {
        // n = −1 − i ≥ 0
        let n: BigInt = -i - 1;
        if n < two64 {
            head(out, 1, n.to_u64().expect("< 2^64"));
        } else {
            out.push(0xc3);
            encode_bytes(out, &n.magnitude().to_bytes_be());
        }
    }
}

const MAX_DEPTH: usize = 256;

struct Decoder<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or_else(|| perr("unexpected end of CBOR"))?;
        self.pos += 1;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() - self.pos < n {
            return Err(perr("unexpected end of CBOR"));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads an initial byte; returns `(major, argument)`, the argument `None` for indefinite
    /// length (additional info 31).
    fn header(&mut self) -> Result<(u8, Option<u64>)> {
        let ib = self.byte()?;
        let (major, info) = (ib >> 5, ib & 0x1f);
        let arg = match info {
            0..=23 => Some(info as u64),
            24 => Some(self.byte()? as u64),
            25 => Some(u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64),
            26 => Some(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64),
            27 => Some(u64::from_be_bytes(self.take(8)?.try_into().unwrap())),
            31 => None,
            _ => return Err(perr(format!("reserved CBOR additional info {info}"))),
        };
        Ok((major, arg))
    }

    fn peek_break(&self) -> bool {
        self.b.get(self.pos) == Some(&0xff)
    }

    fn byte_string(&mut self, arg: Option<u64>) -> Result<Vec<u8>> {
        match arg {
            Some(n) => Ok(self.take(usize::try_from(n).map_err(|_| perr("length overflow"))?)?.to_vec()),
            None => {
                let mut out = Vec::new();
                while !self.peek_break() {
                    let (major, n) = self.header()?;
                    let n = n.ok_or_else(|| perr("nested indefinite byte string"))?;
                    if major != 2 {
                        return Err(perr("indefinite byte string chunk is not a byte string"));
                    }
                    out.extend_from_slice(self.take(usize::try_from(n).map_err(|_| perr("length overflow"))?)?);
                }
                self.pos += 1; // break
                Ok(out)
            }
        }
    }

    fn items(&mut self, arg: Option<u64>, depth: usize) -> Result<Vec<PlutusData>> {
        let mut xs = Vec::new();
        match arg {
            Some(n) => {
                for _ in 0..n {
                    xs.push(self.data(depth + 1)?);
                }
            }
            None => {
                while !self.peek_break() {
                    xs.push(self.data(depth + 1)?);
                }
                self.pos += 1;
            }
        }
        Ok(xs)
    }

    fn list(&mut self, depth: usize) -> Result<Vec<PlutusData>> {
        let (major, arg) = self.header()?;
        if major != 4 {
            return Err(perr("constructor fields must be an array"));
        }
        self.items(arg, depth)
    }

    fn data(&mut self, depth: usize) -> Result<PlutusData> {
        if depth > MAX_DEPTH {
            return Err(perr("CBOR nesting too deep"));
        }
        let (major, arg) = self.header()?;
        match major {
            0 => Ok(PlutusData::Int(BigInt::from(arg.ok_or_else(|| perr("indefinite integer"))?))),
            1 => Ok(PlutusData::Int(-BigInt::from(arg.ok_or_else(|| perr("indefinite integer"))?) - 1)),
            2 => Ok(PlutusData::Bytes(self.byte_string(arg)?)),
            4 => Ok(PlutusData::List(self.items(arg, depth)?)),
            5 => {
                let mut kvs = Vec::new();
                match arg {
                    Some(n) => {
                        for _ in 0..n {
                            let k = self.data(depth + 1)?;
                            let v = self.data(depth + 1)?;
                            kvs.push((k, v));
                        }
                    }
                    None => {
                        while !self.peek_break() {
                            let k = self.data(depth + 1)?;
                            let v = self.data(depth + 1)?;
                            kvs.push((k, v));
                        }
                        self.pos += 1;
                    }
                }
                Ok(PlutusData::Map(kvs))
            }
            6 => {
                let tag = arg.ok_or_else(|| perr("indefinite tag"))?;
                match tag {
                    2 | 3 => {
                        let (m, a) = self.header()?;
                        if m != 2 {
                            return Err(perr("bignum tag must wrap a byte string"));
                        }
                        let n = BigInt::from_bytes_be(Sign::Plus, &self.byte_string(a)?);
                        Ok(PlutusData::Int(if tag == 2 { n } else { -n - 1 }))
                    }
                    121..=127 => Ok(PlutusData::Constr(tag - 121, self.list(depth)?)),
                    1280..=1400 => Ok(PlutusData::Constr(tag - 1280 + 7, self.list(depth)?)),
                    102 => {
                        let (m, a) = self.header()?;
                        if m != 4 || a != Some(2) {
                            return Err(perr("tag 102 must wrap a 2-element array"));
                        }
                        let (mi, i) = self.header()?;
                        if mi != 0 {
                            return Err(perr("tag 102 constructor index must be an unsigned integer"));
                        }
                        let i = i.ok_or_else(|| perr("indefinite integer"))?;
                        Ok(PlutusData::Constr(i, self.list(depth)?))
                    }
                    _ => Err(perr(format!("unsupported CBOR tag {tag}"))),
                }
            }
            _ => Err(perr(format!("CBOR major type {major} is not Plutus Data"))),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (keeps integers exact)
// ---------------------------------------------------------------------------------------------

enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    String(String),
    /// The literal text of an integer.
    Number(String),
    Other,
}

struct JsonParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.s.len() && matches!(self.s[self.pos], b' ' | b'\n' | b'\r' | b'\t') {
            self.pos += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        self.ws();
        if self.s.get(self.pos) != Some(&c) {
            return Err(perr(format!("JSON: expected '{}' at byte {}", c as char, self.pos)));
        }
        self.pos += 1;
        Ok(())
    }

    fn string(&mut self) -> Result<String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.pos).ok_or_else(|| perr("JSON: unterminated string"))?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.s.get(self.pos).ok_or_else(|| perr("JSON: bad escape"))?;
                    self.pos += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        _ => return Err(perr("JSON: unsupported escape")),
                    }
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| perr("JSON: invalid UTF-8"))
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > MAX_DEPTH {
            return Err(perr("JSON nesting too deep"));
        }
        self.ws();
        match self.s.get(self.pos).copied() {
            Some(b'{') => {
                self.pos += 1;
                let mut kv = Vec::new();
                self.ws();
                if self.s.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Json::Object(kv));
                }
                loop {
                    let k = self.string()?;
                    self.expect(b':')?;
                    let v = self.value(depth + 1)?;
                    kv.push((k, v));
                    self.ws();
                    match self.s.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Object(kv));
                        }
                        _ => return Err(perr("JSON: expected ',' or '}'")),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut xs = Vec::new();
                self.ws();
                if self.s.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Json::Array(xs));
                }
                loop {
                    xs.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Array(xs));
                        }
                        _ => return Err(perr("JSON: expected ',' or ']'")),
                    }
                }
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(c) if c == b'-' || c.is_ascii_digit() => {
                let start = self.pos;
                self.pos += 1;
                while self.pos < self.s.len() && self.s[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if matches!(self.s.get(self.pos), Some(b'.' | b'e' | b'E')) {
                    return Err(perr("JSON: only integers are supported"));
                }
                Ok(Json::Number(String::from_utf8(self.s[start..self.pos].to_vec()).expect("ascii")))
            }
            Some(_) => {
                for lit in [&b"true"[..], b"false", b"null"] {
                    if self.s[self.pos..].starts_with(lit) {
                        self.pos += lit.len();
                        return Ok(Json::Other);
                    }
                }
                Err(perr(format!("JSON: unexpected character at byte {}", self.pos)))
            }
            None => Err(perr("JSON: unexpected end")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Typed records
// ---------------------------------------------------------------------------------------------

/// Conversion into Plutus Data, with the encodings cardano-cli and Aiken take.
pub trait ToPlutusData {
    fn to_plutus_data(&self) -> PlutusData;

    /// Canonical CBOR ([`PlutusData::to_cbor`]): Aiken's `serialise_data`, cardano-cli's
    /// `--…-cbor-file` contents.
    fn to_cbor(&self) -> Vec<u8> {
        self.to_plutus_data().to_cbor()
    }

    /// Hex of [`ToPlutusData::to_cbor`] (the argument form of `aiken blueprint apply`).
    fn to_cbor_hex(&self) -> String {
        self.to_plutus_data().to_cbor_hex()
    }

    /// The cardano-cli detailed JSON schema ([`PlutusData::to_json_detailed`]).
    fn to_json_detailed(&self) -> String {
        self.to_plutus_data().to_json_detailed()
    }
}

/// Strict conversion from Plutus Data (constructor indices, arities, types and byte-string
/// lengths are checked; value ranges are checked by the types' `validate` methods).
pub trait FromPlutusData: Sized {
    fn from_plutus_data(d: &PlutusData) -> Result<Self>;
}

/// A transaction output reference (Plutus V3 `TxOutRef`): `Constr 0 [B txid, I idx]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct OutputReference {
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub transaction_id: [u8; 32],
    pub output_index: u64,
}

impl ToPlutusData for OutputReference {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(0, vec![PlutusData::bytes(&self.transaction_id), PlutusData::int(self.output_index)])
    }
}

impl FromPlutusData for OutputReference {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        let f = d.as_constr(0, 2)?;
        Ok(OutputReference { transaction_id: f[0].as_array()?, output_index: f[1].as_u64()? })
    }
}

impl OutputReference {
    /// The issuer NFT asset name minted when registering with this seed (SPEC §6.1).
    pub fn issuer_asset_name(&self) -> Result<[u8; 32]> {
        crate::encoding::issuer_asset_name(&self.transaction_id, self.output_index)
    }
}

/// The issuer registry datum (SPEC §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerDatum {
    pub ipk_x: BigUint,
    pub ipk_y: BigUint,
    pub prf_base_x: BigUint,
    pub prf_base_y: BigUint,
    /// Root of the issuer's revocation list (phase 2; 0 until then).
    pub revocation_root: BigUint,
    /// Payment key hash of the issuer's admin key (28 bytes).
    pub admin: Vec<u8>,
    /// Free-form issuer information.
    pub info: Vec<u8>,
}

impl IssuerDatum {
    /// The datum for an issuer: `ipk` and `H(ipk)` as canonical integers, `revocation_root = 0`.
    pub fn new(issuer: &IssuerPublic, admin: &[u8; KEY_HASH_LEN], info: &[u8]) -> Self {
        use crate::encoding::fq_to_biguint;
        IssuerDatum {
            ipk_x: fq_to_biguint(&issuer.pk.x),
            ipk_y: fq_to_biguint(&issuer.pk.y),
            prf_base_x: fq_to_biguint(&issuer.prf_base.x),
            prf_base_y: fq_to_biguint(&issuer.prf_base.y),
            revocation_root: BigUint::zero(),
            admin: admin.to_vec(),
            info: info.to_vec(),
        }
    }

    /// The on-chain checks: integers in `[0, q)` and `len(admin) = 28` (SPEC §6.1 Register).
    pub fn validate(&self) -> Result<()> {
        for (name, v) in [
            ("ipk_x", &self.ipk_x),
            ("ipk_y", &self.ipk_y),
            ("prf_base_x", &self.prf_base_x),
            ("prf_base_y", &self.prf_base_y),
            ("revocation_root", &self.revocation_root),
        ] {
            if v >= q() {
                return Err(perr(format!("{name} >= q")));
            }
        }
        if self.admin.len() != KEY_HASH_LEN {
            return Err(perr(format!("admin must be {KEY_HASH_LEN} bytes")));
        }
        Ok(())
    }

    /// The off-chain trust check of a registry datum: the datum passes the on-chain range checks
    /// ([`IssuerDatum::validate`]), `ipk` is a non-identity point of the prime-order subgroup,
    /// and `(prf_base_x, prf_base_y) = H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` exactly.
    /// Returns the issuer's public identity.
    ///
    /// The base matters for one nullifier per credential and survey: the circuit accepts any
    /// on-curve base as `H(ipk)` (see [`crate::circuit`]), so an entry whose `prf_base` were
    /// anything else would let *every* holder of the issuer attest again with a different
    /// nullifier, e.g. `prf_base = −H(ipk)` (key `−K`, nullifier `q − N`) or `[r]·H(ipk)` (key
    /// `K/r`); such bases are public and lie in the prime-order subgroup. Since SPEC v1.1 the
    /// registry script refuses such entries at `Register`, from a hint for `H(ipk)` (SPEC §6.1;
    /// [`crate::registry::check_register_datum`] is the native mirror), and `Update` keeps the
    /// base fixed. For datums of the accepted registry this check is therefore **defence in
    /// depth** (a faulty or unaccepted registry script, data from an untrusted indexer); it also
    /// checks what the chain does not: that `ipk` is in the prime-order subgroup (the chain
    /// refuses only keys of small order, SPEC v1.2 §6.1), which rejects the twin `(ipk_x, −ipk_y)`
    /// and the mixed-order keys that the registry accepts (harmless there: the circuit binds
    /// `ipk_x` only). Whether the entry belongs to the issuer is a separate question:
    /// [`IssuerDatum::authorization_ok`].
    pub fn issuer_public(&self) -> Result<IssuerPublic> {
        use crate::encoding::{fq_from_biguint, is_valid_subgroup_point};
        self.validate()?;
        let pk = crate::JubjubAffine::new_unchecked(fq_from_biguint(&self.ipk_x)?, fq_from_biguint(&self.ipk_y)?);
        let prf_base = crate::JubjubAffine::new_unchecked(fq_from_biguint(&self.prf_base_x)?, fq_from_biguint(&self.prf_base_y)?);
        if !is_valid_subgroup_point(&pk) {
            return Err(perr("ipk is not a non-identity point of the prime-order subgroup"));
        }
        let issuer = IssuerPublic { version: 1, pk, prf_base };
        issuer.check()?;
        Ok(issuer)
    }

    /// Whether `info` is the issuer's authorization of this entry (SPEC §3.1, §8 rule 5): the
    /// zkbk Schnorr signature under `(ipk_x, ipk_y)` on `T_AUTH ‖ asset_name ‖ admin`, where
    /// `asset_name` is the entry's NFT name ([`crate::registry::verify_issuer_authorization`]).
    /// Registration is permissionless and does not bind `admin` to `ipk`; an unauthorized entry
    /// may be squatted (its admin could close it), so survey creators should list only
    /// authorized entries and the tally reports this per entry.
    pub fn authorization_ok(&self, asset_name: &[u8; ASSET_NAME_LEN]) -> bool {
        use crate::encoding::fq_from_biguint;
        let Ok(admin) = <[u8; KEY_HASH_LEN]>::try_from(self.admin.as_slice()) else {
            return false;
        };
        let (Ok(x), Ok(y)) = (fq_from_biguint(&self.ipk_x), fq_from_biguint(&self.ipk_y)) else {
            return false;
        };
        crate::registry::verify_issuer_authorization(&crate::JubjubAffine::new_unchecked(x, y), asset_name, &admin, &self.info)
    }
}

impl ToPlutusData for IssuerDatum {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(
            0,
            vec![
                PlutusData::biguint(&self.ipk_x),
                PlutusData::biguint(&self.ipk_y),
                PlutusData::biguint(&self.prf_base_x),
                PlutusData::biguint(&self.prf_base_y),
                PlutusData::biguint(&self.revocation_root),
                PlutusData::bytes(&self.admin),
                PlutusData::bytes(&self.info),
            ],
        )
    }
}

impl FromPlutusData for IssuerDatum {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        let f = d.as_constr(0, 7)?;
        Ok(IssuerDatum {
            ipk_x: f[0].as_biguint()?,
            ipk_y: f[1].as_biguint()?,
            prf_base_x: f[2].as_biguint()?,
            prf_base_y: f[3].as_biguint()?,
            revocation_root: f[4].as_biguint()?,
            admin: f[5].as_bytes()?.to_vec(),
            info: f[6].as_bytes()?.to_vec(),
        })
    }
}

/// The `issuer_registry` mint redeemer (SPEC §6.1).
// `Register` carries a hint (~0.2 kB) and `Retire` nothing; the enum mirrors the on-chain record
// and is built once per transaction, so boxing the hint would only complicate its use.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryMint {
    /// `Constr 0 [seed, prf_hint]`: mint the entry's NFT `B256(T_ASSET ‖ seed.transaction_id ‖
    /// BE2(seed.output_index))`; `prf_hint` proves the datum's `prf_base = H(ipk)` (SPEC v1.1).
    Register { seed: OutputReference, prf_hint: H2CHint },
    /// `Constr 1 []`: burn only.
    Retire,
}

impl RegistryMint {
    /// `Register { seed, prf_hint }` for `issuer`, with the hint of `H(ipk)`
    /// ([`IssuerPublic::prf_hint`]; errors if `issuer.prf_base` is not `H(ipk)`).
    /// [`crate::registry::Registration::new`] builds it together with the datum.
    pub fn register(seed: OutputReference, issuer: &IssuerPublic) -> Result<Self> {
        Ok(RegistryMint::Register { seed, prf_hint: issuer.prf_hint()? })
    }
}

impl ToPlutusData for RegistryMint {
    fn to_plutus_data(&self) -> PlutusData {
        match self {
            RegistryMint::Register { seed, prf_hint } => PlutusData::constr(0, vec![seed.to_plutus_data(), prf_hint.to_plutus_data()]),
            RegistryMint::Retire => PlutusData::constr(1, vec![]),
        }
    }
}

impl FromPlutusData for RegistryMint {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        match d {
            PlutusData::Constr(0, _) => {
                let f = d.as_constr(0, 2)?;
                Ok(RegistryMint::Register { seed: OutputReference::from_plutus_data(&f[0])?, prf_hint: H2CHint::from_plutus_data(&f[1])? })
            }
            PlutusData::Constr(1, _) => {
                d.as_constr(1, 0)?;
                Ok(RegistryMint::Retire)
            }
            _ => Err(perr("RegistryMint: expected Constr 0 or 1")),
        }
    }
}

/// The `issuer_registry` spend redeemer (SPEC §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrySpend {
    Update,
    Close,
}

impl ToPlutusData for RegistrySpend {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(if *self == RegistrySpend::Update { 0 } else { 1 }, vec![])
    }
}

impl FromPlutusData for RegistrySpend {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        match d {
            PlutusData::Constr(0, f) if f.is_empty() => Ok(RegistrySpend::Update),
            PlutusData::Constr(1, f) if f.is_empty() => Ok(RegistrySpend::Close),
            _ => Err(perr("RegistrySpend: expected Constr 0 [] or Constr 1 []")),
        }
    }
}

/// The two parameters of `pop_attest` (SPEC §6.2) in application order, as CBOR hex for
/// `aiken blueprint apply`: `registry_policy` (a `ByteArray` of 28 bytes, i.e. `581c ‖ policy`)
/// and `vk` ([`PlutusVerifyingKey`]).
pub fn pop_attest_params_cbor_hex(registry_policy: &[u8; crate::consts::POLICY_ID_LEN], vk: &VerifyingKey) -> [String; 2] {
    [PlutusData::bytes(registry_policy).to_cbor_hex(), PlutusVerifyingKey::from_vk(vk).to_cbor_hex()]
}

/// The verifying key as the `pop_attest` parameter (SPEC §6.2): compressed points. Its CBOR
/// ([`ToPlutusData::to_cbor_hex`]) is the `vk` argument of `aiken blueprint apply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlutusVerifyingKey {
    pub alpha: [u8; 48],
    pub beta: [u8; 96],
    pub gamma: [u8; 96],
    pub delta: [u8; 96],
    pub ic: Vec<[u8; 48]>,
}

impl PlutusVerifyingKey {
    pub fn from_vk(vk: &VerifyingKey) -> Self {
        let (alpha, beta, gamma, delta, ic) = vk_to_parts(vk);
        PlutusVerifyingKey { alpha, beta, gamma, delta, ic }
    }

    /// The arkworks key (points validated); requires `len(ic) = 9`.
    pub fn to_vk(&self) -> Result<VerifyingKey> {
        if self.ic.len() != NUM_PUBLIC_INPUTS + 1 {
            return Err(perr(format!("ic must have {} points", NUM_PUBLIC_INPUTS + 1)));
        }
        let ic: Vec<Vec<u8>> = self.ic.iter().map(|p| p.to_vec()).collect();
        vk_from_parts(&self.alpha, &self.beta, &self.gamma, &self.delta, &ic)
    }
}

impl ToPlutusData for PlutusVerifyingKey {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(
            0,
            vec![
                PlutusData::bytes(&self.alpha),
                PlutusData::bytes(&self.beta),
                PlutusData::bytes(&self.gamma),
                PlutusData::bytes(&self.delta),
                PlutusData::List(self.ic.iter().map(|p| PlutusData::bytes(p)).collect()),
            ],
        )
    }
}

impl FromPlutusData for PlutusVerifyingKey {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        let f = d.as_constr(0, 5)?;
        Ok(PlutusVerifyingKey {
            alpha: f[0].as_array()?,
            beta: f[1].as_array()?,
            gamma: f[2].as_array()?,
            delta: f[3].as_array()?,
            ic: f[4].as_list()?.iter().map(|p| p.as_array()).collect::<Result<_>>()?,
        })
    }
}

impl ToPlutusData for H2CHint {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(
            0,
            vec![
                PlutusData::int(self.counter),
                PlutusData::List(self.skips.iter().map(PlutusData::biguint).collect()),
                PlutusData::biguint(&self.x),
                PlutusData::biguint(&self.x2),
                PlutusData::biguint(&self.y2),
                PlutusData::biguint(&self.x4),
                PlutusData::biguint(&self.y4),
                PlutusData::biguint(&self.x8),
                PlutusData::biguint(&self.y8),
            ],
        )
    }
}

/// `v mod q` in `[0, q)` for any integer `v` (floored modulo, so negative `v` map to `q − (|v| mod
/// q)` or `0`).
fn reduce_mod_q(v: &BigInt) -> BigUint {
    use num_integer::Integer;
    let qi = BigInt::from_biguint(Sign::Plus, q().clone());
    v.mod_floor(&qi).to_biguint().expect("a floored remainder modulo a positive modulus is non-negative")
}

impl FromPlutusData for H2CHint {
    /// Decodes a hint as `pop_attest` reads it. Every `skips` entry may be **any** integer,
    /// negative or `≥ q` included: SPEC §2.2 sets no range for it and the on-chain check uses only
    /// `skips[c]² mod q` ([`crate::h2c::skip_ok`]), so such a witness is ledger-valid. It is
    /// decoded as its canonical representative `skips[c] mod q`, which passes
    /// [`crate::h2c::verify_hint`] exactly when the original passes on-chain. (Re-encoding such a
    /// hint therefore yields the canonical bytes, not the original ones.) The other fields must be
    /// non-negative integers (every ledger-valid hint has them in `[0, q)`; `counter ≤ 32`).
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        let f = d.as_constr(0, 9)?;
        Ok(H2CHint {
            counter: u32::try_from(f[0].as_u64()?).map_err(|_| perr("counter out of range"))?,
            skips: f[1].as_list()?.iter().map(|s| s.as_int().map(reduce_mod_q)).collect::<Result<_>>()?,
            x: f[2].as_biguint()?,
            x2: f[3].as_biguint()?,
            y2: f[4].as_biguint()?,
            x4: f[5].as_biguint()?,
            y4: f[6].as_biguint()?,
            x8: f[7].as_biguint()?,
            y8: f[8].as_biguint()?,
        })
    }
}

/// One `pop_attest` redeemer entry (SPEC §6.2).
///
/// JSON form (serde): byte strings as hex, `nullifier` and the hint's integers as `BE32` hex
/// (SPEC §2.3): `{"survey_tx_id","survey_index","issuer","voter","today","nullifier","h2c":
/// {"counter","skips":[..],"x","x2","y2","x4","y4","x8","y8"},"proof_a","proof_b","proof_c"}`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Attestation {
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub survey_tx_id: [u8; 32],
    /// `< 65536` (checked by [`Attestation::validate`]).
    pub survey_index: u64,
    /// The registry NFT asset name of the issuer.
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub issuer: [u8; 32],
    /// `kh`, the attested payment key hash.
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub voter: [u8; KEY_HASH_LEN],
    /// Day number, `< 2³²`.
    pub today: u64,
    /// Canonical, `< q`.
    #[serde(with = "crate::encoding::serde_be32")]
    pub nullifier: BigUint,
    pub h2c: H2CHint,
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub proof_a: [u8; 48],
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub proof_b: [u8; 96],
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub proof_c: [u8; 48],
}

impl Attestation {
    /// The range checks of SPEC §6.2 item 2 that concern the redeemer alone.
    pub fn validate(&self) -> Result<()> {
        if self.survey_index >= MAX_SURVEY_INDEX as u64 {
            return Err(perr("survey_index >= 65536"));
        }
        if self.today >= 1 << 32 {
            return Err(perr("today >= 2^32"));
        }
        if &self.nullifier >= q() {
            return Err(perr("nullifier >= q"));
        }
        Ok(())
    }

    /// The proof (points validated).
    pub fn proof(&self) -> Result<Proof> {
        proof_from_parts(&self.proof_a, &self.proof_b, &self.proof_c)
    }

    /// Sets the proof fields from an arkworks proof.
    pub fn set_proof(&mut self, proof: &Proof) {
        let (a, b, c) = proof_to_parts(proof);
        self.proof_a = a;
        self.proof_b = b;
        self.proof_c = c;
    }
}

impl ToPlutusData for Attestation {
    fn to_plutus_data(&self) -> PlutusData {
        PlutusData::constr(
            0,
            vec![
                PlutusData::bytes(&self.survey_tx_id),
                PlutusData::int(self.survey_index),
                PlutusData::bytes(&self.issuer),
                PlutusData::bytes(&self.voter),
                PlutusData::int(self.today),
                PlutusData::biguint(&self.nullifier),
                self.h2c.to_plutus_data(),
                PlutusData::bytes(&self.proof_a),
                PlutusData::bytes(&self.proof_b),
                PlutusData::bytes(&self.proof_c),
            ],
        )
    }
}

impl FromPlutusData for Attestation {
    fn from_plutus_data(d: &PlutusData) -> Result<Self> {
        let f = d.as_constr(0, 10)?;
        Ok(Attestation {
            survey_tx_id: f[0].as_array()?,
            survey_index: f[1].as_u64()?,
            issuer: f[2].as_array()?,
            voter: f[3].as_array()?,
            today: f[4].as_u64()?,
            nullifier: f[5].as_biguint()?,
            h2c: H2CHint::from_plutus_data(&f[6])?,
            proof_a: f[7].as_array()?,
            proof_b: f[8].as_array()?,
            proof_c: f[9].as_array()?,
        })
    }
}

/// The `pop_attest` withdraw redeemer: a non-empty `List<Attestation>`.
pub fn redeemer_to_plutus(entries: &[Attestation]) -> Result<PlutusData> {
    if entries.is_empty() {
        return Err(perr("the redeemer list must be non-empty"));
    }
    Ok(PlutusData::List(entries.iter().map(|e| e.to_plutus_data()).collect()))
}

/// Decodes a `pop_attest` withdraw redeemer.
///
/// The decoder must not reject what `pop_attest` accepts, or a tally built on it would drop
/// ledger-valid attestations (one undecodable entry makes the whole list undecodable). It
/// checks constructor indices and exact arities (as Aiken's typed `expect` decoding does: an
/// Aiken v1.1.24 `expect` on a record rejects extra or missing fields and other constructors),
/// the byte-string lengths and non-negativity of the integer fields, all of which `pop_attest`
/// enforces too (SPEC §6.2 item 2, §2.2), and puts no constraint on `skips` entries, which
/// `pop_attest` does not range-check (see [`H2CHint::from_plutus_data`]). Value ranges are
/// checked separately ([`Attestation::validate`], [`crate::h2c::verify_hint`]).
pub fn redeemer_from_plutus(d: &PlutusData) -> Result<Vec<Attestation>> {
    let xs = d.as_list()?;
    if xs.is_empty() {
        return Err(perr("the redeemer list must be non-empty"));
    }
    xs.iter().map(Attestation::from_plutus_data).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(d: &PlutusData) -> String {
        d.to_cbor_hex()
    }

    #[test]
    fn integer_encoding() {
        assert_eq!(enc(&PlutusData::int(0)), "00");
        assert_eq!(enc(&PlutusData::int(23)), "17");
        assert_eq!(enc(&PlutusData::int(24)), "1818");
        assert_eq!(enc(&PlutusData::int(65535)), "19ffff");
        assert_eq!(enc(&PlutusData::int(u64::MAX)), "1bffffffffffffffff");
        assert_eq!(enc(&PlutusData::int(-1)), "20");
        assert_eq!(enc(&PlutusData::int(-24)), "37");
        // −2^64 is the most negative major-type-1 value
        assert_eq!(enc(&PlutusData::Int(-BigInt::from(1u128 << 64))), "3bffffffffffffffff");
        // 2^64 needs a bignum
        assert_eq!(enc(&PlutusData::Int(BigInt::from(1u128 << 64))), "c249010000000000000000");
        // vectors checked against Aiken builtin.serialise_data (blsprobe cbor.test.ak):
        // q − 1 and −(2^64 + 1)
        assert_eq!(enc(&PlutusData::biguint(&(q() - 1u32))), "c2582073eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000");
        assert_eq!(enc(&PlutusData::Int(-BigInt::from((1u128 << 64) + 1))), "c349010000000000000000");
        // an integer with a > 64-byte magnitude is chunked inside the bignum
        let big = BigInt::from(1u8) << 600u32;
        let e = PlutusData::Int(big.clone()).to_cbor();
        assert_eq!(&e[..2], &[0xc2, 0x5f]);
        assert_eq!(PlutusData::from_cbor(&e).unwrap(), PlutusData::Int(big));
    }

    #[test]
    fn bytes_and_containers() {
        assert_eq!(enc(&PlutusData::bytes(&[])), "40");
        assert_eq!(enc(&PlutusData::bytes(&[0xab; 64])), format!("5840{}", "ab".repeat(64)));
        // 96 bytes: indefinite, chunks of 64 + 32
        assert_eq!(enc(&PlutusData::bytes(&[0xcd; 96])), format!("5f5840{}5820{}ff", "cd".repeat(64), "cd".repeat(32)));
        assert_eq!(enc(&PlutusData::List(vec![])), "80");
        assert_eq!(enc(&PlutusData::List(vec![PlutusData::int(1), PlutusData::int(2)])), "9f0102ff");
        assert_eq!(enc(&PlutusData::constr(0, vec![])), "d87980");
        assert_eq!(enc(&PlutusData::constr(1, vec![PlutusData::int(5)])), "d87a9f05ff");
        assert_eq!(enc(&PlutusData::constr(6, vec![])), "d87f80");
        assert_eq!(enc(&PlutusData::constr(7, vec![])), "d9050080");
        assert_eq!(enc(&PlutusData::constr(127, vec![])), "d9057880");
        assert_eq!(enc(&PlutusData::constr(128, vec![PlutusData::int(1)])), "d8668218809f01ff");
        assert_eq!(enc(&PlutusData::Map(vec![(PlutusData::int(1), PlutusData::bytes(b"a"))])), "a1014161");
        for d in [
            PlutusData::constr(3, vec![PlutusData::List(vec![]), PlutusData::Map(vec![])]),
            PlutusData::constr(200, vec![PlutusData::bytes(&[1; 200])]),
            PlutusData::constr(9, vec![PlutusData::int(-5), PlutusData::Int(-(BigInt::from(1u8) << 100u32))]),
        ] {
            assert_eq!(PlutusData::from_cbor(&d.to_cbor()).unwrap(), d);
            assert_eq!(PlutusData::from_json_detailed(&d.to_json_detailed()).unwrap(), d);
        }
    }

    #[test]
    fn lenient_decoding() {
        // definite list / definite constructor fields / definite long byte string decode too
        assert_eq!(PlutusData::from_cbor_hex("820102").unwrap(), PlutusData::List(vec![PlutusData::int(1), PlutusData::int(2)]));
        assert_eq!(PlutusData::from_cbor_hex("d8798105").unwrap(), PlutusData::constr(0, vec![PlutusData::int(5)]));
        let long = format!("5841{}", "ee".repeat(65));
        assert_eq!(PlutusData::from_cbor_hex(&long).unwrap(), PlutusData::bytes(&[0xee; 65]));
        // indefinite map
        assert_eq!(PlutusData::from_cbor_hex("bf0102ff").unwrap(), PlutusData::Map(vec![(PlutusData::int(1), PlutusData::int(2))]));
        // errors
        assert!(PlutusData::from_cbor_hex("").is_err());
        assert!(PlutusData::from_cbor_hex("0001").is_err(), "trailing bytes");
        assert!(PlutusData::from_cbor_hex("60").is_err(), "text strings are not Plutus Data");
        assert!(PlutusData::from_cbor_hex("d87b").is_err());
        assert!(PlutusData::from_cbor_hex("5f4101").is_err(), "unterminated");
    }

    /// The VK record CBOR produced by the research probe's encoder (`plutus_data.py`), which an
    /// Aiken test showed byte-identical to `builtin.serialise_data` of the same record (in
    /// `docs/research-probe/aiken-toolchain/`: `vk_vote.cbor.hex`, `blsprobe/lib/blsprobe/cbor.test.ak`).
    #[test]
    fn vk_record_matches_aiken_serialise_data() {
        let hex = "d8799f58308566c49f2dfde75a58e2b02c6f07a650b69eb8e3f78ef986985a240a296afde660109cc486d0b2943ba74f8bdd5cd7345f5840893271f2558c4308b591d796952d8a123879593ad8ea6d522e29f19b1a12d81965f855752fdbfece033b90937fea27a916c61d7f30ac9175a02b0a9307be8dc058208f15a08e07bef846236b7889b7b87bb28f2f6f54a512c2ef3c61533432243ec0ff5f584080acd72427711019a5d21dfbaf6fcbc3f7cbe996cdfe366bbe7b41ca69dcc15ede626b188e0417db0e15e59408b488cb18418c718fe2d37d3e073bfd815f23a35820eaaa5f03cb83ed74b677e33b2488d14416c63a88847e69f8d1ce2aaa4173414fff5f58408c0edc6b8b937d82d28821564e1718530d495d88ef8bd1c675592a0afdbf561558f847bc2b7d0f107666f3f7962dd84f0babf93f9f3c80b4ed8943252f27f21f58204a7b4d1359377813b70c965cd7cda588907dbac8c95a4d87de59cc315b38e5dcff9f5830810523fe82744e2de53079ccd096f56749f763be77872bc5c19b0c0191dbb3bba94b9bc1945283e50eae68558a46f65b5830b49f6be4558cf1f43517152f0c715231ea73febc8e4835a7919c5a245e85ab2c52eeab2e61c7b67d18753e4a841250f558308a7545fd4ee6a588433f8526ffe2ad529241b9e680b986ab587b0ad60196eed14b559298831e82ffeb6345c6850e0b9a583099dfb830c48ef1d7c3b06160f82606be2605a9f0c9959459c0af29978c40fa3e44ff291c52ca231238244dc51830bb1f5830a3688563aa0224cec25b91b570e679008b22b9e1859c4f7222a93951bf19c3fcc0507dc4f6ce8192822d4391d433eb345830b8273e5cebb4d3f0cc46fe8c0951f6b0c6bf13e5e7f9f0ebadd0044e54736f8384dbfba6cf655fb8c92a758919ad2f27ffff";
        let d = PlutusData::from_cbor_hex(hex).unwrap();
        assert_eq!(d.to_cbor_hex(), hex, "canonical re-encoding is byte-identical");
        // that probe VK has 5 public inputs (6 ic points); decode the record by hand
        let f = d.as_constr(0, 5).unwrap();
        assert_eq!(f[0].as_bytes().unwrap().len(), 48);
        for g2 in &f[1..4] {
            assert_eq!(g2.as_bytes().unwrap().len(), 96);
        }
        assert_eq!(f[4].as_list().unwrap().len(), 6);
        // rebuilding the same record from its parts gives the same bytes
        let rebuilt = PlutusData::constr(
            0,
            vec![
                PlutusData::bytes(f[0].as_bytes().unwrap()),
                PlutusData::bytes(f[1].as_bytes().unwrap()),
                PlutusData::bytes(f[2].as_bytes().unwrap()),
                PlutusData::bytes(f[3].as_bytes().unwrap()),
                PlutusData::List(f[4].as_list().unwrap().iter().map(|p| PlutusData::bytes(p.as_bytes().unwrap())).collect()),
            ],
        );
        assert_eq!(rebuilt.to_cbor_hex(), hex);
    }

    #[test]
    fn detailed_json_schema() {
        let d = PlutusData::constr(
            0,
            vec![
                PlutusData::biguint(&(q() - 1u32)),
                PlutusData::bytes(&[0xde, 0xad]),
                PlutusData::List(vec![PlutusData::int(-3)]),
                PlutusData::Map(vec![(PlutusData::bytes(b""), PlutusData::int(7))]),
            ],
        );
        let j = d.to_json_detailed();
        assert_eq!(
            j,
            format!(
                "{{\"constructor\":0,\"fields\":[{{\"int\":{}}},{{\"bytes\":\"dead\"}},{{\"list\":[{{\"int\":-3}}]}},{{\"map\":[{{\"k\":{{\"bytes\":\"\"}},\"v\":{{\"int\":7}}}}]}}]}}",
                q() - 1u32
            )
        );
        // serde_json agrees that it is valid JSON
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["constructor"], 0);
        // pretty-printed input with whitespace parses back to the same value (big ints exact)
        let pretty = "{ \"constructor\": 0,\n \"fields\": [ {\"int\": 52435875175126190479447740508185965837690552500527637822603658699938581184512},\n {\"bytes\": \"dead\"}, {\"list\": [{\"int\": -3}]}, {\"map\": [{\"k\": {\"bytes\": \"\"}, \"v\": {\"int\": 7}}]} ] }";
        assert_eq!(PlutusData::from_json_detailed(pretty).unwrap(), d);
        assert!(PlutusData::from_json_detailed("{\"int\": 1.5}").is_err());
        assert!(PlutusData::from_json_detailed("{\"int\": 1, \"bytes\": \"\"}").is_err());
    }

    #[test]
    fn typed_records_roundtrip_and_layout() {
        let seed = OutputReference { transaction_id: [0x11; 32], output_index: 2 };
        assert_eq!(seed.to_plutus_data(), PlutusData::constr(0, vec![PlutusData::bytes(&[0x11; 32]), PlutusData::int(2)]));
        assert_eq!(OutputReference::from_plutus_data(&seed.to_plutus_data()).unwrap(), seed);

        // Register { seed, prf_hint } = Constr 0 [OutputReference, H2CHint] (SPEC v1.1)
        let small_hint = H2CHint {
            counter: 1,
            skips: vec![BigUint::from(9u8)],
            x: BigUint::from(10u8),
            x2: BigUint::from(11u8),
            y2: BigUint::from(12u8),
            x4: BigUint::from(13u8),
            y4: BigUint::from(14u8),
            x8: BigUint::from(15u8),
            y8: BigUint::from(16u8),
        };
        let reg = RegistryMint::Register { seed, prf_hint: small_hint.clone() };
        assert_eq!(enc(&reg.to_plutus_data()), format!("d8799fd8799f5820{}02ffd8799f019f09ff0a0b0c0d0e0f10ffff", "11".repeat(32)));
        assert_eq!(RegistryMint::from_plutus_data(&reg.to_plutus_data()).unwrap(), reg);
        assert_eq!(reg.to_cbor(), reg.to_plutus_data().to_cbor());
        assert_eq!(RegistryMint::from_plutus_data(&PlutusData::from_json_detailed(&reg.to_json_detailed()).unwrap()).unwrap(), reg);
        // the SPEC v1 form Register { seed } (one field) and a hint of the wrong arity are refused
        assert!(RegistryMint::from_plutus_data(&PlutusData::constr(0, vec![seed.to_plutus_data()])).is_err());
        assert!(RegistryMint::from_plutus_data(&PlutusData::constr(0, vec![seed.to_plutus_data(), PlutusData::constr(0, vec![])])).is_err());
        assert_eq!(enc(&RegistryMint::Retire.to_plutus_data()), "d87a80");
        assert_eq!(RegistryMint::from_plutus_data(&RegistryMint::Retire.to_plutus_data()).unwrap(), RegistryMint::Retire);
        assert_eq!(enc(&RegistrySpend::Update.to_plutus_data()), "d87980");
        assert_eq!(enc(&RegistrySpend::Close.to_plutus_data()), "d87a80");
        assert_eq!(RegistrySpend::from_plutus_data(&RegistrySpend::Close.to_plutus_data()).unwrap(), RegistrySpend::Close);
        assert!(RegistrySpend::from_plutus_data(&PlutusData::constr(2, vec![])).is_err());

        let datum = IssuerDatum {
            ipk_x: BigUint::from(1u8),
            ipk_y: BigUint::from(2u8),
            prf_base_x: BigUint::from(3u8),
            prf_base_y: BigUint::from(4u8),
            revocation_root: BigUint::zero(),
            admin: vec![0xaa; 28],
            info: b"x".to_vec(),
        };
        assert_eq!(enc(&datum.to_plutus_data()), format!("d8799f0102030400581c{}4178ff", "aa".repeat(28)));
        assert_eq!(IssuerDatum::from_plutus_data(&datum.to_plutus_data()).unwrap(), datum);
        datum.validate().unwrap();
        let mut bad = datum.clone();
        bad.prf_base_y = q().clone();
        assert!(bad.validate().is_err());
        let mut bad = datum.clone();
        bad.admin.pop();
        assert!(bad.validate().is_err());
        assert!(IssuerDatum::from_plutus_data(&PlutusData::constr(0, vec![PlutusData::int(1)])).is_err());
        // negative integers are rejected by the typed decoder
        let mut neg = datum.to_plutus_data();
        if let PlutusData::Constr(_, f) = &mut neg {
            f[0] = PlutusData::int(-1);
        }
        assert!(IssuerDatum::from_plutus_data(&neg).is_err());

        let hint = small_hint;
        assert_eq!(enc(&hint.to_plutus_data()), "d8799f019f09ff0a0b0c0d0e0f10ff");
        let att = Attestation {
            survey_tx_id: [1; 32],
            survey_index: 0,
            issuer: [2; 32],
            voter: [3; 28],
            today: 20_728,
            nullifier: q() - 1u32,
            h2c: hint,
            proof_a: [4; 48],
            proof_b: [5; 96],
            proof_c: [6; 48],
        };
        let d = att.to_plutus_data();
        assert_eq!(Attestation::from_plutus_data(&d).unwrap(), att);
        att.validate().unwrap();
        let red = redeemer_to_plutus(&[att.clone(), att.clone()]).unwrap();
        assert_eq!(redeemer_from_plutus(&PlutusData::from_cbor(&red.to_cbor()).unwrap()).unwrap(), vec![att.clone(), att.clone()]);
        assert!(redeemer_to_plutus(&[]).is_err());
        let mut bad = att.clone();
        bad.nullifier = q().clone();
        assert!(bad.validate().is_err(), "nullifier + q style values are rejected");
        let mut bad = att.clone();
        bad.today = 1 << 32;
        assert!(bad.validate().is_err());
        let mut bad = att;
        bad.survey_index = 65536;
        assert!(bad.validate().is_err());
    }

    /// The cardano-cli files: detailed JSON and binary CBOR round-trip through
    /// [`PlutusData::read_file`], and errors name the file.
    #[test]
    fn data_files_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pop-core-plutus-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let samples = [
            PlutusData::constr(0, vec![PlutusData::biguint(&(q() - 1u32)), PlutusData::bytes(&[7; 100]), PlutusData::List(vec![])]),
            PlutusData::int(-1), // CBOR 0x20, a whitespace byte: still read as CBOR
            PlutusData::int(10), // CBOR 0x0a
            PlutusData::Map(vec![(PlutusData::int(1), PlutusData::bytes(b"{"))]),
        ];
        for (k, d) in samples.iter().enumerate() {
            let (json, cbor) = (dir.join(format!("{k}.json")), dir.join(format!("{k}.cbor")));
            d.write_json_file(&json).unwrap();
            d.write_cbor_file(&cbor).unwrap();
            assert_eq!(std::fs::read(&cbor).unwrap(), d.to_cbor(), "binary, not hex");
            assert_eq!(std::fs::read_to_string(&json).unwrap(), d.to_json_detailed() + "\n");
            assert_eq!(&PlutusData::read_file(&json).unwrap(), d);
            assert_eq!(&PlutusData::read_file(&cbor).unwrap(), d);
        }
        std::fs::write(dir.join("junk"), b"{\"int\": 1.5}").unwrap();
        let err = PlutusData::read_file(&dir.join("junk")).unwrap_err();
        assert!(err.to_string().contains("junk"), "{err}");
        assert!(PlutusData::read_file(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `aiken blueprint apply` arguments: `581c ‖ policy` and the VK record.
    #[test]
    fn pop_attest_parameters() {
        use ark_bls12_381::{G1Affine, G2Affine};
        use ark_ec::AffineRepr;
        let (g1, g2) = (G1Affine::generator(), G2Affine::generator());
        let vk = VerifyingKey { alpha_g1: g1, beta_g2: g2, gamma_g2: g2, delta_g2: g2, gamma_abc_g1: vec![g1; NUM_PUBLIC_INPUTS + 1] };
        let policy = [0xab; 28];
        let [p, k] = pop_attest_params_cbor_hex(&policy, &vk);
        assert_eq!(p, format!("581c{}", "ab".repeat(28)));
        assert_eq!(k, PlutusVerifyingKey::from_vk(&vk).to_cbor_hex());
        let back = PlutusVerifyingKey::from_plutus_data(&PlutusData::from_cbor_hex(&k).unwrap()).unwrap();
        assert_eq!(back.to_vk().unwrap(), vk);
    }

    /// A `skips` entry that is negative or `≥ q` is ledger-valid (the on-chain `skip_ok` uses only
    /// its square modulo `q`; a negated witness was checked against `onchain/lib/pop/h2c.ak` by
    /// the reviewer). The decoder reduces it into `[0, q)` instead of rejecting the entry, the
    /// reduced hint verifies, and a two-entry redeemer with one such entry decodes in full.
    #[test]
    fn non_canonical_skips_decode_like_the_ledger() {
        use crate::h2c::verify_hint;
        use crate::statement::{ctx_bytes, h_ctx_with_hint, SurveyRef};

        // a survey whose H(ctx) hint has at least two skips
        let (survey, hint) = (0u32..)
            .map(|i| SurveyRef { tx_id: crate::encoding::blake2b_256(&[b"skips", &i.to_le_bytes()]), index: 0 })
            .map(|s| (s, h_ctx_with_hint(&s).unwrap().1))
            .find(|(_, h)| h.counter >= 2)
            .unwrap();
        let ctx = ctx_bytes(&survey);
        let point = verify_hint(&ctx, &hint).expect("honest hint");
        let qi = BigInt::from_biguint(Sign::Plus, q().clone());
        let s0 = BigInt::from_biguint(Sign::Plus, hint.skips[0].clone());
        let s1 = BigInt::from_biguint(Sign::Plus, hint.skips[1].clone());
        assert!(!s0.is_zero() && !s1.is_zero());
        // the hint's Plutus Data with the first two skips replaced
        let with_skips = |a: &BigInt, b: &BigInt| {
            let mut d = hint.to_plutus_data();
            let PlutusData::Constr(_, f) = &mut d else { unreachable!() };
            let PlutusData::List(xs) = &mut f[1] else { unreachable!() };
            xs[0] = PlutusData::Int(a.clone());
            xs[1] = PlutusData::Int(b.clone());
            d
        };
        let variants = [(-&s0, &s1 + &qi), (&s0 - &qi, &s1 - &qi), (-&s0 - &qi * 3u32, -&s1), (&s0 + (&qi << 300u32), s1.clone())];
        for (a, b) in &variants {
            let d = with_skips(a, b);
            // through CBOR (bignums, major type 1) and through the detailed JSON schema
            for d in [PlutusData::from_cbor(&d.to_cbor()).unwrap(), PlutusData::from_json_detailed(&d.to_json_detailed()).unwrap()] {
                let h = H2CHint::from_plutus_data(&d).unwrap();
                assert_eq!(h.skips[0], reduce_mod_q(a));
                assert_eq!(h.skips[1], reduce_mod_q(b));
                assert!(h.skips.iter().all(|s| s < q()));
                assert_eq!(verify_hint(&ctx, &h), Some(point.clone()), "the same verdict as on-chain");
            }
        }
        assert_eq!(reduce_mod_q(&-&s0), q() - &hint.skips[0]);
        // a wrong witness is still rejected after reduction
        let h = H2CHint::from_plutus_data(&with_skips(&(-&s0 - 1u32), &s1)).unwrap();
        assert!(verify_hint(&ctx, &h).is_none());

        // a two-entry redeemer whose second entry carries a negated skip decodes in full
        let att = Attestation {
            survey_tx_id: survey.tx_id,
            survey_index: survey.index as u64,
            issuer: [2; 32],
            voter: [3; 28],
            today: 20_728,
            nullifier: BigUint::from(5u8),
            h2c: hint.clone(),
            proof_a: [4; 48],
            proof_b: [5; 96],
            proof_c: [6; 48],
        };
        let mut second = att.to_plutus_data();
        let PlutusData::Constr(_, f) = &mut second else { unreachable!() };
        f[6] = with_skips(&-&s0, &s1);
        let red = PlutusData::List(vec![att.to_plutus_data(), second]);
        let decoded = redeemer_from_plutus(&PlutusData::from_cbor(&red.to_cbor()).unwrap()).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], att);
        assert_eq!(decoded[1].h2c.skips[0], q() - &hint.skips[0]);
        assert_eq!(verify_hint(&ctx, &decoded[1].h2c), Some(point));
        // re-encoding gives the canonical bytes, not the original ones
        assert_ne!(redeemer_to_plutus(&decoded).unwrap(), red);
    }

    /// The off-chain trust check ([`IssuerDatum::issuer_public`], [`IssuerPublic::check`]) rejects
    /// every entry whose `prf_base` is not exactly `H(ipk)` or whose `ipk` is not a non-identity
    /// point of the prime-order subgroup, although each of these datums passes the on-chain range
    /// checks ([`IssuerDatum::validate`]). With the first three bases every holder of the issuer
    /// would get extra nullifiers (tests/circuit.rs
    /// `copycat_prf_base_gives_every_holder_extra_nullifiers` and
    /// `torsion_prf_base_gives_holders_with_even_keys_a_second_nullifier`, tests/groth16.rs
    /// `slow_copycat_registry_entry_is_refused_at_registration`); since SPEC v1.1 the registry
    /// refuses all bad bases at `Register` (`crate::registry` tests), so this check is defence in
    /// depth. Of the bad keys the registry refuses the identity (small order, since SPEC v1.2)
    /// and the off-curve point, and accepts the twin and `ipk + T₂`, which are harmless there
    /// (SPEC §6.1: they have the `x` of `ipk` or `−ipk`, so they behave like those keys).
    #[test]
    fn issuer_trust_check_rejects_every_bad_entry() {
        use crate::credential::issuer_prf_base;
        use crate::encoding::fq_to_biguint;
        use crate::issuance::IssuerSecret;
        use crate::{Fq, JubjubAffine, JubjubScalar};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::{AdditiveGroup, Field};
        use rand::SeedableRng;

        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([61u8; 32]);
        let issuer = IssuerSecret::generate(&mut rng).public();
        let other = IssuerSecret::generate(&mut rng).public();
        let honest = IssuerDatum::new(&issuer, &[0xad; 28], b"issuer");
        assert_eq!(honest.issuer_public().unwrap(), issuer);
        issuer.check().unwrap();

        let pt = |x: Fq, y: Fq| JubjubAffine::new_unchecked(x, y);
        let datum = |pk: &JubjubAffine, base: &JubjubAffine| IssuerDatum {
            ipk_x: fq_to_biguint(&pk.x),
            ipk_y: fq_to_biguint(&pk.y),
            prf_base_x: fq_to_biguint(&base.x),
            prf_base_y: fq_to_biguint(&base.y),
            ..honest.clone()
        };
        let (pk, h) = (issuer.pk, issuer.prf_base);
        // T₂ = (0, −1) has order 2, and P + T₂ = (−x, −y)
        let t2 = pt(Fq::ZERO, -Fq::ONE);
        assert_eq!((h.into_group() + t2.into_group()).into_affine(), pt(-h.x, -h.y));

        // the SPEC v1 base, zkbk's BLAKE2b-512 ddh::hash_to_curve(encode_public_key(ipk)): what an
        // entry registered before v1.1 carries
        let v1_base = fp_snark::prf::ddh::hash_to_curve::<ark_ed_on_bls12_381::EdwardsConfig>(&crate::encoding::encode_public_key(&pk));
        let bad_bases = [
            ("the SPEC v1 base", v1_base),
            ("H(ipk) + T₂ (on the curve, outside the subgroup)", pt(-h.x, -h.y)),
            ("−H(ipk) (in the subgroup)", -h),
            ("[2]·H(ipk) (in the subgroup)", (h * JubjubScalar::from(2u64)).into_affine()),
            ("H(ipk) of another issuer", other.prf_base),
            ("(x, −y) of H(ipk)", pt(h.x, -h.y)),
            ("the identity", JubjubAffine::zero()),
            ("a point off the curve", pt(h.x, h.y + Fq::ONE)),
        ];
        for (name, base) in bad_bases {
            assert_ne!(base, h);
            let d = datum(&pk, &base);
            d.validate().expect("passes the on-chain range checks");
            assert!(d.issuer_public().is_err(), "datum with prf_base = {name}");
            assert!(IssuerPublic { version: 1, pk, prf_base: base }.check().is_err(), "IssuerPublic with prf_base = {name}");
        }

        // bad issuer keys, each with the base honestly derived from it; H(ipk) depends on ipk.x
        // only, so the twin (x, −y) even has the issuer's own H(ipk)
        let bad_keys = [
            ("the twin (x, −y) of ipk (outside the subgroup)", pt(pk.x, -pk.y)),
            ("ipk + T₂", pt(-pk.x, -pk.y)),
            ("the identity", JubjubAffine::zero()),
            ("a point off the curve", pt(pk.x, pk.y + Fq::ONE)),
        ];
        assert_eq!(issuer_prf_base(&bad_keys[0].1), h);
        let on_chain = |key: &JubjubAffine| crate::registry::register_datum_violation(&datum(key, &issuer_prf_base(key)));
        use crate::registry::RegisterDatumViolation::{IpkOffCurve, IpkSmallOrder};
        assert_eq!(bad_keys.iter().map(|(_, k)| on_chain(k)).collect::<Vec<_>>(), [None, None, Some(IpkSmallOrder), Some(IpkOffCurve)]);
        for (name, key) in bad_keys {
            let base = issuer_prf_base(&key);
            let d = datum(&key, &base);
            d.validate().expect("passes the on-chain range checks");
            assert!(d.issuer_public().is_err(), "datum with ipk = {name}");
            assert!(IssuerPublic { version: 1, pk: key, prf_base: base }.check().is_err(), "IssuerPublic with ipk = {name}");
        }

        // integers outside [0, q) and a short admin fail the on-chain checks, hence the trust check
        let mut d = honest.clone();
        d.prf_base_x += q();
        assert!(d.validate().is_err() && d.issuer_public().is_err());
        let mut d = honest.clone();
        d.ipk_y += q();
        assert!(d.validate().is_err() && d.issuer_public().is_err());
        let mut d = honest;
        d.admin.pop();
        assert!(d.validate().is_err() && d.issuer_public().is_err());
    }
}
