//! A small CBOR reader for inspecting transactions before co-signing them.
//!
//! The voter (`vote cosign`) signs a body the relayer built, so it checks what it signs: that
//! its key `kh` is a required signer and that the transaction's label-17 metadata is exactly the
//! response of its own package (the body commits to the metadata through
//! `auxiliary_data_hash`, field 7, which is checked against the auxiliary data carried along).
//! Conway transaction: `[body, witness_set, is_valid, auxiliary_data / null]`; the transaction id
//! is BLAKE2b-256 of the body's bytes as they appear.

use std::ops::Range;

use anyhow::{anyhow, bail, ensure, Result};

/// A decoded CBOR item (the subset of shapes transactions use; floats are kept opaque).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// Major type 0.
    UInt(u64),
    /// Major type 1: the value is `-1 - n`.
    NInt(u64),
    /// Byte string (chunks joined).
    Bytes(Vec<u8>),
    /// Text string (chunks joined).
    Text(String),
    /// Array.
    Array(Vec<Item>),
    /// Map, in wire order.
    Map(Vec<(Item, Item)>),
    /// Tagged item.
    Tag(u64, Box<Item>),
    /// Simple value (false = 20, true = 21, null = 22, undefined = 23).
    Simple(u8),
    /// A float (bits kept).
    Float(u64),
}

impl Item {
    /// The value under integer key `k` of a map.
    pub fn get(&self, k: u64) -> Option<&Item> {
        match self {
            Item::Map(m) => m.iter().find(|(key, _)| *key == Item::UInt(k)).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The item without a tag (Conway sets carry tag 258).
    pub fn untagged(&self) -> &Item {
        match self {
            Item::Tag(_, inner) => inner.untagged(),
            other => other,
        }
    }
}

const MAX_DEPTH: usize = 256;

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let v = *self.b.get(self.i).ok_or_else(|| anyhow!("CBOR: unexpected end at byte {}", self.i))?;
        self.i += 1;
        Ok(v)
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8]> {
        let n = usize::try_from(n).map_err(|_| anyhow!("CBOR: length too large"))?;
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(|| anyhow!("CBOR: unexpected end"))?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }

    /// The argument of a head with additional information `ai`; `None` for indefinite length.
    fn arg(&mut self, ai: u8) -> Result<Option<u64>> {
        Ok(Some(match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes")) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")),
            31 => return Ok(None),
            _ => bail!("CBOR: reserved additional information {ai}"),
        }))
    }

    fn is_break(&self) -> bool {
        self.b.get(self.i) == Some(&0xff)
    }

    fn item(&mut self, depth: usize) -> Result<Item> {
        ensure!(depth < MAX_DEPTH, "CBOR: nesting too deep");
        let h = self.byte()?;
        let (major, ai) = (h >> 5, h & 0x1f);
        Ok(match major {
            0 => Item::UInt(self.arg(ai)?.ok_or_else(|| anyhow!("CBOR: indefinite integer"))?),
            1 => Item::NInt(self.arg(ai)?.ok_or_else(|| anyhow!("CBOR: indefinite integer"))?),
            2 | 3 => {
                let mut out = Vec::new();
                match self.arg(ai)? {
                    Some(n) => out.extend_from_slice(self.take(n)?),
                    None => {
                        while !self.is_break() {
                            let ch = self.byte()?;
                            ensure!(ch >> 5 == major, "CBOR: bad chunk in an indefinite string");
                            let n = self.arg(ch & 0x1f)?.ok_or_else(|| anyhow!("CBOR: nested indefinite chunk"))?;
                            out.extend_from_slice(self.take(n)?);
                        }
                        self.i += 1;
                    }
                }
                if major == 2 {
                    Item::Bytes(out)
                } else {
                    Item::Text(String::from_utf8(out).map_err(|_| anyhow!("CBOR: invalid UTF-8"))?)
                }
            }
            4 => {
                let mut xs = Vec::new();
                match self.arg(ai)? {
                    Some(n) => {
                        for _ in 0..n {
                            xs.push(self.item(depth + 1)?);
                        }
                    }
                    None => {
                        while !self.is_break() {
                            xs.push(self.item(depth + 1)?);
                        }
                        self.i += 1;
                    }
                }
                Item::Array(xs)
            }
            5 => {
                let mut m = Vec::new();
                match self.arg(ai)? {
                    Some(n) => {
                        for _ in 0..n {
                            let k = self.item(depth + 1)?;
                            m.push((k, self.item(depth + 1)?));
                        }
                    }
                    None => {
                        while !self.is_break() {
                            let k = self.item(depth + 1)?;
                            m.push((k, self.item(depth + 1)?));
                        }
                        self.i += 1;
                    }
                }
                Item::Map(m)
            }
            6 => {
                let t = self.arg(ai)?.ok_or_else(|| anyhow!("CBOR: indefinite tag"))?;
                Item::Tag(t, Box::new(self.item(depth + 1)?))
            }
            _ => match ai {
                0..=23 => Item::Simple(ai),
                24 => Item::Simple(self.byte()?),
                25 => Item::Float(u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes")) as u64),
                26 => Item::Float(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as u64),
                27 => Item::Float(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes"))),
                _ => bail!("CBOR: unexpected break or reserved simple value"),
            },
        })
    }
}

/// Decodes one complete CBOR item (no trailing bytes).
pub fn decode(b: &[u8]) -> Result<Item> {
    let mut r = Reader { b, i: 0 };
    let item = r.item(0)?;
    ensure!(r.i == b.len(), "CBOR: {} trailing bytes", b.len() - r.i);
    Ok(item)
}

/// The byte ranges of the elements of a top-level definite array.
pub fn array_element_spans(b: &[u8]) -> Result<Vec<Range<usize>>> {
    let mut r = Reader { b, i: 0 };
    let h = r.byte()?;
    ensure!(h >> 5 == 4, "CBOR: expected an array");
    let n = r.arg(h & 0x1f)?.ok_or_else(|| anyhow!("CBOR: expected a definite-length array"))?;
    let mut spans = Vec::new();
    for _ in 0..n {
        let start = r.i;
        r.item(1)?;
        spans.push(start..r.i);
    }
    ensure!(r.i == b.len(), "CBOR: trailing bytes after the array");
    Ok(spans)
}

/// What `vote cosign` needs to know about a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSummary {
    /// BLAKE2b-256 of the body bytes.
    pub tx_id: [u8; 32],
    /// Body field 14.
    pub required_signers: Vec<[u8; 28]>,
    /// Body field 7.
    pub aux_data_hash: Option<[u8; 32]>,
    /// The auxiliary data's metadata (label → value), from any of the Shelley, Allegra/Mary and
    /// Alonzo-and-later shapes.
    pub metadata: Vec<(u64, Item)>,
    /// Body field 8 (`invalid_before`).
    pub validity_start: Option<u64>,
    /// Body field 3 (`invalid_hereafter`).
    pub ttl: Option<u64>,
    /// Body field 5: reward account bytes and amount.
    pub withdrawals: Vec<(Vec<u8>, u64)>,
    /// Witness-set field 5: `(redeemer tag, index, data)`; tag 3 is a withdrawal (`reward`).
    pub redeemers: Vec<(u64, u64, Item)>,
}

impl TxSummary {
    /// The data of the withdraw redeemers (tag 3) that belong to the withdrawal from `account`
    /// (raw reward-account bytes). A redeemer's index points into the withdrawals in the
    /// ledger's order of reward accounts ([`crate::chaindata::reward_account_order_key`]), not
    /// in wire order, so a relayer cannot pass a redeemer of another script off as this one's.
    pub fn withdraw_redeemers_of(&self, account: &[u8]) -> Vec<&Item> {
        let mut accounts: Vec<&[u8]> = self.withdrawals.iter().map(|(a, _)| a.as_slice()).collect();
        accounts.sort_by_key(|a| crate::chaindata::reward_account_order_key(a));
        self.redeemers
            .iter()
            .filter(|(tag, index, _)| *tag == 3 && usize::try_from(*index).ok().and_then(|i| accounts.get(i)) == Some(&account))
            .map(|(_, _, d)| d)
            .collect()
    }
}

fn fixed<const N: usize>(item: &Item, what: &str) -> Result<[u8; N]> {
    match item {
        Item::Bytes(b) => b.as_slice().try_into().map_err(|_| anyhow!("{what}: expected {N} bytes, got {}", b.len())),
        _ => bail!("{what}: expected a byte string"),
    }
}

fn uint(item: &Item, what: &str) -> Result<u64> {
    match item {
        Item::UInt(v) => Ok(*v),
        _ => bail!("{what}: expected an unsigned integer"),
    }
}

/// Inspects a transaction's CBOR (as in a cardano-cli `Tx` / `Unwitnessed Tx` envelope). Checks
/// that the auxiliary data hashes to body field 7 when present.
pub fn inspect_tx(tx: &[u8]) -> Result<TxSummary> {
    let spans = array_element_spans(tx)?;
    ensure!(spans.len() == 4, "expected a transaction [body, witnesses, is_valid, auxiliary data], got {} elements", spans.len());
    let body_bytes = &tx[spans[0].clone()];
    let body = decode(body_bytes)?;
    ensure!(matches!(body, Item::Map(_)), "transaction body is not a map");
    let required_signers = match body.get(14) {
        None => vec![],
        Some(s) => match s.untagged() {
            Item::Array(xs) => xs.iter().map(|x| fixed::<28>(x, "required signer")).collect::<Result<_>>()?,
            _ => bail!("required signers: expected a set"),
        },
    };
    let aux_data_hash = body.get(7).map(|h| fixed::<32>(h, "auxiliary data hash")).transpose()?;
    let withdrawals = match body.get(5) {
        None => vec![],
        Some(Item::Map(m)) => m
            .iter()
            .map(|(k, v)| {
                Ok((
                    match k {
                        Item::Bytes(b) => b.clone(),
                        _ => bail!("withdrawal key"),
                    },
                    uint(v, "withdrawal amount")?,
                ))
            })
            .collect::<Result<_>>()?,
        Some(_) => bail!("withdrawals: expected a map"),
    };
    let aux_bytes = &tx[spans[3].clone()];
    let aux = decode(aux_bytes)?;
    let metadata = match &aux {
        Item::Simple(22) => {
            ensure!(aux_data_hash.is_none(), "the body commits to auxiliary data the transaction does not carry");
            vec![]
        }
        _ => {
            let h = aux_data_hash.ok_or_else(|| anyhow!("auxiliary data without auxiliary_data_hash in the body"))?;
            ensure!(pop_core::encoding::blake2b_256(&[aux_bytes]) == h, "auxiliary data does not hash to the body's auxiliary_data_hash");
            let map = match &aux {
                Item::Map(_) => Some(&aux),            // Shelley
                Item::Array(xs) => xs.first(),         // Allegra / Mary [metadata, scripts]
                Item::Tag(259, inner) => inner.get(0), // Alonzo and later: {0: metadata, …}
                _ => bail!("unrecognised auxiliary data"),
            };
            match map {
                None => vec![],
                Some(Item::Map(m)) => m.iter().map(|(k, v)| Ok((uint(k, "metadata label")?, v.clone()))).collect::<Result<_>>()?,
                Some(_) => bail!("metadata: expected a map"),
            }
        }
    };
    let witnesses = decode(&tx[spans[1].clone()])?;
    let redeemers = match witnesses.get(5) {
        None => vec![],
        // Conway map form {[tag, index] => [data, ex_units]}
        Some(Item::Map(m)) => m
            .iter()
            .map(|(k, v)| match (k, v) {
                (Item::Array(k), Item::Array(v)) if k.len() == 2 && v.len() == 2 => {
                    Ok((uint(&k[0], "redeemer tag")?, uint(&k[1], "redeemer index")?, v[0].clone()))
                }
                _ => bail!("redeemers: unexpected map entry"),
            })
            .collect::<Result<_>>()?,
        // legacy list form [[tag, index, data, ex_units]]
        Some(Item::Array(xs)) => xs
            .iter()
            .map(|r| match r {
                Item::Array(r) if r.len() == 4 => Ok((uint(&r[0], "redeemer tag")?, uint(&r[1], "redeemer index")?, r[2].clone())),
                _ => bail!("redeemers: unexpected list entry"),
            })
            .collect::<Result<_>>()?,
        Some(_) => bail!("redeemers: expected a map or a list"),
    };
    Ok(TxSummary {
        tx_id: pop_core::encoding::blake2b_256(&[body_bytes]),
        required_signers,
        aux_data_hash,
        metadata,
        validity_start: body.get(8).map(|v| uint(v, "validity start")).transpose()?,
        ttl: body.get(3).map(|v| uint(v, "ttl")).transpose()?,
        withdrawals,
        redeemers,
    })
}

/// The Plutus data an [`Item`] encodes (constructor tags 121–127, 1280–1400 and 102, bignum tags
/// 2 and 3), for comparing a transaction's redeemer with an expected one.
pub fn to_plutus(item: &Item) -> Result<pop_core::PlutusData> {
    use num_bigint::{BigInt, Sign};
    use pop_core::PlutusData;
    let list = |i: &Item| -> Result<Vec<PlutusData>> {
        match i {
            Item::Array(xs) => xs.iter().map(to_plutus).collect(),
            _ => bail!("constructor fields must be a list"),
        }
    };
    Ok(match item {
        Item::UInt(v) => PlutusData::Int(BigInt::from(*v)),
        Item::NInt(n) => PlutusData::Int(-BigInt::from(*n) - 1),
        Item::Bytes(b) => PlutusData::Bytes(b.clone()),
        Item::Array(xs) => PlutusData::List(xs.iter().map(to_plutus).collect::<Result<_>>()?),
        Item::Map(m) => PlutusData::Map(m.iter().map(|(k, v)| Ok((to_plutus(k)?, to_plutus(v)?))).collect::<Result<_>>()?),
        Item::Tag(t @ 121..=127, inner) => PlutusData::Constr(t - 121, list(inner)?),
        Item::Tag(t @ 1280..=1400, inner) => PlutusData::Constr(t - 1280 + 7, list(inner)?),
        Item::Tag(102, inner) => match inner.as_ref() {
            Item::Array(xs) if xs.len() == 2 => PlutusData::Constr(uint(&xs[0], "constructor index")?, list(&xs[1])?),
            _ => bail!("tag 102 must hold [index, fields]"),
        },
        Item::Tag(2, inner) => match inner.as_ref() {
            Item::Bytes(b) => PlutusData::Int(BigInt::from_bytes_be(Sign::Plus, b)),
            _ => bail!("bignum tag 2 must hold bytes"),
        },
        Item::Tag(3, inner) => match inner.as_ref() {
            Item::Bytes(b) => PlutusData::Int(-BigInt::from_bytes_be(Sign::Plus, b) - 1),
            _ => bail!("bignum tag 3 must hold bytes"),
        },
        _ => bail!("not Plutus data"),
    })
}

/// Re-encodes an [`Item`] holding transaction metadata as a CIP-179 metadatum (for comparing
/// what a transaction carries with a package's response).
pub fn to_metadatum(item: &Item) -> Result<cip179::Metadatum> {
    use cip179::{MetaInt, Metadatum};
    Ok(match item {
        Item::UInt(v) => Metadatum::Int(MetaInt::new(*v as i128).expect("u64 fits")),
        Item::NInt(n) => Metadatum::Int(MetaInt::new(-1 - *n as i128).expect("-2^64..-1 fits")),
        Item::Bytes(b) => Metadatum::Bytes(b.clone()),
        Item::Text(t) => Metadatum::Text(t.clone()),
        Item::Array(xs) => Metadatum::List(xs.iter().map(to_metadatum).collect::<Result<_>>()?),
        Item::Map(m) => Metadatum::Map(m.iter().map(|(k, v)| Ok((to_metadatum(k)?, to_metadatum(v)?))).collect::<Result<_>>()?),
        _ => bail!("not a transaction metadatum"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[ {0: [], 1: [], 2: 1000, 3: 500, 5: {h'e0…': 0}, 7: h, 8: 100, 14: 258([h'aa…'])}, {}, true, 259({0: {17: [1, []]}}) ]`
    fn sample(meta_value: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut aux = vec![0xd9, 0x01, 0x03, 0xa1, 0x00, 0xa1, 0x11];
        aux.extend_from_slice(meta_value);
        let h = pop_core::encoding::blake2b_256(&[&aux]);
        let mut body = vec![0xa8, 0x00, 0x80, 0x01, 0x80, 0x02, 0x19, 0x03, 0xe8, 0x03, 0x19, 0x01, 0xf4];
        body.extend_from_slice(&[0x05, 0xa1, 0x58, 0x1d, 0xe0]);
        body.extend_from_slice(&[0x11; 28]);
        body.push(0x00);
        body.extend_from_slice(&[0x07, 0x58, 0x20]);
        body.extend_from_slice(&h);
        body.extend_from_slice(&[0x08, 0x18, 0x64, 0x0e, 0xd9, 0x01, 0x02, 0x81, 0x58, 0x1c]);
        body.extend_from_slice(&[0xaa; 28]);
        let mut tx = vec![0x84];
        tx.extend_from_slice(&body);
        // witness set {5: {[3, 0]: [121([]), [1, 2]]}}
        tx.extend_from_slice(&[0xa1, 0x05, 0xa1, 0x82, 0x03, 0x00, 0x82, 0xd8, 0x79, 0x80, 0x82, 0x01, 0x02, 0xf5]);
        tx.extend_from_slice(&aux);
        (tx, body)
    }

    #[test]
    fn inspects_a_conway_transaction() {
        let (tx, body) = sample(&[0x82, 0x01, 0x80]);
        let s = inspect_tx(&tx).unwrap();
        assert_eq!(s.tx_id, pop_core::encoding::blake2b_256(&[&body]));
        assert_eq!(s.required_signers, vec![[0xaa; 28]]);
        assert_eq!(s.ttl, Some(500));
        assert_eq!(s.validity_start, Some(100));
        assert_eq!(s.withdrawals.len(), 1);
        assert_eq!(s.withdrawals[0].0[0], 0xe0);
        assert_eq!(s.redeemers.len(), 1);
        assert_eq!((s.redeemers[0].0, s.redeemers[0].1), (3, 0));
        assert_eq!(to_plutus(&s.redeemers[0].2).unwrap(), pop_core::PlutusData::constr(0, vec![]));
        assert_eq!(s.metadata.len(), 1);
        assert_eq!(s.metadata[0].0, 17);
        assert_eq!(
            to_metadatum(&s.metadata[0].1).unwrap(),
            cip179::Metadatum::List(vec![cip179::Metadatum::uint(1), cip179::Metadatum::List(vec![])])
        );
    }

    /// Two script withdrawals: a redeemer is attributed to the account its index names in the
    /// ledger's order (script hashes ascending), whatever the wire order of the map.
    #[test]
    fn withdraw_redeemers_are_resolved_in_ledger_order() {
        let acct = |h: u8| {
            let mut a = vec![0xf0];
            a.extend_from_slice(&[h; 28]);
            a
        };
        let (rogue, verifier) = (acct(0x18), acct(0x9c));
        let s = TxSummary {
            tx_id: [0; 32],
            required_signers: vec![],
            aux_data_hash: None,
            metadata: vec![],
            validity_start: None,
            ttl: Some(10),
            // wire order: the verifier first
            withdrawals: vec![(verifier.clone(), 0), (rogue.clone(), 0)],
            redeemers: vec![(3, 0, Item::UInt(1)), (3, 1, Item::UInt(2)), (0, 1, Item::UInt(3))],
        };
        // index 0 is the smaller script hash, the rogue one
        assert_eq!(s.withdraw_redeemers_of(&rogue), vec![&Item::UInt(1)]);
        assert_eq!(s.withdraw_redeemers_of(&verifier), vec![&Item::UInt(2)]);
        assert!(s.withdraw_redeemers_of(&acct(0x01)).is_empty());
    }

    #[test]
    fn tampered_auxiliary_data_is_detected() {
        let (mut tx, _) = sample(&[0x82, 0x01, 0x80]);
        let n = tx.len();
        tx[n - 2] = 0x02; // [1, []] -> [2, []]: same length, different bytes
        assert!(inspect_tx(&tx).unwrap_err().to_string().contains("does not hash"));
    }

    #[test]
    fn plutus_data_round_trips_through_items() {
        use num_bigint::BigInt;
        use pop_core::PlutusData;
        let d = PlutusData::List(vec![
            PlutusData::constr(0, vec![PlutusData::bytes(&[7; 70]), PlutusData::int(-5), PlutusData::Int(BigInt::from(1u128 << 100))]),
            PlutusData::constr(9, vec![]),
            PlutusData::constr(200, vec![PlutusData::Map(vec![(PlutusData::int(1), PlutusData::Int(-(BigInt::from(1u128 << 70))))])]),
        ]);
        assert_eq!(to_plutus(&decode(&d.to_cbor()).unwrap()).unwrap(), d);
    }

    #[test]
    fn generic_decoding() {
        // indefinite array, chunked bytes, negative integer, simple values, float
        let b = [0x9f, 0x5f, 0x41, 0x01, 0x42, 0x02, 0x03, 0xff, 0x38, 0x63, 0xf6, 0xf9, 0x3c, 0x00, 0xff];
        assert_eq!(
            decode(&b).unwrap(),
            Item::Array(vec![Item::Bytes(vec![1, 2, 3]), Item::NInt(99), Item::Simple(22), Item::Float(0x3c00)])
        );
        assert!(decode(&[0x82, 0x01]).is_err(), "truncated");
        assert!(decode(&[0x01, 0x02]).is_err(), "trailing");
        assert!(decode(&[0x1c]).is_err(), "reserved");
        assert_eq!(array_element_spans(&[0x83, 0x01, 0x82, 0x02, 0x03, 0x04]).unwrap(), vec![1..2, 2..5, 5..6]);
        let deep: Vec<u8> = std::iter::repeat_n(0x81, 300).chain([0x00]).collect();
        assert!(decode(&deep).is_err(), "depth limit");
    }
}
