//! JSON representations of metadata.
//!
//! Two forms are supported.
//!
//! **CIP-179 test-vector form** (`docs/references/CIP-0179-v5/test-vector.md`): integer map keys
//! become JSON object keys (`"0"`, `"1"`, …), byte strings become lowercase hex, text stays text.
//! This form is ambiguous on its own (a hex string may be bytes or text, `"0"` may be an integer
//! or a text key), so the direction JSON → [`Metadatum`] is *schema-directed* for label 17:
//! [`payload_from_vector_json`] walks the CIP-179 v5 CDDL (plus key 9 of SPEC §7) and turns a
//! string into bytes exactly where the CDDL has `bytes` (`tx_id`, `hash28`, `blake2b_256`,
//! `drand_chain_hash`, `chunked_bytes`). Where the CDDL allows any `transaction_metadatum` (the
//! custom answer) the generic rule of [`generic_from_vector_json`] applies: strings are text and
//! object keys that are canonical decimal integers are integer keys. Byte strings inside a custom
//! answer therefore cannot be expressed in this form; use the detailed form for them. Shapes that
//! do not match the CDDL are converted generically, so that the typed decoder
//! ([`crate::codec`]) reports the CIP-179 error rather than this converter.
//!
//! **Detailed schema** (`cardano-cli ... --json-metadata-detailed-schema`): `{"int": n}`,
//! `{"bytes": "hex"}`, `{"string": "…"}`, `{"list": […]}`, `{"map": [{"k": …, "v": …}]}`. It is
//! unambiguous, so it is also the `serde` representation of [`Metadatum`]. Each metadata level
//! costs two JSON levels, so `serde_json` (default recursion limit 128) reads back only about 60
//! levels of nesting; that is why the tally's input form, [`crate::chain::ChainTx`], carries
//! chain data as CBOR hex instead.
//!
//! JSON numbers are limited to the `i64`/`u64` range by `serde_json`; integers in
//! `[-2^64, -2^63 - 1]` are written as decimal strings in the detailed form (`{"int": "-…"}`) and
//! cannot be written in the test-vector form.

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value};

use crate::metadatum::{MetaInt, Metadatum};

/// A JSON value that cannot be converted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// JSON path of the offending value.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for JsonError {}

fn jerr<T>(path: &str, message: impl Into<String>) -> Result<T, JsonError> {
    Err(JsonError {
        path: path.to_string(),
        message: message.into(),
    })
}

// ---------------------------------------------------------------------------------------------
// Metadatum -> test-vector JSON (generic, total up to number range and key types)
// ---------------------------------------------------------------------------------------------

/// Converts a metadatum to the test-vector JSON form. Fails for map keys that are neither
/// integers nor text, for colliding JSON keys (e.g. integer `0` and text `"0"` in one map) and
/// for integers outside the JSON number range of `serde_json`.
pub fn metadatum_to_vector_json(m: &Metadatum) -> Result<Value, JsonError> {
    to_vector_json_at(m, "$")
}

fn int_to_number(i: MetaInt) -> Option<Number> {
    if let Some(u) = i.as_u64() {
        Some(Number::from(u))
    } else {
        i.as_i64().map(Number::from)
    }
}

fn to_vector_json_at(m: &Metadatum, path: &str) -> Result<Value, JsonError> {
    Ok(match m {
        Metadatum::Int(i) => match int_to_number(*i) {
            Some(n) => Value::Number(n),
            None => {
                return jerr(
                    path,
                    format!("integer {i} is outside the JSON number range"),
                )
            }
        },
        Metadatum::Bytes(b) => Value::String(hex::encode(b)),
        Metadatum::Text(s) => Value::String(s.clone()),
        Metadatum::List(xs) => Value::Array(
            xs.iter()
                .enumerate()
                .map(|(i, x)| to_vector_json_at(x, &format!("{path}[{i}]")))
                .collect::<Result<_, _>>()?,
        ),
        Metadatum::Map(entries) => {
            let mut obj = Map::new();
            for (k, v) in entries {
                let key = match k {
                    Metadatum::Int(i) => i.to_string(),
                    Metadatum::Text(s) => s.clone(),
                    other => {
                        return jerr(
                            path,
                            format!(
                                "a {} map key has no test-vector JSON form",
                                other.kind_name()
                            ),
                        )
                    }
                };
                let val = to_vector_json_at(v, &format!("{path}.{key}"))?;
                if obj.insert(key.clone(), val).is_some() {
                    return jerr(path, format!("JSON key {key:?} would occur twice"));
                }
            }
            Value::Object(obj)
        }
    })
}

/// Converts decoded metadata entries to a test-vector JSON object `{"17": …}`.
pub fn metadata_to_vector_json(entries: &[(u64, Metadatum)]) -> Result<Value, JsonError> {
    let mut obj = Map::new();
    for (label, v) in entries {
        obj.insert(
            label.to_string(),
            to_vector_json_at(v, &format!("$.{label}"))?,
        );
    }
    Ok(Value::Object(obj))
}

// ---------------------------------------------------------------------------------------------
// test-vector JSON -> Metadatum
// ---------------------------------------------------------------------------------------------

/// Is `s` a canonical decimal integer (`0`, `-3`, `17`; no sign on zero, no leading zeros)?
fn canonical_decimal(s: &str) -> Option<MetaInt> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    if s.starts_with('-') && digits == "0" {
        return None;
    }
    let v: i128 = s.parse().ok()?;
    MetaInt::new(v)
}

fn number_to_int(n: &Number, path: &str) -> Result<MetaInt, JsonError> {
    if let Some(u) = n.as_u64() {
        Ok(MetaInt::from(u))
    } else if let Some(i) = n.as_i64() {
        Ok(MetaInt::from(i))
    } else {
        jerr(path, format!("{n} is not an integer in the metadata range"))
    }
}

/// Generic conversion of the test-vector form: numbers are integers, strings are text, arrays
/// are lists, objects are maps whose keys are integers when they are canonical decimal strings
/// and text otherwise. Booleans, `null` and non-integral numbers are errors.
pub fn generic_from_vector_json(v: &Value) -> Result<Metadatum, JsonError> {
    generic_at(v, "$")
}

fn generic_at(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    Ok(match v {
        Value::Number(n) => Metadatum::Int(number_to_int(n, path)?),
        Value::String(s) => Metadatum::Text(s.clone()),
        Value::Array(xs) => Metadatum::List(
            xs.iter()
                .enumerate()
                .map(|(i, x)| generic_at(x, &format!("{path}[{i}]")))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(obj) => {
            let mut entries = Vec::with_capacity(obj.len());
            for (k, val) in obj {
                let key = match canonical_decimal(k) {
                    Some(i) => Metadatum::Int(i),
                    None => Metadatum::Text(k.clone()),
                };
                entries.push((key, generic_at(val, &format!("{path}.{k}"))?));
            }
            Metadatum::Map(entries).canonical()
        }
        Value::Bool(_) | Value::Null => return jerr(path, "booleans and null are not metadata"),
    })
}

/// Converts the test-vector JSON form of a label-17 value (`[tag, [items…]]`) to a metadatum,
/// using the CIP-179 v5 CDDL (and SPEC §7 key 9) to decide where strings are hex bytes.
pub fn payload_from_vector_json(v: &Value) -> Result<Metadatum, JsonError> {
    payload(v, "$")
}

/// Converts a test-vector JSON metadata object (`{"17": …, …}`) to metadata entries. Label 17
/// is converted with [`payload_from_vector_json`], other labels with
/// [`generic_from_vector_json`].
pub fn metadata_from_vector_json(v: &Value) -> Result<Vec<(u64, Metadatum)>, JsonError> {
    let Value::Object(obj) = v else {
        return jerr("$", "expected a JSON object of metadata labels");
    };
    let mut out = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        let label: u64 = match canonical_decimal(k).and_then(MetaInt::as_u64) {
            Some(l) => l,
            None => return jerr("$", format!("label {k:?} is not an unsigned integer")),
        };
        let path = format!("$.{k}");
        let m = if label == crate::metadatum::CIP179_LABEL {
            payload(val, &path)?
        } else {
            generic_at(val, &path)?
        };
        out.push((label, m));
    }
    out.sort_by_key(|(l, _)| *l);
    Ok(out)
}

/// A string at a CDDL `bytes` position: hex bytes when it is valid hex, text otherwise (the
/// typed decoder then reports the type error).
fn bytes_at(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match v {
        Value::String(s) => match hex::decode(s) {
            Ok(b) => Ok(Metadatum::Bytes(b)),
            Err(_) => Ok(Metadatum::Text(s.clone())),
        },
        other => generic_at(other, path),
    }
}

fn arr(v: &Value) -> Option<&Vec<Value>> {
    v.as_array()
}

fn list_with(
    xs: &[Value],
    path: &str,
    f: impl Fn(usize, &Value, &str) -> Result<Metadatum, JsonError>,
) -> Result<Metadatum, JsonError> {
    Ok(Metadatum::List(
        xs.iter()
            .enumerate()
            .map(|(i, x)| f(i, x, &format!("{path}[{i}]")))
            .collect::<Result<_, _>>()?,
    ))
}

fn payload(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    let Some(xs) = arr(v) else {
        return generic_at(v, path);
    };
    if xs.len() != 2 {
        return generic_at(v, path);
    }
    let tag = generic_at(&xs[0], &format!("{path}[0]"))?;
    let items_path = format!("{path}[1]");
    let items = match (tag.as_u64(), arr(&xs[1])) {
        (Some(0), Some(items)) => list_with(items, &items_path, |_, x, p| definition(x, p))?,
        (Some(1), Some(items)) => list_with(items, &items_path, |_, x, p| response(x, p))?,
        (Some(2), Some(items)) => list_with(items, &items_path, |_, x, p| survey_ref(x, p))?,
        _ => generic_at(&xs[1], &items_path)?,
    };
    Ok(Metadatum::List(vec![tag, items]))
}

/// An integer-keyed record: `field(key)` converts the value under a known key; unknown keys are
/// converted generically.
fn record(
    v: &Value,
    path: &str,
    field: impl Fn(u64, &Value, &str) -> Option<Result<Metadatum, JsonError>>,
) -> Result<Metadatum, JsonError> {
    let Value::Object(obj) = v else {
        return generic_at(v, path);
    };
    let mut entries = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        let p = format!("{path}.{k}");
        let key = match canonical_decimal(k) {
            Some(i) => Metadatum::Int(i),
            None => Metadatum::Text(k.clone()),
        };
        let conv = match key.as_u64().and_then(|n| field(n, val, &p)) {
            Some(r) => r?,
            None => generic_at(val, &p)?,
        };
        entries.push((key, conv));
    }
    Ok(Metadatum::Map(entries).canonical())
}

fn definition(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    record(v, path, |key, val, p| match key {
        1 => Some(credential(val, p)),
        6 => Some(submission_mode(val, p)),
        7 => Some(match arr(val) {
            Some(qs) => list_with(qs, p, |_, q, qp| question(q, qp)),
            None => generic_at(val, p),
        }),
        8 => Some(content_anchor(val, p)),
        9 => Some(personhood_policy(val, p)),
        _ => None,
    })
}

fn response(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    record(v, path, |key, val, p| match key {
        1 => Some(survey_ref(val, p)),
        3 => Some(credential(val, p)),
        4 => Some(response_answers(val, p)),
        5 => Some(content_anchor(val, p)),
        _ => None,
    })
}

/// `[x, bytes]`-shaped pairs: credential `[tag, hash28]`, content anchor `[chunked_text, hash]`.
fn pair_with_bytes_second(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match arr(v) {
        Some(xs) if xs.len() == 2 => Ok(Metadatum::List(vec![
            generic_at(&xs[0], &format!("{path}[0]"))?,
            bytes_at(&xs[1], &format!("{path}[1]"))?,
        ])),
        _ => generic_at(v, path),
    }
}

fn credential(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    pair_with_bytes_second(v, path)
}

fn content_anchor(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    pair_with_bytes_second(v, path)
}

fn survey_ref(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match arr(v) {
        Some(xs) if xs.len() == 2 => Ok(Metadatum::List(vec![
            bytes_at(&xs[0], &format!("{path}[0]"))?,
            generic_at(&xs[1], &format!("{path}[1]"))?,
        ])),
        _ => generic_at(v, path),
    }
}

fn submission_mode(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match arr(v) {
        Some(xs) if xs.len() == 4 && xs[0].as_u64() == Some(1) => list_with(xs, path, |i, x, p| {
            if i == 1 {
                bytes_at(x, p)
            } else {
                generic_at(x, p)
            }
        }),
        _ => generic_at(v, path),
    }
}

fn question(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match arr(v) {
        // Only the custom question carries bytes (its content anchor at position 2).
        Some(xs) if xs.len() >= 3 && xs[0].as_u64() == Some(0) => list_with(xs, path, |i, x, p| {
            if i == 2 {
                content_anchor(x, p)
            } else {
                generic_at(x, p)
            }
        }),
        _ => generic_at(v, path),
    }
}

fn response_answers(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match v {
        // Sealed: chunked_bytes, a single hex string or an array of hex strings.
        Value::String(_) => bytes_at(v, path),
        Value::Array(xs) if xs.first().is_some_and(Value::is_string) => {
            list_with(xs, path, |_, x, p| bytes_at(x, p))
        }
        // Public: [+ answer_item]; every answer is generic (custom answers included).
        _ => generic_at(v, path),
    }
}

fn personhood_policy(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    match arr(v) {
        Some(xs) if xs.len() == 4 => list_with(xs, path, |i, x, p| match i {
            0 | 1 => bytes_at(x, p),
            2 => match arr(x) {
                Some(issuers) => list_with(issuers, p, |_, issuer, ip| match arr(issuer) {
                    Some(pair) if pair.len() == 2 => {
                        list_with(pair, ip, |_, b, bp| bytes_at(b, bp))
                    }
                    _ => generic_at(issuer, ip),
                }),
                None => generic_at(x, p),
            },
            _ => generic_at(x, p),
        }),
        _ => generic_at(v, path),
    }
}

// ---------------------------------------------------------------------------------------------
// Detailed schema (cardano-cli)
// ---------------------------------------------------------------------------------------------

impl Metadatum {
    /// The cardano-cli detailed-schema JSON of this metadatum.
    pub fn to_detailed_json(&self) -> Value {
        match self {
            Metadatum::Int(i) => {
                let n = match int_to_number(*i) {
                    Some(n) => Value::Number(n),
                    None => Value::String(i.to_string()),
                };
                serde_json::json!({ "int": n })
            }
            Metadatum::Bytes(b) => serde_json::json!({ "bytes": hex::encode(b) }),
            Metadatum::Text(s) => serde_json::json!({ "string": s }),
            Metadatum::List(xs) => {
                serde_json::json!({ "list": xs.iter().map(Metadatum::to_detailed_json).collect::<Vec<_>>() })
            }
            Metadatum::Map(entries) => serde_json::json!({
                "map": entries
                    .iter()
                    .map(|(k, v)| serde_json::json!({ "k": k.to_detailed_json(), "v": v.to_detailed_json() }))
                    .collect::<Vec<_>>()
            }),
        }
    }

    /// Parses the cardano-cli detailed-schema JSON. Map entries keep their order.
    pub fn from_detailed_json(v: &Value) -> Result<Metadatum, JsonError> {
        detailed_at(v, "$")
    }
}

fn detailed_at(v: &Value, path: &str) -> Result<Metadatum, JsonError> {
    let Value::Object(obj) = v else {
        return jerr(path, "expected an object such as {\"int\": 1}");
    };
    if obj.len() != 1 {
        return jerr(path, "expected exactly one of int/bytes/string/list/map");
    }
    let (k, val) = obj.iter().next().expect("one entry");
    let p = format!("{path}.{k}");
    match (k.as_str(), val) {
        ("int", Value::Number(n)) => Ok(Metadatum::Int(number_to_int(n, &p)?)),
        ("int", Value::String(s)) => match canonical_decimal(s) {
            Some(i) => Ok(Metadatum::Int(i)),
            None => jerr(
                &p,
                format!("{s:?} is not a decimal integer in the metadata range"),
            ),
        },
        ("bytes", Value::String(s)) => {
            let s = s.strip_prefix("0x").unwrap_or(s);
            hex::decode(s)
                .map(Metadatum::Bytes)
                .or_else(|e| jerr(&p, format!("invalid hex: {e}")))
        }
        ("string", Value::String(s)) => Ok(Metadatum::Text(s.clone())),
        ("list", Value::Array(xs)) => Ok(Metadatum::List(
            xs.iter()
                .enumerate()
                .map(|(i, x)| detailed_at(x, &format!("{p}[{i}]")))
                .collect::<Result<_, _>>()?,
        )),
        ("map", Value::Array(xs)) => {
            let mut entries = Vec::with_capacity(xs.len());
            for (i, e) in xs.iter().enumerate() {
                let ep = format!("{p}[{i}]");
                let (Some(kv), Some(vv)) = (e.get("k"), e.get("v")) else {
                    return jerr(&ep, "map entries must be {\"k\": …, \"v\": …}");
                };
                entries.push((
                    detailed_at(kv, &format!("{ep}.k"))?,
                    detailed_at(vv, &format!("{ep}.v"))?,
                ));
            }
            Ok(Metadatum::Map(entries))
        }
        _ => jerr(&p, "unknown or ill-typed detailed-schema entry"),
    }
}

/// Detailed-schema JSON of transaction metadata, `{"17": {…}}`, as read by
/// `cardano-cli ... --metadata-json-file F --json-metadata-detailed-schema`.
pub fn metadata_to_detailed_json(entries: &[(u64, Metadatum)]) -> Value {
    let mut obj = Map::new();
    for (label, v) in entries {
        obj.insert(label.to_string(), v.to_detailed_json());
    }
    Value::Object(obj)
}

impl Serialize for Metadatum {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_detailed_json().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Metadatum {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        Metadatum::from_detailed_json(&v).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_decimal_keys() {
        assert_eq!(canonical_decimal("0"), Some(MetaInt::from(0u8)));
        assert_eq!(canonical_decimal("17"), Some(MetaInt::from(17u8)));
        assert_eq!(canonical_decimal("-3"), Some(MetaInt::from(-3i8)));
        assert_eq!(
            canonical_decimal("18446744073709551615"),
            Some(MetaInt::from(u64::MAX))
        );
        assert_eq!(canonical_decimal("18446744073709551616"), None);
        for bad in ["", "-", "-0", "01", "+1", "1.0", "a", " 1"] {
            assert_eq!(canonical_decimal(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn generic_conversion() {
        let m =
            generic_from_vector_json(&json!({"ranking": [2, 0, 1], "1": "x", "01": -5})).unwrap();
        assert_eq!(
            m,
            Metadatum::Map(vec![
                (Metadatum::uint(1), Metadatum::text("x")),
                (Metadatum::text("01"), Metadatum::int(-5i64)),
                (
                    Metadatum::text("ranking"),
                    Metadatum::List(vec![
                        Metadatum::uint(2),
                        Metadatum::uint(0),
                        Metadatum::uint(1)
                    ])
                ),
            ])
        );
        assert!(generic_from_vector_json(&json!(true)).is_err());
        assert!(generic_from_vector_json(&json!(null)).is_err());
        assert!(generic_from_vector_json(&json!(1.5)).is_err());
    }

    #[test]
    fn schema_directed_bytes() {
        let v = json!([1, [{
            "0": 5,
            "1": ["bb".repeat(32), 0],
            "2": 4,
            "3": [0, "11".repeat(28)],
            "4": [[1, 0, 0], [0, 1, "cafe"]]
        }]]);
        let m = payload_from_vector_json(&v).unwrap();
        let item = &m.as_list().unwrap()[1].as_list().unwrap()[0];
        let survey_ref = item
            .map_get(&Metadatum::uint(1))
            .unwrap()
            .as_list()
            .unwrap();
        assert_eq!(survey_ref[0], Metadatum::bytes(vec![0xbb; 32]));
        let cred = item
            .map_get(&Metadatum::uint(3))
            .unwrap()
            .as_list()
            .unwrap();
        assert_eq!(cred[1], Metadatum::bytes(vec![0x11; 28]));
        // A custom answer's string stays text even though it is valid hex.
        let answers = item
            .map_get(&Metadatum::uint(4))
            .unwrap()
            .as_list()
            .unwrap();
        assert_eq!(answers[1].as_list().unwrap()[2], Metadatum::text("cafe"));
        // Round trip back to the same JSON.
        assert_eq!(metadatum_to_vector_json(&m).unwrap(), v);
    }

    #[test]
    fn sealed_answers_are_bytes() {
        let v = json!([1, [{"0": 5, "1": ["aa".repeat(32), 0], "2": 0, "3": [0, "22".repeat(28)], "4": ["0102", "03"]}]]);
        let m = payload_from_vector_json(&v).unwrap();
        let item = &m.as_list().unwrap()[1].as_list().unwrap()[0];
        assert_eq!(
            item.map_get(&Metadatum::uint(4)).unwrap(),
            &Metadatum::List(vec![
                Metadatum::bytes(vec![1, 2]),
                Metadatum::bytes(vec![3])
            ])
        );
    }

    #[test]
    fn vector_json_errors() {
        let big_neg = Metadatum::Int(MetaInt::new(MetaInt::MIN).unwrap());
        assert!(metadatum_to_vector_json(&big_neg).is_err());
        let bytes_key = Metadatum::Map(vec![(Metadatum::bytes(vec![1]), Metadatum::uint(1))]);
        assert!(metadatum_to_vector_json(&bytes_key).is_err());
        let collision = Metadatum::Map(vec![
            (Metadatum::uint(0), Metadatum::uint(1)),
            (Metadatum::text("0"), Metadatum::uint(2)),
        ]);
        assert!(metadatum_to_vector_json(&collision).is_err());
    }

    #[test]
    fn detailed_schema_round_trip() {
        let m = Metadatum::Map(vec![
            (Metadatum::uint(0), Metadatum::uint(5)),
            (
                Metadatum::text("k"),
                Metadatum::List(vec![
                    Metadatum::bytes(vec![0xde, 0xad]),
                    Metadatum::int(-7i64),
                ]),
            ),
            (
                Metadatum::uint(1),
                Metadatum::Int(MetaInt::new(MetaInt::MIN).unwrap()),
            ),
        ]);
        let j = m.to_detailed_json();
        assert_eq!(j["map"][2]["v"], json!({"int": "-18446744073709551616"}));
        assert_eq!(Metadatum::from_detailed_json(&j).unwrap(), m);
        // serde uses the same form
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<Metadatum>(&s).unwrap(), m);
        // cardano-cli style input with a 0x prefix on bytes
        let cli = json!({"list": [{"int": 1}, {"bytes": "0xbeef"}, {"string": "s"}]});
        assert_eq!(
            Metadatum::from_detailed_json(&cli).unwrap(),
            Metadatum::List(vec![
                Metadatum::uint(1),
                Metadatum::bytes(vec![0xbe, 0xef]),
                Metadatum::text("s")
            ])
        );
        assert!(Metadatum::from_detailed_json(&json!({"int": 1, "string": "x"})).is_err());
        assert!(Metadatum::from_detailed_json(&json!({"float": 1})).is_err());
        assert!(Metadatum::from_detailed_json(&json!({"map": [{"k": {"int": 1}}]})).is_err());
    }

    #[test]
    fn metadata_object() {
        let v = json!({"17": [2, [["ef".repeat(32), 0]]], "674": {"msg": ["hi"]}});
        let entries = metadata_from_vector_json(&v).unwrap();
        assert_eq!(entries[0].0, 17);
        assert_eq!(
            entries[0].1,
            Metadatum::List(vec![
                Metadatum::uint(2),
                Metadatum::List(vec![Metadatum::List(vec![
                    Metadatum::bytes(vec![0xef; 32]),
                    Metadatum::uint(0)
                ])])
            ])
        );
        assert_eq!(entries[1].0, 674);
        assert_eq!(metadata_to_vector_json(&entries).unwrap(), v);
        let detailed = metadata_to_detailed_json(&entries);
        assert_eq!(detailed["17"]["list"][0], json!({"int": 2}));
        assert!(metadata_from_vector_json(&json!({"x": 1})).is_err());
    }
}
