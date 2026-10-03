//! Conversions between [`Metadatum`] and the typed model of [`crate::model`].
//!
//! Decoding is structural and total: every shape that does not match the CIP-179 v5 CDDL (or the
//! key-9 CDDL of SPEC §7) yields a [`DecodeError`] with the path of the offending node. Rules the
//! CDDL cannot express (option bounds, budgets, required questions, …) are left to
//! [`crate::validate`]. Following CIP-179 "Encoding Conventions":
//!
//! * unknown keys of `survey_definition` / `survey_response` are ignored (kept in
//!   `unknown_entries`); duplicate keys are rejected, since the record would be ambiguous and
//!   CIP-179 requires maps "with no duplicates";
//! * `chunked_text` / `chunked_bytes` accept the single and the array form (the array must be
//!   non-empty, `[+ …]`);
//! * the optional trailing `required` flag accepts an explicit `0`.
//!
//! As in the reference implementation (Tessera `cip-179`), a record whose `spec_version` is not
//! 5 still decodes if its shape fits (validation then rules it out); if it does not fit, the
//! error names the unsupported version rather than the first field whose shape differs.
//!
//! Encoding produces canonical CIP-179 metadata: maps in ascending key order, a false `required`
//! flag omitted.

use crate::metadatum::{metadata_label, Metadatum, CIP179_LABEL};
use crate::model::*;

type DResult<T> = Result<T, DecodeError>;

fn fail<T>(path: &str, message: impl Into<String>) -> DResult<T> {
    Err(DecodeError {
        path: path.to_string(),
        message: message.into(),
    })
}

fn at(path: &str, i: usize) -> String {
    format!("{path}[{i}]")
}

fn field(path: &str, name: &str) -> String {
    format!("{path}.{name}")
}

fn as_list<'a>(m: &'a Metadatum, path: &str) -> DResult<&'a [Metadatum]> {
    match m {
        Metadatum::List(xs) => Ok(xs),
        other => fail(path, format!("expected array, found {}", other.kind_name())),
    }
}

fn as_map<'a>(m: &'a Metadatum, path: &str) -> DResult<&'a [(Metadatum, Metadatum)]> {
    match m {
        Metadatum::Map(entries) => Ok(entries),
        other => fail(path, format!("expected map, found {}", other.kind_name())),
    }
}

fn as_int(m: &Metadatum, path: &str) -> DResult<i128> {
    match m {
        Metadatum::Int(i) => Ok(i.get()),
        other => fail(
            path,
            format!("expected integer, found {}", other.kind_name()),
        ),
    }
}

fn as_uint(m: &Metadatum, path: &str) -> DResult<u64> {
    let v = as_int(m, path)?;
    u64::try_from(v).or_else(|_| fail(path, format!("expected unsigned integer, found {v}")))
}

fn as_text<'a>(m: &'a Metadatum, path: &str) -> DResult<&'a str> {
    match m {
        Metadatum::Text(s) => Ok(s),
        other => fail(path, format!("expected text, found {}", other.kind_name())),
    }
}

fn as_hash<const N: usize>(m: &Metadatum, path: &str) -> DResult<Hash<N>> {
    match m {
        Metadatum::Bytes(b) => Hash::from_slice(b).map_or_else(
            || {
                fail(
                    path,
                    format!("expected {N}-byte value, got {} bytes", b.len()),
                )
            },
            Ok,
        ),
        other => fail(
            path,
            format!("expected {N}-byte byte string, found {}", other.kind_name()),
        ),
    }
}

fn expect_len(xs: &[Metadatum], min: usize, max: usize, path: &str) -> DResult<()> {
    if xs.len() < min || xs.len() > max {
        if min == max {
            return fail(
                path,
                format!("expected array of length {min}, got {}", xs.len()),
            );
        }
        return fail(
            path,
            format!("expected array of length {min}..{max}, got {}", xs.len()),
        );
    }
    Ok(())
}

/// `flag = uint .le 1`.
fn flag(m: &Metadatum, path: &str) -> DResult<bool> {
    match as_uint(m, path)? {
        0 => Ok(false),
        1 => Ok(true),
        v => fail(path, format!("invalid flag {v} (expected 0 or 1)")),
    }
}

fn chunked_text(m: &Metadatum, path: &str) -> DResult<ChunkedText> {
    match m {
        Metadatum::Text(s) => Ok(ChunkedText::Single(s.clone())),
        Metadatum::List(xs) => {
            if xs.is_empty() {
                return fail(path, "chunked_text array must be non-empty");
            }
            let chunks = xs
                .iter()
                .enumerate()
                .map(|(i, x)| as_text(x, &at(path, i)).map(str::to_string))
                .collect::<DResult<Vec<_>>>()?;
            Ok(ChunkedText::Chunks(chunks))
        }
        other => fail(
            path,
            format!(
                "expected chunked_text (text or array of text), found {}",
                other.kind_name()
            ),
        ),
    }
}

fn chunked_bytes(m: &Metadatum, path: &str) -> DResult<ChunkedBytes> {
    match m {
        Metadatum::Bytes(b) => Ok(ChunkedBytes::Single(b.clone())),
        Metadatum::List(xs) => {
            // `[+ bytes]`. The only caller, `decode_response_answers`, rejects `[]` before it
            // gets here (with its own message); the check keeps this function correct on its
            // own and is pinned by a unit test.
            if xs.is_empty() {
                return fail(path, "chunked_bytes array must be non-empty");
            }
            let chunks = xs
                .iter()
                .enumerate()
                .map(|(i, x)| match x {
                    Metadatum::Bytes(b) => Ok(b.clone()),
                    other => fail(
                        &at(path, i),
                        format!("expected byte string chunk, found {}", other.kind_name()),
                    ),
                })
                .collect::<DResult<Vec<_>>>()?;
            Ok(ChunkedBytes::Chunks(chunks))
        }
        other => fail(
            path,
            format!("expected chunked_bytes, found {}", other.kind_name()),
        ),
    }
}

/// Values of the known keys of a record, indexed by key.
type KnownValues<'a> = Vec<Option<&'a Metadatum>>;
/// Entries with other keys, in wire order.
type UnknownEntries = Vec<(Metadatum, Metadatum)>;

/// Reads an integer-keyed record map: returns the values of `known` keys (by key) and the other
/// entries, rejecting duplicate keys.
fn record<'a>(
    m: &'a Metadatum,
    path: &str,
    known: std::ops::RangeInclusive<u64>,
) -> DResult<(KnownValues<'a>, UnknownEntries)> {
    let entries = as_map(m, path)?;
    let mut encoded: Vec<Vec<u8>> = entries.iter().map(|(k, _)| k.to_cbor()).collect();
    encoded.sort();
    if encoded.windows(2).any(|w| w[0] == w[1]) {
        return fail(
            path,
            "duplicate map key (CIP-179 maps must not repeat keys)",
        );
    }
    let mut values = vec![None; (*known.end() + 1) as usize];
    let mut unknown = Vec::new();
    for (k, v) in entries {
        match k.as_u64() {
            Some(n) if known.contains(&n) => values[n as usize] = Some(v),
            _ => unknown.push((k.clone(), v.clone())),
        }
    }
    Ok((values, unknown))
}

fn required_key<'a>(
    values: &[Option<&'a Metadatum>],
    key: usize,
    name: &str,
    path: &str,
) -> DResult<&'a Metadatum> {
    values[key].map_or_else(|| fail(path, format!("missing key {key} ({name})")), Ok)
}

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

impl SurveyRef {
    /// Decodes `[tx_id, uint .size 2]`.
    pub fn from_metadatum(m: &Metadatum) -> DResult<SurveyRef> {
        decode_survey_ref(m, "survey_ref")
    }

    /// Encodes `[tx_id, index]`.
    pub fn to_metadatum(&self) -> Metadatum {
        Metadatum::List(vec![
            Metadatum::bytes(self.tx_id.0.to_vec()),
            Metadatum::uint(self.index as u64),
        ])
    }
}

fn decode_survey_ref(m: &Metadatum, path: &str) -> DResult<SurveyRef> {
    let xs = as_list(m, path)?;
    expect_len(xs, 2, 2, path)?;
    let tx_id = as_hash::<32>(&xs[0], &at(path, 0))?;
    let index = as_uint(&xs[1], &at(path, 1))?;
    let index = u16::try_from(index).or_else(|_| {
        fail(
            &at(path, 1),
            format!("survey index {index} exceeds uint .size 2"),
        )
    })?;
    Ok(SurveyRef { tx_id, index })
}

impl Credential {
    /// Decodes `[0, addr_keyhash] / [1, script_hash]`.
    pub fn from_metadatum(m: &Metadatum) -> DResult<Credential> {
        decode_credential(m, "credential")
    }

    /// Encodes `[tag, hash]`.
    pub fn to_metadatum(&self) -> Metadatum {
        Metadatum::List(vec![
            Metadatum::uint(self.tag()),
            Metadatum::bytes(self.hash().0.to_vec()),
        ])
    }
}

fn decode_credential(m: &Metadatum, path: &str) -> DResult<Credential> {
    let xs = as_list(m, path)?;
    expect_len(xs, 2, 2, path)?;
    let tag = as_uint(&xs[0], &at(path, 0))?;
    let hash = as_hash::<28>(&xs[1], &at(path, 1))?;
    match tag {
        0 => Ok(Credential::Key(hash)),
        1 => Ok(Credential::Script(hash)),
        t => fail(&at(path, 0), format!("unknown credential tag {t}")),
    }
}

fn decode_role(m: &Metadatum, path: &str) -> DResult<Role> {
    let v = as_uint(m, path)?;
    Role::from_u64(v).map_or_else(|| fail(path, format!("unknown role {v}")), Ok)
}

impl ChunkedText {
    /// Encodes the wire form.
    pub fn to_metadatum(&self) -> Metadatum {
        match self {
            ChunkedText::Single(s) => Metadatum::text(s.clone()),
            ChunkedText::Chunks(cs) => {
                Metadatum::List(cs.iter().map(|c| Metadatum::text(c.clone())).collect())
            }
        }
    }
}

impl ChunkedBytes {
    /// Encodes the wire form.
    pub fn to_metadatum(&self) -> Metadatum {
        match self {
            ChunkedBytes::Single(b) => Metadatum::bytes(b.clone()),
            ChunkedBytes::Chunks(cs) => {
                Metadatum::List(cs.iter().map(|c| Metadatum::bytes(c.clone())).collect())
            }
        }
    }
}

impl ContentAnchor {
    /// Encodes `[uri, hash]`.
    pub fn to_metadatum(&self) -> Metadatum {
        Metadatum::List(vec![
            self.uri.to_metadatum(),
            Metadatum::bytes(self.hash.0.to_vec()),
        ])
    }
}

fn decode_content_anchor(m: &Metadatum, path: &str) -> DResult<ContentAnchor> {
    let xs = as_list(m, path)?;
    expect_len(xs, 2, 2, path)?;
    Ok(ContentAnchor {
        uri: chunked_text(&xs[0], &at(path, 0))?,
        hash: as_hash::<32>(&xs[1], &at(path, 1))?,
    })
}

// ---------------------------------------------------------------------------------------------
// Definition
// ---------------------------------------------------------------------------------------------

fn decode_submission_mode(m: &Metadatum, path: &str) -> DResult<SubmissionMode> {
    let xs = as_list(m, path)?;
    if xs.is_empty() {
        return fail(path, "submission_mode must not be empty");
    }
    match as_uint(&xs[0], &at(path, 0))? {
        0 => {
            expect_len(xs, 1, 1, path)?;
            Ok(SubmissionMode::Public)
        }
        1 => {
            expect_len(xs, 4, 4, path)?;
            Ok(SubmissionMode::Sealed {
                chain_hash: as_hash::<32>(&xs[1], &at(path, 1))?,
                round: as_uint(&xs[2], &at(path, 2))?,
                padding_size: as_uint(&xs[3], &at(path, 3))?,
            })
        }
        t => fail(&at(path, 0), format!("unknown submission mode tag {t}")),
    }
}

fn encode_submission_mode(m: &SubmissionMode) -> Metadatum {
    match m {
        SubmissionMode::Public => Metadatum::List(vec![Metadatum::uint(0)]),
        SubmissionMode::Sealed {
            chain_hash,
            round,
            padding_size,
        } => Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::bytes(chain_hash.0.to_vec()),
            Metadatum::uint(*round),
            Metadatum::uint(*padding_size),
        ]),
    }
}

fn decode_options_or_count(m: &Metadatum, path: &str) -> DResult<OptionsOrCount> {
    match m {
        Metadatum::Int(_) => Ok(OptionsOrCount::Count(as_uint(m, path)?)),
        Metadatum::List(xs) => Ok(OptionsOrCount::Options(
            xs.iter()
                .enumerate()
                .map(|(i, x)| as_text(x, &at(path, i)).map(str::to_string))
                .collect::<DResult<_>>()?,
        )),
        other => fail(
            path,
            format!(
                "expected options (array of text) or option count, found {}",
                other.kind_name()
            ),
        ),
    }
}

fn encode_options_or_count(o: &OptionsOrCount) -> Metadatum {
    match o {
        OptionsOrCount::Options(labels) => {
            Metadatum::List(labels.iter().map(|l| Metadatum::text(l.clone())).collect())
        }
        OptionsOrCount::Count(n) => Metadatum::uint(*n),
    }
}

fn decode_numeric_constraints(m: &Metadatum, path: &str) -> DResult<NumericConstraints> {
    let xs = as_list(m, path)?;
    expect_len(xs, 2, 3, path)?;
    Ok(NumericConstraints {
        min: as_int(&xs[0], &at(path, 0))?,
        max: as_int(&xs[1], &at(path, 1))?,
        step: xs.get(2).map(|s| as_uint(s, &at(path, 2))).transpose()?,
    })
}

/// # Panics
/// If `v` lies outside the metadata integer range `[-2^64, 2^64 - 1]`. Decoded values never do;
/// [`crate::validate`] reports out-of-range values of hand-built records
/// (`ProblemCode::IntegerOutOfRange`) so callers can check before encoding.
fn int_metadatum(v: i128) -> Metadatum {
    Metadatum::Int(
        crate::metadatum::MetaInt::new(v)
            .expect("integer outside the metadata range [-2^64, 2^64-1]"),
    )
}

fn encode_numeric_constraints(c: &NumericConstraints) -> Metadatum {
    let mut xs = vec![int_metadatum(c.min), int_metadatum(c.max)];
    if let Some(step) = c.step {
        xs.push(Metadatum::uint(step));
    }
    Metadatum::List(xs)
}

fn decode_rating_scale(m: &Metadatum, path: &str) -> DResult<RatingScale> {
    match m {
        Metadatum::Int(_) => Ok(RatingScale::Count(as_uint(m, path)?)),
        Metadatum::List(xs) => match xs.first() {
            None => fail(path, "empty rating_scale"),
            Some(Metadatum::Text(_)) => Ok(RatingScale::Labels(
                xs.iter()
                    .enumerate()
                    .map(|(i, x)| as_text(x, &at(path, i)).map(str::to_string))
                    .collect::<DResult<_>>()?,
            )),
            Some(_) => Ok(RatingScale::Numeric(decode_numeric_constraints(m, path)?)),
        },
        other => fail(
            path,
            format!("expected rating_scale, found {}", other.kind_name()),
        ),
    }
}

fn encode_rating_scale(s: &RatingScale) -> Metadatum {
    match s {
        RatingScale::Numeric(c) => encode_numeric_constraints(c),
        RatingScale::Labels(labels) => {
            Metadatum::List(labels.iter().map(|l| Metadatum::text(l.clone())).collect())
        }
        RatingScale::Count(n) => Metadatum::uint(*n),
    }
}

impl Question {
    /// Decodes a `survey_question`.
    pub fn from_metadatum(m: &Metadatum) -> DResult<Question> {
        decode_question(m, "question")
    }

    /// Encodes the question (a false `required` flag is omitted).
    pub fn to_metadatum(&self) -> Metadatum {
        let mut xs = vec![Metadatum::uint(self.kind.tag()), self.prompt.to_metadatum()];
        match &self.kind {
            QuestionKind::Custom { method_schema } => xs.push(method_schema.to_metadatum()),
            QuestionKind::SingleChoice { options } => xs.push(encode_options_or_count(options)),
            QuestionKind::MultiSelect {
                options,
                min_selections,
                max_selections,
            } => {
                xs.push(encode_options_or_count(options));
                xs.push(Metadatum::uint(*min_selections));
                xs.push(Metadatum::uint(*max_selections));
            }
            QuestionKind::Ranking {
                options,
                min_ranked,
                max_ranked,
            } => {
                xs.push(encode_options_or_count(options));
                xs.push(Metadatum::uint(*min_ranked));
                xs.push(Metadatum::uint(*max_ranked));
            }
            QuestionKind::NumericRange { constraints } => {
                xs.push(encode_numeric_constraints(constraints))
            }
            QuestionKind::PointsAllocation { options, budget } => {
                xs.push(encode_options_or_count(options));
                xs.push(Metadatum::uint(*budget));
            }
            QuestionKind::Rating {
                options,
                scale,
                require_all,
            } => {
                xs.push(encode_options_or_count(options));
                xs.push(encode_rating_scale(scale));
                xs.push(Metadatum::uint(*require_all as u64));
            }
        }
        if self.required {
            xs.push(Metadatum::uint(1));
        }
        Metadatum::List(xs)
    }
}

fn decode_question(m: &Metadatum, path: &str) -> DResult<Question> {
    let xs = as_list(m, path)?;
    if xs.len() < 2 {
        return fail(
            path,
            format!("question array too short ({} elements)", xs.len()),
        );
    }
    let tag = as_uint(&xs[0], &at(path, 0))?;
    let prompt = chunked_text(&xs[1], &at(path, 1))?;
    // Length without the optional trailing `required` flag.
    let base = match tag {
        0 | 1 | 4 => 3,
        5 => 4,
        2 | 3 | 6 => 5,
        t => return fail(&at(path, 0), format!("unknown question tag {t}")),
    };
    expect_len(xs, base, base + 1, path)?;
    let required = match xs.get(base) {
        Some(f) => flag(f, &at(path, base))?,
        None => false,
    };
    let kind = match tag {
        0 => QuestionKind::Custom {
            method_schema: decode_content_anchor(&xs[2], &at(path, 2))?,
        },
        1 => QuestionKind::SingleChoice {
            options: decode_options_or_count(&xs[2], &at(path, 2))?,
        },
        2 => QuestionKind::MultiSelect {
            options: decode_options_or_count(&xs[2], &at(path, 2))?,
            min_selections: as_uint(&xs[3], &at(path, 3))?,
            max_selections: as_uint(&xs[4], &at(path, 4))?,
        },
        3 => QuestionKind::Ranking {
            options: decode_options_or_count(&xs[2], &at(path, 2))?,
            min_ranked: as_uint(&xs[3], &at(path, 3))?,
            max_ranked: as_uint(&xs[4], &at(path, 4))?,
        },
        4 => QuestionKind::NumericRange {
            constraints: decode_numeric_constraints(&xs[2], &at(path, 2))?,
        },
        5 => QuestionKind::PointsAllocation {
            options: decode_options_or_count(&xs[2], &at(path, 2))?,
            budget: as_uint(&xs[3], &at(path, 3))?,
        },
        6 => QuestionKind::Rating {
            options: decode_options_or_count(&xs[2], &at(path, 2))?,
            scale: decode_rating_scale(&xs[3], &at(path, 3))?,
            require_all: flag(&xs[4], &at(path, 4))?,
        },
        _ => unreachable!("tag checked above"),
    };
    Ok(Question {
        prompt,
        kind,
        required,
    })
}

impl PersonhoodPolicy {
    /// Decodes SPEC §7 `personhood_policy`.
    pub fn from_metadatum(m: &Metadatum) -> DResult<PersonhoodPolicy> {
        decode_personhood_policy(m, "personhood_policy")
    }

    /// Encodes `[script_hash, circuit_id, [+ [policy, asset]], sybil_model]`.
    pub fn to_metadatum(&self) -> Metadatum {
        Metadatum::List(vec![
            Metadatum::bytes(self.script_hash.0.to_vec()),
            Metadatum::bytes(self.circuit_id.0.to_vec()),
            Metadatum::List(
                self.issuers
                    .iter()
                    .map(|i| {
                        Metadatum::List(vec![
                            Metadatum::bytes(i.registry_policy.0.to_vec()),
                            Metadatum::bytes(i.asset_name.0.to_vec()),
                        ])
                    })
                    .collect(),
            ),
            Metadatum::uint(self.sybil_model),
        ])
    }
}

fn decode_personhood_policy(m: &Metadatum, path: &str) -> DResult<PersonhoodPolicy> {
    let xs = as_list(m, path)?;
    expect_len(xs, 4, 4, path)?;
    let issuers_path = at(path, 2);
    let issuers = as_list(&xs[2], &issuers_path)?;
    if issuers.is_empty() {
        return fail(
            &issuers_path,
            "issuer list must be non-empty ([+ issuer_ref])",
        );
    }
    let issuers = issuers
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let p = at(&issuers_path, i);
            let pair = as_list(x, &p)?;
            expect_len(pair, 2, 2, &p)?;
            Ok(IssuerRef {
                registry_policy: as_hash::<28>(&pair[0], &at(&p, 0))?,
                asset_name: as_hash::<32>(&pair[1], &at(&p, 1))?,
            })
        })
        .collect::<DResult<Vec<_>>>()?;
    Ok(PersonhoodPolicy {
        script_hash: as_hash::<28>(&xs[0], &at(path, 0))?,
        circuit_id: as_hash::<32>(&xs[1], &at(path, 1))?,
        issuers,
        sybil_model: as_uint(&xs[3], &at(path, 3))?,
    })
}

/// Wraps a body decoder so that, for a record of another `spec_version`, a structural error is
/// attributed to the version.
fn attribute_version<T>(spec_version: u64, path: &str, body: DResult<T>) -> DResult<T> {
    body.map_err(|e| {
        if spec_version == SPEC_VERSION {
            e
        } else {
            DecodeError {
                path: field(path, "spec_version"),
                message: format!("unsupported spec_version {spec_version} (this decoder implements v{SPEC_VERSION}); {e}"),
            }
        }
    })
}

impl SurveyDefinition {
    /// Decodes a `survey_definition` map.
    pub fn from_metadatum(m: &Metadatum) -> DResult<SurveyDefinition> {
        decode_definition(m, "definition")
    }

    /// Encodes the definition as a canonical map (unknown entries included).
    pub fn to_metadatum(&self) -> Metadatum {
        let mut entries = vec![
            (Metadatum::uint(0), Metadatum::uint(self.spec_version)),
            (Metadatum::uint(1), self.owner.to_metadatum()),
            (Metadatum::uint(2), self.title.to_metadatum()),
            (Metadatum::uint(3), self.description.to_metadatum()),
            (
                Metadatum::uint(4),
                Metadatum::List(
                    self.eligible_roles
                        .iter()
                        .map(|r| Metadatum::uint(r.as_u64()))
                        .collect(),
                ),
            ),
            (Metadatum::uint(5), Metadatum::uint(self.end_epoch)),
            (
                Metadatum::uint(6),
                encode_submission_mode(&self.submission_mode),
            ),
            (
                Metadatum::uint(7),
                Metadatum::List(self.questions.iter().map(Question::to_metadatum).collect()),
            ),
        ];
        if let Some(a) = &self.content_anchor {
            entries.push((Metadatum::uint(8), a.to_metadatum()));
        }
        match &self.personhood_policy {
            Some(PersonhoodPolicyEntry::Policy(p)) => {
                entries.push((Metadatum::uint(9), p.to_metadatum()))
            }
            Some(PersonhoodPolicyEntry::Malformed { raw, .. }) => {
                entries.push((Metadatum::uint(9), raw.clone()))
            }
            None => {}
        }
        entries.extend(self.unknown_entries.iter().cloned());
        Metadatum::Map(entries).canonical()
    }
}

/// Decodes a `survey_definition` map; `path` prefixes error paths.
pub fn decode_definition(m: &Metadatum, path: &str) -> DResult<SurveyDefinition> {
    let (values, unknown_entries) = record(m, path, 0..=9)?;
    let spec_version = as_uint(
        required_key(&values, 0, "spec_version", path)?,
        &field(path, "spec_version"),
    )?;
    let body = (|| -> DResult<SurveyDefinition> {
        let roles_path = field(path, "eligible_roles");
        let eligible_roles = as_list(
            required_key(&values, 4, "eligible_roles", path)?,
            &roles_path,
        )?
        .iter()
        .enumerate()
        .map(|(i, r)| decode_role(r, &at(&roles_path, i)))
        .collect::<DResult<Vec<_>>>()?;
        let q_path = field(path, "questions");
        let questions = as_list(required_key(&values, 7, "questions", path)?, &q_path)?
            .iter()
            .enumerate()
            .map(|(i, q)| decode_question(q, &at(&q_path, i)))
            .collect::<DResult<Vec<_>>>()?;
        Ok(SurveyDefinition {
            spec_version,
            owner: decode_credential(
                required_key(&values, 1, "owner", path)?,
                &field(path, "owner"),
            )?,
            title: chunked_text(
                required_key(&values, 2, "title", path)?,
                &field(path, "title"),
            )?,
            description: chunked_text(
                required_key(&values, 3, "description", path)?,
                &field(path, "description"),
            )?,
            eligible_roles,
            end_epoch: as_uint(
                required_key(&values, 5, "end_epoch", path)?,
                &field(path, "end_epoch"),
            )?,
            submission_mode: decode_submission_mode(
                required_key(&values, 6, "submission_mode", path)?,
                &field(path, "submission_mode"),
            )?,
            questions,
            content_anchor: values[8]
                .map(|a| decode_content_anchor(a, &field(path, "content_anchor")))
                .transpose()?,
            personhood_policy: values[9].map(|p| {
                match decode_personhood_policy(p, &field(path, "personhood_policy")) {
                    Ok(policy) => PersonhoodPolicyEntry::Policy(policy),
                    Err(e) => PersonhoodPolicyEntry::Malformed {
                        raw: p.clone(),
                        error: e.to_string(),
                    },
                }
            }),
            unknown_entries,
        })
    })();
    attribute_version(spec_version, path, body)
}

// ---------------------------------------------------------------------------------------------
// Response
// ---------------------------------------------------------------------------------------------

impl AnswerItem {
    /// Decodes an `answer_item`.
    pub fn from_metadatum(m: &Metadatum) -> DResult<AnswerItem> {
        decode_answer(m, "answer")
    }

    /// Encodes `[tag, question, value]`.
    pub fn to_metadatum(&self) -> Metadatum {
        let value = match self {
            AnswerItem::Custom { value, .. } => value.clone(),
            AnswerItem::SingleChoice { option, .. } => Metadatum::uint(*option),
            AnswerItem::MultiSelect { options, .. } => {
                Metadatum::List(options.iter().map(|o| Metadatum::uint(*o)).collect())
            }
            AnswerItem::Ranking { ranking, .. } => {
                Metadatum::List(ranking.iter().map(|o| Metadatum::uint(*o)).collect())
            }
            AnswerItem::Numeric { value, .. } => int_metadatum(*value),
            AnswerItem::Points { allocations, .. } => Metadatum::List(
                allocations
                    .iter()
                    .map(|(o, p)| Metadatum::List(vec![Metadatum::uint(*o), Metadatum::uint(*p)]))
                    .collect(),
            ),
            AnswerItem::Rating { ratings, .. } => Metadatum::List(
                ratings
                    .iter()
                    .map(|(o, r)| Metadatum::List(vec![Metadatum::uint(*o), int_metadatum(*r)]))
                    .collect(),
            ),
        };
        Metadatum::List(vec![
            Metadatum::uint(self.tag()),
            Metadatum::uint(self.question()),
            value,
        ])
    }
}

fn uint_list(m: &Metadatum, path: &str, non_empty: bool) -> DResult<Vec<u64>> {
    let xs = as_list(m, path)?;
    if non_empty && xs.is_empty() {
        return fail(path, "expected a non-empty array");
    }
    xs.iter()
        .enumerate()
        .map(|(i, x)| as_uint(x, &at(path, i)))
        .collect()
}

fn pair_list<T>(
    m: &Metadatum,
    path: &str,
    second: impl Fn(&Metadatum, &str) -> DResult<T>,
) -> DResult<Vec<(u64, T)>> {
    let xs = as_list(m, path)?;
    if xs.is_empty() {
        return fail(path, "expected a non-empty array of pairs");
    }
    xs.iter()
        .enumerate()
        .map(|(i, x)| {
            let p = at(path, i);
            let pair = as_list(x, &p)?;
            expect_len(pair, 2, 2, &p)?;
            Ok((
                as_uint(&pair[0], &at(&p, 0))?,
                second(&pair[1], &at(&p, 1))?,
            ))
        })
        .collect()
}

fn decode_answer(m: &Metadatum, path: &str) -> DResult<AnswerItem> {
    let xs = as_list(m, path)?;
    expect_len(xs, 3, 3, path)?;
    let tag = as_uint(&xs[0], &at(path, 0))?;
    let question = as_uint(&xs[1], &at(path, 1))?;
    let vp = at(path, 2);
    Ok(match tag {
        0 => AnswerItem::Custom {
            question,
            value: xs[2].clone(),
        },
        1 => AnswerItem::SingleChoice {
            question,
            option: as_uint(&xs[2], &vp)?,
        },
        2 => AnswerItem::MultiSelect {
            question,
            options: uint_list(&xs[2], &vp, false)?,
        },
        3 => AnswerItem::Ranking {
            question,
            ranking: uint_list(&xs[2], &vp, true)?,
        },
        4 => AnswerItem::Numeric {
            question,
            value: as_int(&xs[2], &vp)?,
        },
        5 => AnswerItem::Points {
            question,
            allocations: pair_list(&xs[2], &vp, as_uint)?,
        },
        6 => AnswerItem::Rating {
            question,
            ratings: pair_list(&xs[2], &vp, as_int)?,
        },
        t => return fail(&at(path, 0), format!("unknown answer tag {t}")),
    })
}

fn decode_response_answers(m: &Metadatum, path: &str) -> DResult<ResponseAnswers> {
    match m {
        Metadatum::Bytes(_) => Ok(ResponseAnswers::Sealed(chunked_bytes(m, path)?)),
        Metadatum::List(xs) => match xs.first() {
            None => fail(
                path,
                "response_answers must be non-empty ([+ answer_item] / chunked_bytes)",
            ),
            Some(Metadatum::Bytes(_)) => Ok(ResponseAnswers::Sealed(chunked_bytes(m, path)?)),
            Some(_) => Ok(ResponseAnswers::Public(
                xs.iter()
                    .enumerate()
                    .map(|(i, a)| decode_answer(a, &at(path, i)))
                    .collect::<DResult<_>>()?,
            )),
        },
        other => fail(
            path,
            format!(
                "expected answer array or ciphertext, found {}",
                other.kind_name()
            ),
        ),
    }
}

impl ResponseAnswers {
    /// Encodes the answers (array of items, or the ciphertext in its wire form).
    pub fn to_metadatum(&self) -> Metadatum {
        match self {
            ResponseAnswers::Public(items) => {
                Metadatum::List(items.iter().map(AnswerItem::to_metadatum).collect())
            }
            ResponseAnswers::Sealed(c) => c.to_metadatum(),
        }
    }
}

impl SurveyResponse {
    /// Decodes a `survey_response` map.
    pub fn from_metadatum(m: &Metadatum) -> DResult<SurveyResponse> {
        decode_response(m, "response")
    }

    /// Encodes the response as a canonical map (unknown entries included).
    pub fn to_metadatum(&self) -> Metadatum {
        let mut entries = vec![
            (Metadatum::uint(0), Metadatum::uint(self.spec_version)),
            (Metadatum::uint(1), self.survey_ref.to_metadatum()),
            (Metadatum::uint(2), Metadatum::uint(self.role.as_u64())),
            (Metadatum::uint(3), self.credential.to_metadatum()),
            (Metadatum::uint(4), self.answers.to_metadatum()),
        ];
        if let Some(r) = &self.rationale {
            entries.push((Metadatum::uint(5), r.to_metadatum()));
        }
        entries.extend(self.unknown_entries.iter().cloned());
        Metadatum::Map(entries).canonical()
    }
}

/// Decodes a `survey_response` map; `path` prefixes error paths.
pub fn decode_response(m: &Metadatum, path: &str) -> DResult<SurveyResponse> {
    let (values, unknown_entries) = record(m, path, 0..=5)?;
    let spec_version = as_uint(
        required_key(&values, 0, "spec_version", path)?,
        &field(path, "spec_version"),
    )?;
    let body = (|| -> DResult<SurveyResponse> {
        Ok(SurveyResponse {
            spec_version,
            survey_ref: decode_survey_ref(
                required_key(&values, 1, "survey_ref", path)?,
                &field(path, "survey_ref"),
            )?,
            role: decode_role(
                required_key(&values, 2, "role", path)?,
                &field(path, "role"),
            )?,
            credential: decode_credential(
                required_key(&values, 3, "credential", path)?,
                &field(path, "credential"),
            )?,
            answers: decode_response_answers(
                required_key(&values, 4, "answers", path)?,
                &field(path, "answers"),
            )?,
            rationale: values[5]
                .map(|a| decode_content_anchor(a, &field(path, "rationale")))
                .transpose()?,
            unknown_entries,
        })
    })();
    attribute_version(spec_version, path, body)
}

/// Decodes the plaintext of a revealed sealed response (CIP-179 "Sealed responses"): the
/// canonical CBOR of `[+ answer_item]` right-padded to `padding_size`. Reads the **first** CBOR
/// item and ignores what follows (trailing `0x00` bytes are not stripped first, since a trailing
/// integer `0` is the same byte). Decryption itself is out of scope for this crate.
pub fn decode_sealed_plaintext(plaintext: &[u8]) -> DResult<Vec<AnswerItem>> {
    let (m, _used) = crate::cbor::decode_prefix(plaintext).map_err(|e| DecodeError {
        path: "plaintext".into(),
        message: e.to_string(),
    })?;
    match decode_response_answers(&m, "plaintext")? {
        ResponseAnswers::Public(items) => Ok(items),
        ResponseAnswers::Sealed(_) => fail("plaintext", "expected an array of answer items"),
    }
}

/// Best-effort `survey_ref` of a response item that failed to decode (for audit attribution):
/// the value under key 1 if the item is a map and that value decodes.
pub fn peek_response_survey_ref(m: &Metadatum) -> Option<SurveyRef> {
    let v = m
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_u64() == Some(1))
        .map(|(_, v)| v)?;
    decode_survey_ref(v, "survey_ref").ok()
}

// ---------------------------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------------------------

/// Decodes a payload item by item (see [`PayloadItems`]). Fails only when the envelope
/// `[tag, [+ item]]` is unreadable: not a 2-element array, an unknown tag, or an empty or
/// non-array item list.
pub fn decode_payload_items(m: &Metadatum) -> DResult<PayloadItems> {
    let path = "payload";
    let xs = as_list(m, path)?;
    expect_len(xs, 2, 2, path)?;
    let tag = as_uint(&xs[0], &at(path, 0))?;
    let items = as_list(&xs[1], &at(path, 1))?;
    if items.is_empty() {
        return fail(&at(path, 1), "payload item array must be non-empty");
    }
    Ok(match tag {
        0 => PayloadItems::Definitions(
            items
                .iter()
                .enumerate()
                .map(|(i, d)| decode_definition(d, &format!("payload.definitions[{i}]")))
                .collect(),
        ),
        1 => PayloadItems::Responses(
            items
                .iter()
                .enumerate()
                .map(|(i, r)| decode_response(r, &format!("payload.responses[{i}]")))
                .collect(),
        ),
        2 => PayloadItems::Cancellations(
            items
                .iter()
                .enumerate()
                .map(|(i, c)| decode_survey_ref(c, &format!("payload.cancellations[{i}]")))
                .collect(),
        ),
        t => return fail(&at(path, 0), format!("unknown payload tag {t}")),
    })
}

impl Payload {
    /// Strict decoding: the envelope and every item must decode.
    pub fn from_metadatum(m: &Metadatum) -> DResult<Payload> {
        fn all<T>(items: Vec<DResult<T>>) -> DResult<Vec<T>> {
            items.into_iter().collect()
        }
        Ok(match decode_payload_items(m)? {
            PayloadItems::Definitions(items) => Payload::Definitions(all(items)?),
            PayloadItems::Responses(items) => Payload::Responses(all(items)?),
            PayloadItems::Cancellations(items) => Payload::Cancellations(all(items)?),
        })
    }

    /// Strict decoding of the label-17 entry of decoded transaction metadata.
    pub fn from_metadata(entries: &[(u64, Metadatum)]) -> DResult<Payload> {
        match metadata_label(entries, CIP179_LABEL) {
            Some(m) => Payload::from_metadatum(m),
            None => fail("metadata", "no metadata under label 17"),
        }
    }

    /// The payload tag (0 definitions, 1 responses, 2 cancellations).
    pub fn tag(&self) -> u64 {
        match self {
            Payload::Definitions(_) => 0,
            Payload::Responses(_) => 1,
            Payload::Cancellations(_) => 2,
        }
    }

    /// Encodes `[tag, [items…]]`.
    pub fn to_metadatum(&self) -> Metadatum {
        let items = match self {
            Payload::Definitions(ds) => ds.iter().map(SurveyDefinition::to_metadatum).collect(),
            Payload::Responses(rs) => rs.iter().map(SurveyResponse::to_metadatum).collect(),
            Payload::Cancellations(cs) => cs.iter().map(SurveyRef::to_metadatum).collect(),
        };
        Metadatum::List(vec![Metadatum::uint(self.tag()), Metadatum::List(items)])
    }

    /// The full transaction metadata `{17: payload}` as deterministic CBOR, ready for
    /// `cardano-cli ... --metadata-cbor-file`.
    pub fn to_metadata_cbor(&self) -> Vec<u8> {
        crate::metadatum::encode_metadata(&[(CIP179_LABEL, self.to_metadatum())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadatum::MetaInt;

    fn h28(b: u8) -> Hash28 {
        Hash([b; 28])
    }
    fn h32(b: u8) -> Hash32 {
        Hash([b; 32])
    }

    fn sample_definition() -> SurveyDefinition {
        SurveyDefinition {
            spec_version: 5,
            owner: Credential::Key(h28(0xcd)),
            title: ChunkedText::new("Title"),
            description: ChunkedText::Chunks(vec!["first ".into(), "second".into()]),
            eligible_roles: vec![Role::DRep, Role::Keyholder],
            end_epoch: 504,
            submission_mode: SubmissionMode::Public,
            questions: vec![
                Question {
                    prompt: "custom".into(),
                    kind: QuestionKind::Custom {
                        method_schema: ContentAnchor {
                            uri: "ipfs://x".into(),
                            hash: h32(1),
                        },
                    },
                    required: true,
                },
                Question {
                    prompt: "single".into(),
                    kind: QuestionKind::SingleChoice {
                        options: OptionsOrCount::Options(vec!["a".into(), "b".into()]),
                    },
                    required: false,
                },
                Question {
                    prompt: "multi".into(),
                    kind: QuestionKind::MultiSelect {
                        options: OptionsOrCount::Options(vec!["a".into(), "b".into(), "c".into()]),
                        min_selections: 0,
                        max_selections: 2,
                    },
                    required: false,
                },
                Question {
                    prompt: "rank".into(),
                    kind: QuestionKind::Ranking {
                        options: OptionsOrCount::Options(vec!["a".into(), "b".into(), "c".into()]),
                        min_ranked: 1,
                        max_ranked: 3,
                    },
                    required: false,
                },
                Question {
                    prompt: "num".into(),
                    kind: QuestionKind::NumericRange {
                        constraints: NumericConstraints {
                            min: -100,
                            max: 100,
                            step: Some(5),
                        },
                    },
                    required: false,
                },
                Question {
                    prompt: "points".into(),
                    kind: QuestionKind::PointsAllocation {
                        options: OptionsOrCount::Options(vec!["a".into(), "b".into()]),
                        budget: 100,
                    },
                    required: false,
                },
                Question {
                    prompt: "rating".into(),
                    kind: QuestionKind::Rating {
                        options: OptionsOrCount::Options(vec!["a".into(), "b".into()]),
                        scale: RatingScale::Labels(vec!["bad".into(), "ok".into(), "good".into()]),
                        require_all: true,
                    },
                    required: true,
                },
            ],
            content_anchor: None,
            personhood_policy: Some(PersonhoodPolicyEntry::Policy(PersonhoodPolicy {
                script_hash: h28(0x50),
                circuit_id: h32(0xc1),
                issuers: vec![IssuerRef {
                    registry_policy: h28(0x77),
                    asset_name: h32(0x01),
                }],
                sybil_model: 0,
            })),
            unknown_entries: vec![(Metadatum::uint(42), Metadatum::text("future"))],
        }
    }

    #[test]
    fn definition_round_trip_including_key9_and_unknown_keys() {
        let d = sample_definition();
        let m = d.to_metadatum();
        // Keys come out in ascending order: 0..7, 9, 42.
        let keys: Vec<u64> = m
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_u64().unwrap())
            .collect();
        assert_eq!(keys, vec![0, 1, 2, 3, 4, 5, 6, 7, 9, 42]);
        let back = SurveyDefinition::from_metadatum(&m).unwrap();
        assert_eq!(back, d);
        // And through CBOR.
        let cbor = m.to_cbor();
        assert_eq!(
            SurveyDefinition::from_metadatum(&Metadatum::from_cbor(&cbor).unwrap()).unwrap(),
            d
        );
    }

    #[test]
    fn required_flag_explicit_zero_and_invalid() {
        let q = Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::text("p"),
            Metadatum::List(vec![Metadatum::text("a"), Metadatum::text("b")]),
            Metadatum::uint(0),
        ]);
        let decoded = Question::from_metadatum(&q).unwrap();
        assert!(!decoded.required);
        // Re-encoded canonically: the false flag is omitted.
        assert_eq!(decoded.to_metadatum().as_list().unwrap().len(), 3);
        let mut bad = q.as_list().unwrap().to_vec();
        bad[3] = Metadatum::uint(2);
        assert!(Question::from_metadatum(&Metadatum::List(bad))
            .unwrap_err()
            .message
            .contains("invalid flag 2"));
    }

    #[test]
    fn question_shapes() {
        // Rating needs the mandatory require_all flag (a v4-style 4-element rating is rejected).
        let v4_rating = Metadatum::List(vec![
            Metadatum::uint(6),
            Metadatum::text("p"),
            Metadatum::uint(3),
            Metadatum::uint(5),
        ]);
        assert!(Question::from_metadatum(&v4_rating).is_err());
        // Rating scale shapes.
        let scale = |s: Metadatum| {
            Question::from_metadatum(&Metadatum::List(vec![
                Metadatum::uint(6),
                Metadatum::text(""),
                Metadatum::uint(3),
                s,
                Metadatum::uint(0),
            ]))
        };
        assert!(matches!(
            scale(Metadatum::uint(5)).unwrap().kind,
            QuestionKind::Rating {
                scale: RatingScale::Count(5),
                ..
            }
        ));
        assert!(matches!(
            scale(Metadatum::List(vec![
                Metadatum::uint(1),
                Metadatum::uint(5)
            ]))
            .unwrap()
            .kind,
            QuestionKind::Rating {
                scale: RatingScale::Numeric(NumericConstraints {
                    min: 1,
                    max: 5,
                    step: None
                }),
                ..
            }
        ));
        assert!(matches!(
            scale(Metadatum::List(vec![
                Metadatum::text("lo"),
                Metadatum::text("hi")
            ]))
            .unwrap()
            .kind,
            QuestionKind::Rating {
                scale: RatingScale::Labels(_),
                ..
            }
        ));
        assert!(scale(Metadatum::List(vec![])).is_err());
        assert!(scale(Metadatum::List(vec![
            Metadatum::text("lo"),
            Metadatum::uint(1)
        ]))
        .is_err());
        // Unknown tag, wrong arity.
        assert!(Question::from_metadatum(&Metadatum::List(vec![
            Metadatum::uint(7),
            Metadatum::text("")
        ]))
        .is_err());
        assert!(Question::from_metadatum(&Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::text(""),
            Metadatum::uint(2),
            Metadatum::uint(1),
            Metadatum::uint(1)
        ]))
        .is_err());
        // Negative step is not a uint.
        assert!(Question::from_metadatum(&Metadatum::List(vec![
            Metadatum::uint(4),
            Metadatum::text(""),
            Metadatum::List(vec![
                Metadatum::uint(1),
                Metadatum::uint(9),
                Metadatum::int(-1i64)
            ])
        ]))
        .is_err());
    }

    #[test]
    fn response_round_trip_all_answer_types() {
        let r = SurveyResponse {
            spec_version: 5,
            survey_ref: SurveyRef {
                tx_id: h32(0xbb),
                index: 3,
            },
            role: Role::Keyholder,
            credential: Credential::Key(h28(0x11)),
            answers: ResponseAnswers::Public(vec![
                AnswerItem::Custom {
                    question: 0,
                    value: Metadatum::Map(vec![(
                        Metadatum::text("k"),
                        Metadatum::bytes(vec![1, 2]),
                    )]),
                },
                AnswerItem::SingleChoice {
                    question: 1,
                    option: 1,
                },
                AnswerItem::MultiSelect {
                    question: 2,
                    options: vec![],
                },
                AnswerItem::Ranking {
                    question: 3,
                    ranking: vec![2, 0],
                },
                AnswerItem::Numeric {
                    question: 4,
                    value: -55,
                },
                AnswerItem::Points {
                    question: 5,
                    allocations: vec![(0, 60), (1, 40)],
                },
                AnswerItem::Rating {
                    question: 6,
                    ratings: vec![(0, 2), (1, 0)],
                },
            ]),
            rationale: Some(ContentAnchor {
                uri: ChunkedText::new(&"u".repeat(100)),
                hash: h32(2),
            }),
            unknown_entries: vec![],
        };
        let m = r.to_metadatum();
        assert_eq!(SurveyResponse::from_metadatum(&m).unwrap(), r);
        let payload = Payload::Responses(vec![r.clone(), r]);
        let cbor = payload.to_metadata_cbor();
        let entries = crate::metadatum::decode_metadata(&cbor).unwrap();
        assert_eq!(Payload::from_metadata(&entries).unwrap(), payload);
    }

    #[test]
    fn sealed_answers() {
        let mk = |answers: Metadatum| {
            SurveyResponse::from_metadatum(&Metadatum::Map(vec![
                (Metadatum::uint(0), Metadatum::uint(5)),
                (
                    Metadatum::uint(1),
                    SurveyRef {
                        tx_id: h32(1),
                        index: 0,
                    }
                    .to_metadatum(),
                ),
                (Metadatum::uint(2), Metadatum::uint(0)),
                (Metadatum::uint(3), Credential::Key(h28(2)).to_metadatum()),
                (Metadatum::uint(4), answers),
            ]))
        };
        let single = mk(Metadatum::bytes(vec![9u8; 10])).unwrap();
        assert_eq!(
            single.answers,
            ResponseAnswers::Sealed(ChunkedBytes::Single(vec![9u8; 10]))
        );
        let chunks = mk(Metadatum::List(vec![
            Metadatum::bytes(vec![1u8; 64]),
            Metadatum::bytes(vec![2u8; 3]),
        ]))
        .unwrap();
        assert!(
            matches!(chunks.answers, ResponseAnswers::Sealed(ChunkedBytes::Chunks(ref c)) if c.len() == 2)
        );
        assert!(mk(Metadatum::List(vec![
            Metadatum::bytes(vec![1]),
            Metadatum::uint(1)
        ]))
        .is_err());
        assert!(mk(Metadatum::List(vec![])).is_err());
    }

    #[test]
    fn record_rules() {
        let base = sample_definition().to_metadatum();
        let mut entries = base.as_map().unwrap().to_vec();
        // Duplicate key.
        entries.push((Metadatum::uint(5), Metadatum::uint(1)));
        let err = SurveyDefinition::from_metadatum(&Metadatum::Map(entries)).unwrap_err();
        assert!(err.message.contains("duplicate"), "{err}");
        // Missing key.
        let missing: Vec<_> = base
            .as_map()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.as_u64() != Some(7))
            .cloned()
            .collect();
        let err = SurveyDefinition::from_metadatum(&Metadatum::Map(missing)).unwrap_err();
        assert_eq!(err.to_string(), "definition: missing key 7 (questions)");
        // Unknown role.
        let mut bad_role = base.as_map().unwrap().to_vec();
        bad_role[4].1 = Metadatum::List(vec![Metadatum::uint(5)]);
        let err = SurveyDefinition::from_metadatum(&Metadatum::Map(bad_role)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "definition.eligible_roles[0]: unknown role 5"
        );
        // A future spec_version whose shape differs is attributed to the version.
        let mut v6 = base.as_map().unwrap().to_vec();
        v6[0].1 = Metadatum::uint(6);
        v6[6].1 = Metadatum::uint(0);
        let err = SurveyDefinition::from_metadatum(&Metadatum::Map(v6)).unwrap_err();
        assert!(
            err.message.starts_with("unsupported spec_version 6"),
            "{err}"
        );
    }

    #[test]
    fn malformed_key9_is_kept_raw() {
        let mut d = sample_definition();
        let raw = Metadatum::List(vec![
            Metadatum::bytes(vec![0x50; 28]),
            Metadatum::bytes(vec![1; 32]),
            Metadatum::List(vec![]),
            Metadatum::uint(0),
        ]);
        let mut entries = d.to_metadatum().as_map().unwrap().to_vec();
        for e in entries.iter_mut() {
            if e.0 == Metadatum::uint(9) {
                e.1 = raw.clone();
            }
        }
        let back = SurveyDefinition::from_metadatum(&Metadatum::Map(entries)).unwrap();
        match &back.personhood_policy {
            Some(PersonhoodPolicyEntry::Malformed { raw: r, error }) => {
                assert_eq!(r, &raw);
                assert!(error.contains("non-empty"), "{error}");
            }
            other => panic!("expected malformed key 9, got {other:?}"),
        }
        assert!(back.personhood_policy().is_none());
        d.personhood_policy = back.personhood_policy.clone();
        assert_eq!(
            SurveyDefinition::from_metadatum(&d.to_metadatum()).unwrap(),
            back
        );
    }

    #[test]
    fn payload_items_keep_positions() {
        let good = sample_definition().to_metadatum();
        let m = Metadatum::List(vec![
            Metadatum::uint(0),
            Metadatum::List(vec![Metadatum::uint(3), good.clone()]),
        ]);
        match decode_payload_items(&m).unwrap() {
            PayloadItems::Definitions(items) => {
                assert!(items[0].is_err());
                assert!(items[1].is_ok());
                assert_eq!(
                    items[0].as_ref().unwrap_err().path,
                    "payload.definitions[0]"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(Payload::from_metadatum(&m).is_err());
        // Envelope errors.
        assert!(decode_payload_items(&Metadatum::List(vec![
            Metadatum::uint(3),
            Metadatum::List(vec![good])
        ]))
        .is_err());
        assert!(decode_payload_items(&Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::List(vec![])
        ]))
        .is_err());
        assert!(decode_payload_items(&Metadatum::List(vec![Metadatum::uint(1)])).is_err());
    }

    #[test]
    fn sealed_plaintext_with_padding() {
        let answers = vec![
            AnswerItem::SingleChoice {
                question: 0,
                option: 0,
            },
            AnswerItem::Numeric {
                question: 1,
                value: 0,
            },
        ];
        let mut plaintext = ResponseAnswers::Public(answers.clone())
            .to_metadatum()
            .to_cbor();
        // The canonical encoding ends in 0x00 (the integer 0), exactly like the padding.
        assert_eq!(plaintext.last(), Some(&0u8));
        plaintext.resize(64, 0);
        assert_eq!(decode_sealed_plaintext(&plaintext).unwrap(), answers);
        assert!(decode_sealed_plaintext(&[0u8; 8]).is_err()); // first item is the integer 0
        assert!(decode_sealed_plaintext(&hex::decode("80").unwrap()).is_err()); // [] is not [+ answer_item]
    }

    /// The non-empty arrays of the CDDL (`[+ …]`) that no semantic rule backs up: an empty
    /// chunked_text array, an empty rating or points list, an empty chunked_bytes array.
    #[test]
    fn non_empty_cddl_arrays() {
        // chunked_text = bounded_text / [+ bounded_text]: `[]` is not text (title of a
        // definition, prompt of a question).
        let mut entries = sample_definition()
            .to_metadatum()
            .as_map()
            .unwrap()
            .to_vec();
        entries[2].1 = Metadatum::List(vec![]);
        let err = SurveyDefinition::from_metadatum(&Metadatum::Map(entries)).unwrap_err();
        assert_eq!(err.path, "definition.title");
        assert!(err.message.contains("non-empty"), "{err}");
        assert!(Question::from_metadatum(&Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::List(vec![]),
            Metadatum::List(vec![Metadatum::text("a"), Metadatum::text("b")]),
        ]))
        .is_err());
        // rating_answer = [6, uint, [+ [uint, int]]]: with require_all = 0 nothing else would
        // reject `[6, q, []]`. points_allocation_answer shares the rule.
        for tag in [5u64, 6] {
            let err = AnswerItem::from_metadatum(&Metadatum::List(vec![
                Metadatum::uint(tag),
                Metadatum::uint(0),
                Metadatum::List(vec![]),
            ]))
            .unwrap_err();
            assert!(err.message.contains("non-empty"), "tag {tag}: {err}");
        }
        // ranking_answer = [3, uint, [+ uint]].
        assert!(AnswerItem::from_metadatum(&Metadatum::List(vec![
            Metadatum::uint(3),
            Metadatum::uint(0),
            Metadatum::List(vec![]),
        ]))
        .is_err());
        // chunked_bytes on its own (its caller rejects `[]` first).
        let err = chunked_bytes(&Metadatum::List(vec![]), "p").unwrap_err();
        assert!(err.message.contains("non-empty"), "{err}");
    }

    #[test]
    fn survey_ref_index_bounds_and_peek() {
        let ok = Metadatum::List(vec![Metadatum::bytes(vec![1; 32]), Metadatum::uint(65535)]);
        assert_eq!(SurveyRef::from_metadatum(&ok).unwrap().index, 65535);
        let too_big = Metadatum::List(vec![Metadatum::bytes(vec![1; 32]), Metadatum::uint(65536)]);
        assert!(SurveyRef::from_metadatum(&too_big).is_err());
        let short = Metadatum::List(vec![Metadatum::bytes(vec![1; 31]), Metadatum::uint(0)]);
        assert!(SurveyRef::from_metadatum(&short).is_err());
        let malformed_response = Metadatum::Map(vec![
            (Metadatum::uint(1), ok.clone()),
            (Metadatum::uint(2), Metadatum::uint(9)),
        ]);
        assert_eq!(
            peek_response_survey_ref(&malformed_response),
            Some(SurveyRef {
                tx_id: h32(1),
                index: 65535
            })
        );
        assert!(SurveyResponse::from_metadatum(&malformed_response).is_err());
        let _ = MetaInt::from(0u8);
    }
}
