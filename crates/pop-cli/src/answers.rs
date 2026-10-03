//! The `--answers` JSON of `vote prepare`, `vote change` and `drep vote`, turned into CIP-179
//! answer items for a given survey definition and validated with `cip179::validate_answers`.
//!
//! Two forms are accepted:
//!
//! * **by question** (the type comes from the definition): a JSON object keyed by question index,
//!   e.g. `{"0": "Yes", "1": [0, 2], "2": 42}`. Per question type:
//!   single-choice: an option index or inline label; multi-select and ranking: a list of option
//!   indices or labels (ranking: most preferred first); numeric-range: an integer;
//!   points-allocation: `{"<option>": points}` or `[[option, points], …]`; rating:
//!   `{"<option>": rating}` or `[[option, rating], …]`; custom: a metadatum in the cardano-cli
//!   detailed schema (`{"int": 1}`, `{"string": "…"}`, `{"list": […]}`, …);
//! * **CIP-179 arrays**: a JSON list of `answer_item`s as in the CDDL, `[[tag, question, value], …]`
//!   (integers and lists only; custom answers need the first form).
//!
//! A question left out is an abstain (CIP-179 "Abstain semantics").

use anyhow::{anyhow, bail, Context, Result};
use cip179::{AnswerItem, Metadatum, OptionsOrCount, QuestionKind, SurveyDefinition};
use serde_json::Value;

/// Parses and validates `answers` against `def`.
pub fn parse_answers(def: &SurveyDefinition, answers: &Value) -> Result<Vec<AnswerItem>> {
    let items = match answers {
        Value::Object(map) => {
            let mut items = Vec::with_capacity(map.len());
            for (k, v) in map {
                let q: u64 = k.trim().parse().map_err(|_| anyhow!("answer key {k:?} is not a question index"))?;
                let question = def
                    .questions
                    .get(usize::try_from(q).unwrap_or(usize::MAX))
                    .ok_or_else(|| anyhow!("question {q} does not exist (the survey has {})", def.questions.len()))?;
                items.push(
                    answer_for(q, &question.kind, v).with_context(|| format!("answer to question {q} ({})", question.kind.type_name()))?,
                );
            }
            items.sort_by_key(AnswerItem::question);
            items
        }
        Value::Array(list) => {
            list.iter().enumerate().map(|(i, v)| answer_from_array(v).with_context(|| format!("answers[{i}]"))).collect::<Result<_>>()?
        }
        _ => bail!("answers must be a JSON object keyed by question index, or a list of CIP-179 answer arrays"),
    };
    let problems = cip179::validate_answers(def, &items);
    if cip179::has_errors(&problems) {
        let list: Vec<String> = problems.iter().map(|p| p.to_string()).collect();
        bail!("the answers do not satisfy the survey: {}", list.join("; "));
    }
    Ok(items)
}

/// An option given as an index or as an inline label.
fn option_index(options: &OptionsOrCount, v: &Value) -> Result<u64> {
    if let Some(i) = v.as_u64() {
        return Ok(i);
    }
    if let Some(label) = v.as_str() {
        if let OptionsOrCount::Options(labels) = options {
            if let Some(i) = labels.iter().position(|l| l == label) {
                return Ok(i as u64);
            }
            bail!("no option labelled {label:?} (options: {})", labels.iter().map(|l| format!("{l:?}")).collect::<Vec<_>>().join(", "));
        }
        bail!("the survey has no inline labels; give option indices");
    }
    bail!("expected an option index or label, got {v}")
}

fn option_list(options: &OptionsOrCount, v: &Value) -> Result<Vec<u64>> {
    v.as_array().ok_or_else(|| anyhow!("expected a list of options, got {v}"))?.iter().map(|o| option_index(options, o)).collect()
}

fn int_i128(v: &Value) -> Result<i128> {
    if let Some(i) = v.as_i64() {
        return Ok(i as i128);
    }
    if let Some(u) = v.as_u64() {
        return Ok(u as i128);
    }
    bail!("expected an integer, got {v}")
}

/// `{"<option>": n}` or `[[option, n], …]`.
fn option_pairs<T>(options: &OptionsOrCount, v: &Value, value: impl Fn(&Value) -> Result<T>) -> Result<Vec<(u64, T)>> {
    let mut pairs = option_pairs_unsorted(options, v, value)?;
    pairs.sort_by_key(|(o, _)| *o);
    Ok(pairs)
}

fn option_pairs_unsorted<T>(options: &OptionsOrCount, v: &Value, value: impl Fn(&Value) -> Result<T>) -> Result<Vec<(u64, T)>> {
    match v {
        Value::Object(m) => m
            .iter()
            .map(|(k, n)| {
                let key = match k.parse::<u64>() {
                    Ok(i) => Value::from(i),
                    Err(_) => Value::from(k.as_str()),
                };
                Ok((option_index(options, &key)?, value(n)?))
            })
            .collect(),
        Value::Array(xs) => xs
            .iter()
            .map(|p| match p.as_array().map(Vec::as_slice) {
                Some([o, n]) => Ok((option_index(options, o)?, value(n)?)),
                _ => bail!("expected an [option, value] pair, got {p}"),
            })
            .collect(),
        _ => bail!("expected {{\"<option>\": value}} or [[option, value], …], got {v}"),
    }
}

fn answer_for(question: u64, kind: &QuestionKind, v: &Value) -> Result<AnswerItem> {
    Ok(match kind {
        QuestionKind::SingleChoice { options } => AnswerItem::SingleChoice { question, option: option_index(options, v)? },
        QuestionKind::MultiSelect { options, .. } => AnswerItem::MultiSelect { question, options: option_list(options, v)? },
        QuestionKind::Ranking { options, .. } => AnswerItem::Ranking { question, ranking: option_list(options, v)? },
        QuestionKind::NumericRange { .. } => AnswerItem::Numeric { question, value: int_i128(v)? },
        QuestionKind::PointsAllocation { options, .. } => AnswerItem::Points {
            question,
            allocations: option_pairs(options, v, |n| n.as_u64().ok_or_else(|| anyhow!("points must be a non-negative integer, got {n}")))?,
        },
        QuestionKind::Rating { options, .. } => AnswerItem::Rating { question, ratings: option_pairs(options, v, int_i128)? },
        QuestionKind::Custom { .. } => AnswerItem::Custom {
            question,
            value: Metadatum::from_detailed_json(v)
                .map_err(|e| anyhow!("custom answers are metadata in the cardano-cli detailed schema: {e}"))?,
        },
    })
}

/// `[tag, question, value]` with integer / list values.
fn answer_from_array(v: &Value) -> Result<AnswerItem> {
    let xs = v.as_array().ok_or_else(|| anyhow!("expected [tag, question, value], got {v}"))?;
    let [tag, q, value] = xs.as_slice() else { bail!("expected [tag, question, value], got {v}") };
    let tag = tag.as_u64().ok_or_else(|| anyhow!("tag must be an integer"))?;
    let question = q.as_u64().ok_or_else(|| anyhow!("question index must be a non-negative integer"))?;
    let uints = |v: &Value| -> Result<Vec<u64>> {
        v.as_array()
            .ok_or_else(|| anyhow!("expected a list"))?
            .iter()
            .map(|x| x.as_u64().ok_or_else(|| anyhow!("expected a non-negative integer, got {x}")))
            .collect()
    };
    fn pairs(v: &Value) -> Result<Vec<(u64, &Value)>> {
        v.as_array()
            .ok_or_else(|| anyhow!("expected a list of pairs"))?
            .iter()
            .map(|p| match p.as_array().map(Vec::as_slice) {
                Some([o, n]) => Ok((o.as_u64().ok_or_else(|| anyhow!("option index must be a non-negative integer"))?, n)),
                _ => bail!("expected an [option, value] pair, got {p}"),
            })
            .collect()
    }
    Ok(match tag {
        1 => AnswerItem::SingleChoice {
            question,
            option: value.as_u64().ok_or_else(|| anyhow!("single-choice value must be an option index"))?,
        },
        2 => AnswerItem::MultiSelect { question, options: uints(value)? },
        3 => AnswerItem::Ranking { question, ranking: uints(value)? },
        4 => AnswerItem::Numeric { question, value: int_i128(value)? },
        5 => AnswerItem::Points {
            question,
            allocations: pairs(value)?
                .into_iter()
                .map(|(o, n)| Ok((o, n.as_u64().ok_or_else(|| anyhow!("points must be a non-negative integer"))?)))
                .collect::<Result<_>>()?,
        },
        6 => {
            AnswerItem::Rating { question, ratings: pairs(value)?.into_iter().map(|(o, n)| Ok((o, int_i128(n)?))).collect::<Result<_>>()? }
        }
        0 => bail!("custom answers need the by-question form (a detailed-schema metadatum)"),
        t => bail!("unknown answer tag {t}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::tests::sample_definition;
    use serde_json::json;

    #[test]
    fn by_question_form_uses_the_definition() {
        let def = sample_definition();
        let items = parse_answers(
            &def,
            &json!({"0": "No", "1": [0, "Ledger"], "2": [2, 0], "3": 40, "4": {"0": 60, "Ledger": 40}, "5": [[0, 5], [1, 3]]}),
        )
        .unwrap();
        assert_eq!(
            items,
            vec![
                AnswerItem::SingleChoice { question: 0, option: 1 },
                AnswerItem::MultiSelect { question: 1, options: vec![0, 1] },
                AnswerItem::Ranking { question: 2, ranking: vec![2, 0] },
                AnswerItem::Numeric { question: 3, value: 40 },
                AnswerItem::Points { question: 4, allocations: vec![(0, 60), (1, 40)] },
                AnswerItem::Rating { question: 5, ratings: vec![(0, 5), (1, 3)] },
            ]
        );
        // a subset is an abstain on the others
        assert_eq!(parse_answers(&def, &json!({"0": 2})).unwrap(), vec![AnswerItem::SingleChoice { question: 0, option: 2 }]);
    }

    #[test]
    fn array_form_matches_the_cddl() {
        let def = sample_definition();
        let items = parse_answers(&def, &json!([[1, 0, 0], [4, 3, 35], [5, 4, [[1, 100]]]])).unwrap();
        assert_eq!(items[0], AnswerItem::SingleChoice { question: 0, option: 0 });
        assert_eq!(items[1], AnswerItem::Numeric { question: 3, value: 35 });
        assert_eq!(items[2], AnswerItem::Points { question: 4, allocations: vec![(1, 100)] });
    }

    #[test]
    fn invalid_answers_are_refused_with_the_reason() {
        let def = sample_definition();
        let err = |v: Value| format!("{:#}", parse_answers(&def, &v).unwrap_err());
        assert!(err(json!({"9": 0})).contains("does not exist"));
        assert!(err(json!({"0": "Maybe"})).contains("no option labelled"));
        assert!(err(json!({"0": 7})).contains("do not satisfy"), "option out of range");
        assert!(err(json!({"3": 41})).contains("do not satisfy"), "off the step grid");
        assert!(err(json!({"4": {"0": 50}})).contains("do not satisfy"), "points must sum to the budget");
        assert!(err(json!({})).contains("do not satisfy"), "a public response needs an answer");
        assert!(err(json!([[0, 0, 1]])).contains("custom"));
        assert!(err(json!("yes")).contains("JSON object"));
    }
}
