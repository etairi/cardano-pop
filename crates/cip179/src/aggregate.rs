//! Per-question aggregation over counted responses (CIP-179 "Abstain semantics": each question
//! is tallied independently; an omitted question is an abstain).
//!
//! Option-indexed results are dense (every option listed, zeros included) when the question has
//! at most [`MAX_DENSE_OPTIONS`] options; otherwise only answered options are listed. An option
//! count is attacker-controlled in external-content mode, so the output never grows with it.

use std::collections::BTreeMap;

use crate::metadatum::Metadatum;
use crate::model::{
    AnswerItem, OptionsOrCount, Question, QuestionKind, ResponseAnswers, SurveyDefinition,
    SurveyResponse,
};
use crate::report::*;

/// Largest option count listed densely.
pub const MAX_DENSE_OPTIONS: u64 = 1024;

fn answer_to(r: &SurveyResponse, question: u64) -> Option<&AnswerItem> {
    match &r.answers {
        ResponseAnswers::Public(items) => items.iter().find(|a| a.question() == question),
        ResponseAnswers::Sealed(_) => None,
    }
}

fn option_counts(
    options: &OptionsOrCount,
    counts: &BTreeMap<u64, u64>,
) -> (Vec<OptionCount>, bool) {
    let n = options.len();
    if n <= MAX_DENSE_OPTIONS {
        let list = (0..n)
            .map(|i| OptionCount {
                index: i,
                label: options.label(i).map(str::to_string),
                count: counts.get(&i).copied().unwrap_or(0),
            })
            .collect();
        (list, false)
    } else {
        let list = counts
            .iter()
            .map(|(&i, &c)| OptionCount {
                index: i,
                label: options.label(i).map(str::to_string),
                count: c,
            })
            .collect();
        (list, true)
    }
}

/// Indices to list for a per-option aggregate: all options when dense, else the answered ones.
fn listed_indices(
    options: &OptionsOrCount,
    answered: impl Iterator<Item = u64>,
) -> (Vec<u64>, bool) {
    let n = options.len();
    if n <= MAX_DENSE_OPTIONS {
        ((0..n).collect(), false)
    } else {
        let set: std::collections::BTreeSet<u64> = answered.collect();
        (set.into_iter().collect(), true)
    }
}

/// Exact median of sorted values: the middle value, or the mean of the two middle values
/// (written with a trailing `.5` when it is not an integer).
pub fn exact_median(sorted: &[i128]) -> Option<String> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    if n % 2 == 1 {
        return Some(sorted[n / 2].to_string());
    }
    // |values| ≤ 2^64, so the sum fits in i128.
    let s = sorted[n / 2 - 1] + sorted[n / 2];
    if s % 2 == 0 {
        Some((s / 2).to_string())
    } else {
        let t = s / 2; // truncates toward zero
        if s < 0 {
            Some(format!("-{}.5", t.unsigned_abs()))
        } else {
            Some(format!("{t}.5"))
        }
    }
}

/// Tallies one question over `responses` (already validated and deduplicated).
pub fn tally_question(index: u64, q: &Question, responses: &[&SurveyResponse]) -> QuestionTally {
    let answers: Vec<&AnswerItem> = responses
        .iter()
        .filter_map(|r| answer_to(r, index))
        .collect();
    let answered = answers.len() as u64;
    let abstained = responses.len() as u64 - answered;
    let result = match &q.kind {
        QuestionKind::SingleChoice { options } => {
            let mut counts = BTreeMap::new();
            for a in &answers {
                if let AnswerItem::SingleChoice { option, .. } = a {
                    *counts.entry(*option).or_insert(0u64) += 1;
                }
            }
            let (options, sparse) = option_counts(options, &counts);
            QuestionResult::SingleChoice { options, sparse }
        }
        QuestionKind::MultiSelect { options, .. } => {
            let mut counts = BTreeMap::new();
            let mut none_selected = 0;
            for a in &answers {
                if let AnswerItem::MultiSelect { options: sel, .. } = a {
                    if sel.is_empty() {
                        none_selected += 1;
                    }
                    for o in sel {
                        *counts.entry(*o).or_insert(0u64) += 1;
                    }
                }
            }
            let (options, sparse) = option_counts(options, &counts);
            QuestionResult::MultiSelect {
                options,
                none_selected,
                sparse,
            }
        }
        QuestionKind::Ranking { options, .. } => {
            let mut first = BTreeMap::new();
            let mut ballots: BTreeMap<Vec<u64>, u64> = BTreeMap::new();
            for a in &answers {
                if let AnswerItem::Ranking { ranking, .. } = a {
                    if let Some(top) = ranking.first() {
                        *first.entry(*top).or_insert(0u64) += 1;
                    }
                    *ballots.entry(ranking.clone()).or_insert(0) += 1;
                }
            }
            let (first_preferences, sparse) = option_counts(options, &first);
            let mut ballots: Vec<RankingBallot> = ballots
                .into_iter()
                .map(|(ranking, count)| RankingBallot { ranking, count })
                .collect();
            // Most frequent first; ties in ballot order (deterministic).
            ballots.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.ranking.cmp(&b.ranking))
            });
            QuestionResult::Ranking {
                first_preferences,
                ballots,
                sparse,
            }
        }
        QuestionKind::NumericRange { .. } => {
            let mut values: Vec<i128> = answers
                .iter()
                .filter_map(|a| match a {
                    AnswerItem::Numeric { value, .. } => Some(*value),
                    _ => None,
                })
                .collect();
            values.sort_unstable();
            let sum: i128 = values.iter().sum();
            let mut hist: BTreeMap<i128, u64> = BTreeMap::new();
            for v in &values {
                *hist.entry(*v).or_insert(0) += 1;
            }
            QuestionResult::Numeric {
                min: values.first().copied(),
                max: values.last().copied(),
                sum,
                mean: (!values.is_empty()).then(|| sum as f64 / values.len() as f64),
                median: exact_median(&values),
                values: hist
                    .into_iter()
                    .map(|(value, count)| ValueCount { value, count })
                    .collect(),
            }
        }
        QuestionKind::PointsAllocation { options, budget } => {
            let mut totals: BTreeMap<u64, (u128, u64)> = BTreeMap::new();
            for a in &answers {
                if let AnswerItem::Points { allocations, .. } = a {
                    for (o, p) in allocations {
                        let e = totals.entry(*o).or_insert((0, 0));
                        e.0 += *p as u128;
                        e.1 += 1;
                    }
                }
            }
            let (indices, sparse) = listed_indices(options, totals.keys().copied());
            let list = indices
                .into_iter()
                .map(|i| {
                    let (total, allocators) = totals.get(&i).copied().unwrap_or((0, 0));
                    OptionPoints {
                        index: i,
                        label: options.label(i).map(str::to_string),
                        total,
                        allocators,
                        mean: (answered > 0).then(|| total as f64 / answered as f64),
                    }
                })
                .collect();
            QuestionResult::Points {
                budget: *budget,
                options: list,
                sparse,
            }
        }
        QuestionKind::Rating { options, .. } => {
            let mut sums: BTreeMap<u64, (i128, u64)> = BTreeMap::new();
            for a in &answers {
                if let AnswerItem::Rating { ratings, .. } = a {
                    for (o, r) in ratings {
                        let e = sums.entry(*o).or_insert((0, 0));
                        e.0 += *r;
                        e.1 += 1;
                    }
                }
            }
            let (indices, sparse) = listed_indices(options, sums.keys().copied());
            let list = indices
                .into_iter()
                .map(|i| {
                    let (sum, raters) = sums.get(&i).copied().unwrap_or((0, 0));
                    OptionRating {
                        index: i,
                        label: options.label(i).map(str::to_string),
                        raters,
                        sum,
                        mean: (raters > 0).then(|| sum as f64 / raters as f64),
                    }
                })
                .collect();
            QuestionResult::Rating {
                options: list,
                sparse,
            }
        }
        QuestionKind::Custom { .. } => {
            let mut distinct: BTreeMap<Vec<u8>, (Metadatum, u64)> = BTreeMap::new();
            for a in &answers {
                if let AnswerItem::Custom { value, .. } = a {
                    distinct
                        .entry(value.to_cbor())
                        .or_insert_with(|| (value.canonical(), 0))
                        .1 += 1;
                }
            }
            let mut values: Vec<(Vec<u8>, CustomValue)> = distinct
                .into_iter()
                .map(|(k, (value, count))| (k, CustomValue { value, count }))
                .collect();
            values.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
            QuestionResult::Custom {
                values: values.into_iter().map(|(_, v)| v).collect(),
            }
        }
    };
    QuestionTally {
        index,
        kind: q.kind.type_name().to_string(),
        prompt: q.prompt.joined(),
        answered,
        abstained,
        result,
    }
}

/// Tallies every question of `def` over `responses`.
pub fn tally_questions(
    def: &SurveyDefinition,
    responses: &[&SurveyResponse],
) -> Vec<QuestionTally> {
    def.questions
        .iter()
        .enumerate()
        .map(|(i, q)| tally_question(i as u64, q, responses))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medians() {
        assert_eq!(exact_median(&[]), None);
        assert_eq!(exact_median(&[5]), Some("5".into()));
        assert_eq!(exact_median(&[1, 2]), Some("1.5".into()));
        assert_eq!(exact_median(&[1, 3]), Some("2".into()));
        assert_eq!(exact_median(&[-2, -1]), Some("-1.5".into()));
        assert_eq!(exact_median(&[-1, 0]), Some("-0.5".into()));
        assert_eq!(exact_median(&[-3, 1, 2, 10]), Some("1.5".into()));
        let big = (1i128 << 64) - 1;
        assert_eq!(exact_median(&[big, big]), Some(big.to_string()));
        assert_eq!(
            exact_median(&[-(1i128 << 64), -(1i128 << 64) + 1]),
            Some("-18446744073709551615.5".into())
        );
    }
}
