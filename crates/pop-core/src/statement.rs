//! The attestation statement (SPEC §5.1) and day-number helpers.
//!
//! * `survey_ref = (survey_tx_id: 32 B, survey_index < 65536)` ([`SurveyRef`]); `kh` is the
//!   28-byte Cardano payment key hash of the per-survey voting key.
//! * `ctx_bytes = T_CTX ‖ survey_tx_id ‖ BE2(survey_index)`, `H(ctx) = hash_to_curve_b256(ctx_bytes)`.
//! * `statement = int_le(B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh)[0..31])` (248 bits,
//!   so always a canonical field element; the holder signs its `LE32` encoding, zkbk
//!   `encode_statement`).
//! * `nullifier = x([K]·H(ctx))` (the DDH PRF of zkbk `prf::ddh`, context-specific key of
//!   [CGLMPS26, Fig. 3]).
//! * `today` is a day number: `day(t) = ⌊t / D⌋`, `D = 86 400 000` ms, for a POSIX time `t` in ms.
//!
//! The calendar helpers (proleptic Gregorian, days since 1970-01-01) are H. Hinnant's
//! `days_from_civil` / `civil_from_days` algorithms.

use ark_ed_on_bls12_381::EdwardsConfig;
use ark_ff::PrimeField;
use fp_snark::prf::ddh;
use serde::{Deserialize, Serialize};

use crate::consts::{DAY_MS, KEY_HASH_LEN, T_CTX, T_STMT};
use crate::encoding::blake2b_256;
use crate::h2c::{hash_to_curve_b256, hash_to_curve_b256_with_hint, H2CHint};
use crate::{Fq, JubjubAffine, JubjubScalar, PopError, Result};

/// A CIP-179 survey reference: the definition transaction id and the survey's index in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SurveyRef {
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub tx_id: [u8; 32],
    /// `survey_index < 65536` by type.
    pub index: u16,
}

impl SurveyRef {
    pub fn new(tx_id: [u8; 32], index: u64) -> Result<Self> {
        let index = u16::try_from(index).map_err(|_| PopError::Invalid(format!("survey_index {index} >= 65536")))?;
        Ok(SurveyRef { tx_id, index })
    }

    /// `survey_tx_id ‖ BE2(survey_index)`.
    pub fn bytes(&self) -> [u8; 34] {
        let mut out = [0u8; 34];
        out[..32].copy_from_slice(&self.tx_id);
        out[32..].copy_from_slice(&self.index.to_be_bytes());
        out
    }
}

/// `ctx_bytes = T_CTX ‖ survey_tx_id ‖ BE2(survey_index)`.
pub fn ctx_bytes(survey: &SurveyRef) -> Vec<u8> {
    [T_CTX, &survey.bytes()[..]].concat()
}

/// `H(ctx) = hash_to_curve_b256(ctx_bytes)`.
pub fn h_ctx(survey: &SurveyRef) -> JubjubAffine {
    hash_to_curve_b256(&ctx_bytes(survey))
}

/// `H(ctx)` with the hint the on-chain verifier checks (SPEC §2.2).
pub fn h_ctx_with_hint(survey: &SurveyRef) -> Result<(JubjubAffine, H2CHint)> {
    hash_to_curve_b256_with_hint(&ctx_bytes(survey))
}

/// The 31 statement-digest bytes `B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh)[0..31]`.
pub fn statement_digest_bytes(survey: &SurveyRef, kh: &[u8; KEY_HASH_LEN]) -> [u8; 31] {
    let h = blake2b_256(&[T_STMT, &survey.bytes(), kh]);
    let mut out = [0u8; 31];
    out.copy_from_slice(&h[..31]);
    out
}

/// `statement = int_le(B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh)[0..31])`.
pub fn statement(survey: &SurveyRef, kh: &[u8; KEY_HASH_LEN]) -> Fq {
    // 31 bytes = 248 bits < q: no reduction happens
    Fq::from_le_bytes_mod_order(&statement_digest_bytes(survey, kh))
}

/// `nullifier = x([K]·H(ctx))`.
pub fn nullifier(prf_key: &JubjubScalar, survey: &SurveyRef) -> Fq {
    ddh::evaluate_with_base::<EdwardsConfig>(prf_key, &h_ctx(survey))
}

// ---------------------------------------------------------------------------------------------
// Day numbers and calendar dates
// ---------------------------------------------------------------------------------------------

/// `day(t) = ⌊t / D⌋` for a POSIX time `t` in milliseconds.
pub fn day_of_posix_ms(t_ms: u64) -> u64 {
    t_ms / DAY_MS
}

/// `[today·D, (today+1)·D)`: the POSIX-ms interval (lower inclusive, upper exclusive) of day
/// `today`. A vote transaction's validity interval must lie inside it (SPEC §6.2 item 4).
pub fn day_bounds_ms(today: u32) -> (u64, u64) {
    let lo = today as u64 * DAY_MS;
    (lo, lo + DAY_MS)
}

/// Days since 1970-01-01 of the proleptic Gregorian date `(y, m, d)` (negative before 1970).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (m as i64 + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + d as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Whether `y` is a Gregorian leap year.
pub fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Number of days of month `m` (1..=12) of year `y`.
pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// A calendar date (the `Date` attribute of the PHC). JSON form: `"YYYY-MM-DD"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    /// A valid proleptic-Gregorian date with `1 <= year <= 9999` (the range of zkbk's `Date`).
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 || day as u32 > days_in_month(year as i64, month as u32) {
            return Err(PopError::Invalid(format!("not a valid calendar date: {year:04}-{month:02}-{day:02}")));
        }
        Ok(Date { year, month, day })
    }

    /// Parses `"YYYY-MM-DD"`.
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split('-').collect();
        let bad = || PopError::Invalid(format!("date must be YYYY-MM-DD, got {s:?}"));
        if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
            return Err(bad());
        }
        let y = parts[0].parse::<u16>().map_err(|_| bad())?;
        let m = parts[1].parse::<u8>().map_err(|_| bad())?;
        let d = parts[2].parse::<u8>().map_err(|_| bad())?;
        Date::new(y, m, d)
    }

    /// Day number (days since 1970-01-01; negative before 1970).
    pub fn day_number(&self) -> i64 {
        days_from_civil(self.year as i64, self.month as u32, self.day as u32)
    }

    /// The date of a day number.
    pub fn from_day_number(z: i64) -> Result<Self> {
        let (y, m, d) = civil_from_days(z);
        let y = u16::try_from(y).map_err(|_| PopError::Invalid(format!("day {z} is outside years 1..=9999")))?;
        Date::new(y, m as u8, d as u8)
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for Date {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Date::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// `adult_since`: the day number on which a holder born on `dob` turns 18 (SPEC §3).
///
/// * The anniversary of a 29 February birth in a non-leap year is taken to be **1 March** (the
///   18th anniversary year `Y + 18` of a leap year `Y` is never a leap year, so this always
///   applies to 29 February births). This is the later of the two common legal conventions
///   (28 Feb / 1 Mar), so the credential never certifies adulthood before the holder's 18th
///   birthday under either convention.
/// * Holders who turned 18 before 1970-01-01 get `adult_since = 0` (the `UInt{32}` attribute
///   cannot be negative; any `today >= 0` is then after the birthday, as it should be).
pub fn adult_since(dob: &Date) -> Result<u32> {
    let y = dob.year as i64 + crate::consts::ADULT_AGE_YEARS as i64;
    let (m, d) = if dob.month == 2 && dob.day == 29 && !is_leap_year(y) { (3, 1) } else { (dob.month as u32, dob.day as u32) };
    let day = days_from_civil(y, m, d);
    u32::try_from(day.max(0)).map_err(|_| PopError::Invalid("adult_since does not fit in 32 bits".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::fq_to_biguint;
    use ark_ec::{AffineRepr, CurveGroup};

    #[test]
    fn calendar_roundtrip_and_known_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // 2026-10-02: 56 years (14 leap days) + 273 days of 2026 before 1 Oct + 1
        assert_eq!(days_from_civil(2026, 10, 2), 56 * 365 + 14 + 273 + 1);
        for z in -800_000i64..800_000 {
            if z % 997 != 0 {
                continue;
            }
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
            assert!(d >= 1 && d <= days_in_month(y, m));
        }
        // consecutive days
        for z in 0..3000 {
            let (y, m, d) = civil_from_days(z);
            let (y2, m2, d2) = civil_from_days(z + 1);
            assert!((y2, m2, d2) > (y, m, d));
        }
    }

    #[test]
    fn dates_parse_and_validate() {
        assert_eq!(Date::parse("2008-02-29").unwrap(), Date { year: 2008, month: 2, day: 29 });
        assert!(Date::parse("2007-02-29").is_err());
        assert!(Date::parse("1900-02-29").is_err());
        assert!(Date::parse("2000-02-29").is_ok());
        assert!(Date::parse("2000-13-01").is_err());
        assert!(Date::parse("2000-04-31").is_err());
        assert!(Date::parse("0000-01-01").is_err());
        assert!(Date::parse("2000-1-01").is_err());
        let d = Date::parse("1991-03-14").unwrap();
        assert_eq!(d.to_string(), "1991-03-14");
        assert_eq!(Date::from_day_number(d.day_number()).unwrap(), d);
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"1991-03-14\"");
        assert_eq!(serde_json::from_str::<Date>("\"1991-03-14\"").unwrap(), d);
    }

    #[test]
    fn adult_since_rules() {
        let a = adult_since(&Date::parse("2000-06-15").unwrap()).unwrap();
        assert_eq!(a as i64, days_from_civil(2018, 6, 15));
        // 29 February -> 1 March of the (non-leap) 18th-birthday year
        let a = adult_since(&Date::parse("2008-02-29").unwrap()).unwrap();
        assert_eq!(a as i64, days_from_civil(2026, 3, 1));
        assert!(!is_leap_year(2026));
        // born 28 Feb / 1 Mar of a leap year: plain anniversaries
        assert_eq!(adult_since(&Date::parse("2008-02-28").unwrap()).unwrap() as i64, days_from_civil(2026, 2, 28));
        assert_eq!(adult_since(&Date::parse("2008-03-01").unwrap()).unwrap() as i64, days_from_civil(2026, 3, 1));
        // before 1952: clamped to day 0
        assert_eq!(adult_since(&Date::parse("1940-01-01").unwrap()).unwrap(), 0);
        assert_eq!(adult_since(&Date::parse("1952-01-01").unwrap()).unwrap(), 0);
        assert_eq!(adult_since(&Date::parse("1952-01-02").unwrap()).unwrap(), 1);
    }

    #[test]
    fn day_helpers() {
        assert_eq!(day_of_posix_ms(0), 0);
        assert_eq!(day_of_posix_ms(DAY_MS - 1), 0);
        assert_eq!(day_of_posix_ms(DAY_MS), 1);
        assert_eq!(day_bounds_ms(20_728), (20_728 * DAY_MS, 20_729 * DAY_MS));
    }

    #[test]
    fn statement_and_context_definitions() {
        let survey = SurveyRef::new([7u8; 32], 258).unwrap();
        assert_eq!(&survey.bytes()[32..], &[1, 2]);
        assert!(SurveyRef::new([7u8; 32], 65536).is_err());
        let ctx = ctx_bytes(&survey);
        assert_eq!(&ctx[..T_CTX.len()], T_CTX);
        assert_eq!(ctx.len(), T_CTX.len() + 34);

        let kh = [9u8; KEY_HASH_LEN];
        let st = statement(&survey, &kh);
        let digest = blake2b_256(&[T_STMT, &[7u8; 32], &[1, 2], &kh]);
        let mut le31 = digest[..31].to_vec();
        le31.reverse();
        assert_eq!(fq_to_biguint(&st), num_bigint::BigUint::from_bytes_be(&le31));
        assert!(fq_to_biguint(&st).bits() <= 248);
        // binding: another voter or survey gives another statement
        assert_ne!(st, statement(&survey, &[8u8; KEY_HASH_LEN]));
        assert_ne!(st, statement(&SurveyRef::new([7u8; 32], 259).unwrap(), &kh));

        // nullifier = x([K]·H(ctx)), per survey
        let k = JubjubScalar::from(123456789u64);
        let n = nullifier(&k, &survey);
        assert_eq!(n, (h_ctx(&survey).into_group() * k).into_affine().x);
        assert_ne!(n, nullifier(&k, &SurveyRef::new([7u8; 32], 259).unwrap()));
        assert_eq!(h_ctx(&survey), h_ctx_with_hint(&survey).unwrap().0);
        assert!(!h_ctx(&survey).is_zero());
    }
}
