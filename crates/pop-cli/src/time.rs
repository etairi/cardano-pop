//! Slots, POSIX time, epochs and UTC day numbers.
//!
//! The ledger converts slots to time with the hard-fork combinator's era summaries (Ogmios
//! `queryLedgerState/eraSummaries`, relative to `queryNetwork/startTime`). [`ChainTime`] applies
//! them, so nothing here assumes the devnet's single slot length. Two rules depend on it:
//!
//! * SPEC §6.2 rule 4: a vote transaction's validity interval must lie inside the UTC day
//!   `today`, i.e. `lower ≥ today·D` and `upper ≤ (today+1)·D`, where Conway hands the script the
//!   POSIX time of `invalid_before` as an inclusive and that of `invalid_hereafter` as an exclusive
//!   bound ([`day_window`]);
//! * SPEC §7: a linked survey's `end_epoch` is the action's proposal epoch + `govActionLifetime`
//!   ([`ChainTime::epoch_of_slot`], [`ChainTime::epoch_first_slot`]).
//!
//! Every vote transaction gets a finite upper bound ([`upper_bound`]): `tip + ttl`, so that a
//! relayer that holds a co-signed transaction back cannot submit it after the TTL (and so let an
//! older answer override a newer one); the end of the survey's `end_epoch`, after which the
//! response would not count; and the forecast horizon. The ledger cannot translate a slot at or
//! beyond the horizon (the `end` of the last era summary) to POSIX time for a Plutus script, so
//! the latest usable exclusive upper bound is the horizon slot minus one (observed on the devnet:
//! `--invalid-hereafter` at the horizon fails with `TimeTranslationPastHorizon`, one slot
//! earlier succeeds).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

/// `D`: milliseconds per day (SPEC notation).
pub const DAY_MS: u64 = 86_400_000;

/// One era of the hard-fork combinator's summary, times relative to the system start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraSummary {
    /// First slot of the era.
    pub start_slot: u64,
    /// Time of `start_slot`, in ms after the system start.
    pub start_ms: u64,
    /// First epoch of the era.
    pub start_epoch: u64,
    /// End of the era (exclusive), or of the forecast horizon for the current era; `None` if
    /// unbounded.
    pub end: Option<EraBound>,
    /// Slots per epoch.
    pub epoch_length: u64,
    /// Milliseconds per slot.
    pub slot_length_ms: u64,
}

/// An era boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraBound {
    /// Slot.
    pub slot: u64,
    /// Time in ms after the system start.
    pub ms: u64,
    /// Epoch.
    pub epoch: u64,
}

/// The chain's slot ↔ time ↔ epoch conversion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainTime {
    /// System start, POSIX ms.
    pub system_start_ms: u64,
    /// Era summaries in chain order (zero-length eras included; they are skipped).
    pub eras: Vec<EraSummary>,
}

fn u64_at(v: &Value, path: &[&str]) -> Result<u64> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p).ok_or_else(|| anyhow!("era summary: missing {}", path.join(".")))?;
    }
    cur.as_u64().ok_or_else(|| anyhow!("era summary: {} is not a non-negative integer", path.join(".")))
}

/// Ogmios v6 `{"seconds": s}` or `{"milliseconds": ms}` time, in ms.
fn time_ms(v: &Value) -> Result<u64> {
    if let Some(ms) = v.get("milliseconds").and_then(Value::as_u64) {
        return Ok(ms);
    }
    if let Some(s) = v.get("seconds").and_then(Value::as_u64) {
        return s.checked_mul(1000).ok_or_else(|| anyhow!("era summary: time overflows"));
    }
    bail!("era summary: time must be {{seconds}} or {{milliseconds}}, got {v}")
}

fn bound(v: &Value) -> Result<EraBound> {
    Ok(EraBound {
        slot: u64_at(v, &["slot"])?,
        ms: time_ms(v.get("time").ok_or_else(|| anyhow!("era summary: missing time"))?)?,
        epoch: u64_at(v, &["epoch"])?,
    })
}

impl ChainTime {
    /// From Ogmios `queryNetwork/startTime` (an ISO-8601 UTC string) and
    /// `queryLedgerState/eraSummaries` (the `result` arrays).
    pub fn from_ogmios(start_time: &str, summaries: &Value) -> Result<ChainTime> {
        let system_start_ms = parse_iso8601_ms(start_time).with_context(|| format!("system start {start_time:?}"))?;
        let list = summaries.as_array().ok_or_else(|| anyhow!("era summaries must be a JSON array"))?;
        let mut eras = Vec::with_capacity(list.len());
        for e in list {
            let start = bound(e.get("start").ok_or_else(|| anyhow!("era summary: missing start"))?)?;
            let end = match e.get("end") {
                None | Some(Value::Null) => None,
                Some(b) => Some(bound(b)?),
            };
            let params = e.get("parameters").ok_or_else(|| anyhow!("era summary: missing parameters"))?;
            let slot_length_ms = time_ms(params.get("slotLength").ok_or_else(|| anyhow!("era summary: missing slotLength"))?)?;
            let epoch_length = u64_at(params, &["epochLength"])?;
            if slot_length_ms == 0 || epoch_length == 0 {
                bail!("era summary: zero slot or epoch length");
            }
            eras.push(EraSummary {
                start_slot: start.slot,
                start_ms: start.ms,
                start_epoch: start.epoch,
                end,
                epoch_length,
                slot_length_ms,
            });
        }
        let ct = ChainTime { system_start_ms, eras };
        if ct.live_eras().next().is_none() {
            bail!("no era with a positive length in the era summaries");
        }
        Ok(ct)
    }

    /// The eras that contain at least one slot (or are unbounded).
    fn live_eras(&self) -> impl Iterator<Item = &EraSummary> {
        self.eras.iter().filter(|e| e.end.is_none_or(|b| b.slot > e.start_slot))
    }

    fn last_era(&self) -> &EraSummary {
        self.live_eras().last().expect("checked in from_ogmios")
    }

    /// The era containing `slot`; slots beyond the last era's end use the last era (an
    /// extrapolation: see [`ChainTime::horizon_slot`]).
    fn era_of_slot(&self, slot: u64) -> &EraSummary {
        self.live_eras().find(|e| slot >= e.start_slot && e.end.is_none_or(|b| slot < b.slot)).unwrap_or_else(|| self.last_era())
    }

    /// The forecast horizon: the first slot the ledger cannot yet convert to time (the end of
    /// the last era summary), if bounded.
    pub fn horizon_slot(&self) -> Option<u64> {
        self.last_era().end.map(|b| b.slot)
    }

    /// POSIX ms at the start of `slot`: what a Plutus script sees for a validity bound at it.
    pub fn slot_to_ms(&self, slot: u64) -> u64 {
        let e = self.era_of_slot(slot);
        self.system_start_ms + e.start_ms + (slot - e.start_slot.min(slot)) * e.slot_length_ms
    }

    /// The slot containing the instant `t_ms` (floor); `None` before the system start.
    pub fn ms_to_slot(&self, t_ms: u64) -> Option<u64> {
        let rel = t_ms.checked_sub(self.system_start_ms)?;
        let e = self.live_eras().find(|e| rel >= e.start_ms && e.end.is_none_or(|b| rel < b.ms)).unwrap_or_else(|| self.last_era());
        Some(e.start_slot + (rel - e.start_ms.min(rel)) / e.slot_length_ms)
    }

    /// Epoch of `slot`.
    pub fn epoch_of_slot(&self, slot: u64) -> u64 {
        let e = self.era_of_slot(slot);
        e.start_epoch + (slot - e.start_slot.min(slot)) / e.epoch_length
    }

    /// First slot of `epoch`.
    pub fn epoch_first_slot(&self, epoch: u64) -> u64 {
        let e =
            self.live_eras().find(|e| epoch >= e.start_epoch && e.end.is_none_or(|b| epoch < b.epoch)).unwrap_or_else(|| self.last_era());
        e.start_slot + (epoch - e.start_epoch.min(epoch)) * e.epoch_length
    }
}

/// `day(t) = ⌊t / D⌋` (SPEC notation) as the `u32` day number of the circuit.
pub fn day_of_ms(t_ms: u64) -> Result<u32> {
    u32::try_from(t_ms / DAY_MS).map_err(|_| anyhow!("day number of {t_ms} ms exceeds 2^32"))
}

/// The current POSIX time in ms.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A validity interval as cardano-cli takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    /// `--invalid-before` (inclusive lower bound).
    pub invalid_before: u64,
    /// `--invalid-hereafter` (exclusive upper bound).
    pub invalid_hereafter: u64,
}

/// What bounds a vote transaction's validity interval besides the UTC day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowLimits {
    /// Slots of validity after the tip.
    pub ttl: u64,
    /// The fewest slots that must remain for inclusion; fewer is an error.
    pub min_slots: u64,
    /// The survey's `end_epoch`: a response in a later epoch does not count (CIP-179), and an
    /// attestation in a later epoch does not either (SPEC §8 rule 2).
    pub end_epoch: Option<u64>,
}

/// An upper bound and what set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpperBound {
    /// `--invalid-hereafter` (exclusive).
    pub slot: u64,
    /// The binding limit, for messages.
    pub limit: &'static str,
}

/// The latest exclusive upper bound of a vote transaction built at tip slot `tip`: the smallest
/// of `tip + ttl`, the first slot after the survey's `end_epoch`, and the last slot the ledger
/// can convert to time (the forecast horizon minus one). Fails if fewer than `min_slots` slots
/// remain.
pub fn upper_bound(ct: &ChainTime, tip: u64, limits: &WindowLimits) -> Result<UpperBound> {
    let mut b = UpperBound { slot: tip.saturating_add(limits.ttl), limit: "the TTL" };
    if let Some(e) = limits.end_epoch {
        let s = ct.epoch_first_slot(e.saturating_add(1));
        if s < b.slot {
            b = UpperBound { slot: s, limit: "the end of the survey's end_epoch" };
        }
    }
    if let Some(h) = ct.horizon_slot() {
        if h.saturating_sub(1) < b.slot {
            b = UpperBound { slot: h.saturating_sub(1), limit: "the forecast horizon" };
        }
    }
    if b.slot < tip.saturating_add(limits.min_slots) {
        bail!(
            "only {} slots are left before {} (slot {}); at least {} are needed",
            b.slot.saturating_sub(tip),
            b.limit,
            b.slot,
            limits.min_slots
        );
    }
    Ok(b)
}

/// The validity interval of a vote transaction attested for day `today` (SPEC §6.2 rule 4),
/// built at tip slot `tip`:
///
/// * `invalid_before` = the first slot whose POSIX time is `≥ today·D` (slot 0 if the chain
///   started during the day);
/// * `invalid_hereafter` = the smallest of the last slot whose time is `≤ (today+1)·D` (the bound
///   is exclusive, so the script sees `upper ≤ (today+1)·D`) and [`upper_bound`].
///
/// Fails if the transaction would not be valid now (`invalid_before > tip`, e.g. `today` lies in
/// the future) or if fewer than `min_slots` slots remain for inclusion.
pub fn day_window(ct: &ChainTime, today: u32, tip: u64, limits: &WindowLimits) -> Result<Validity> {
    let day_start = today as u64 * DAY_MS;
    let day_end = day_start + DAY_MS;
    let lower = match ct.ms_to_slot(day_start) {
        None => 0,
        Some(s) if ct.slot_to_ms(s) >= day_start => s,
        Some(s) => s + 1,
    };
    let upper_day = match ct.ms_to_slot(day_end) {
        None => bail!("day {today} ends before the chain started"),
        Some(s) => s,
    };
    if lower > tip {
        bail!("day {today} has not started on chain yet (its first slot is {lower}, the tip is at slot {tip})");
    }
    if upper_day < tip.saturating_add(limits.min_slots) {
        bail!(
            "only {} slots are left before the end of UTC day {today} (slot {upper_day}); \
             wait for the next UTC day and prepare the vote again",
            upper_day.saturating_sub(tip)
        );
    }
    let upper = upper_day.min(upper_bound(ct, tip, limits)?.slot);
    debug_assert!(ct.slot_to_ms(lower) >= day_start && ct.slot_to_ms(upper) <= day_end);
    Ok(Validity { invalid_before: lower, invalid_hereafter: upper })
}

/// Parses an ISO-8601 UTC timestamp `YYYY-MM-DDTHH:MM:SS[.fff…]Z` (the form Ogmios and genesis
/// files use) into POSIX ms.
pub fn parse_iso8601_ms(s: &str) -> Result<u64> {
    let s = s.trim();
    let b = s.as_bytes();
    let bad = || anyhow!("expected YYYY-MM-DDTHH:MM:SS[.fff]Z, got {s:?}");
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
        || !s.ends_with('Z')
    {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<u64> {
        let t = s.get(r).ok_or_else(bad)?;
        if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        t.parse::<u64>().map_err(|_| bad())
    };
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let frac = &s[19..s.len() - 1];
    let ms = if frac.is_empty() {
        0
    } else {
        let digits = frac.strip_prefix('.').ok_or_else(bad)?;
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        let mut padded = digits.to_string();
        padded.truncate(3);
        while padded.len() < 3 {
            padded.push('0');
        }
        padded.parse::<u64>().map_err(|_| bad())?
    };
    if !(1..=12).contains(&mo)
        || h > 23
        || mi > 59
        || se > 60
        || d == 0
        || d > pop_core::statement::days_in_month(y as i64, mo as u32) as u64
    {
        return Err(bad());
    }
    let days = pop_core::statement::days_from_civil(y as i64, mo as u32, d as u32);
    if days < 0 {
        bail!("{s:?} is before 1970");
    }
    Ok(days as u64 * DAY_MS + ((h * 60 + mi) * 60 + se) * 1000 + ms)
}

/// `YYYY-MM-DDTHH:MM:SSZ` of a POSIX time in ms (seconds precision).
pub fn format_iso8601(t_ms: u64) -> String {
    let days = (t_ms / DAY_MS) as i64;
    let (y, m, d) = pop_core::statement::civil_from_days(days);
    let secs = (t_ms % DAY_MS) / 1000;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

/// `YYYY-MM-DD` of a day number.
pub fn format_day(day: u32) -> String {
    let (y, m, d) = pop_core::statement::civil_from_days(day as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The devnet's summaries (Ogmios, 2026-10-03): six zero-length eras, then Conway from slot 0
    /// with 1 s slots, 300-slot epochs and a horizon at slot 4800.
    fn devnet() -> ChainTime {
        let zero = json!({"start": {"time": {"seconds": 0}, "slot": 0, "epoch": 0}, "end": {"time": {"seconds": 0}, "slot": 0, "epoch": 0},
            "parameters": {"epochLength": 300, "slotLength": {"milliseconds": 1000}, "safeZone": 3600}});
        let mut eras = vec![zero; 6];
        eras.push(
            json!({"start": {"time": {"seconds": 0}, "slot": 0, "epoch": 0}, "end": {"time": {"seconds": 4800}, "slot": 4800, "epoch": 16},
            "parameters": {"epochLength": 300, "slotLength": {"milliseconds": 1000}, "safeZone": 3600}}),
        );
        ChainTime::from_ogmios("2026-10-03T00:58:24Z", &Value::Array(eras)).unwrap()
    }

    #[test]
    fn iso8601_round_trip_and_rejections() {
        // 2026-10-03 is day 20729 (= days_from_civil), 00:58:24 is 3504 s
        let t = parse_iso8601_ms("2026-10-03T00:58:24Z").unwrap();
        assert_eq!(t, 20729 * DAY_MS + 3_504_000);
        assert_eq!(format_iso8601(t), "2026-10-03T00:58:24Z");
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00.5Z").unwrap(), 500);
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00.123456Z").unwrap(), 123);
        assert_eq!(format_day(20729), "2026-10-03");
        for bad in [
            "2026-10-03",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-10-03T00:00:00",
            "2026-10-03T00:00:00.Z",
            "x026-10-03T00:00:00Z",
        ] {
            assert!(parse_iso8601_ms(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn devnet_conversions() {
        let ct = devnet();
        let start = ct.system_start_ms;
        assert_eq!(ct.slot_to_ms(0), start);
        assert_eq!(ct.slot_to_ms(939), start + 939_000);
        assert_eq!(ct.ms_to_slot(start + 939_999), Some(939));
        assert_eq!(ct.ms_to_slot(start - 1), None);
        assert_eq!(ct.epoch_of_slot(939), 3);
        assert_eq!(ct.epoch_of_slot(1199), 3);
        assert_eq!(ct.epoch_of_slot(1200), 4);
        assert_eq!(ct.epoch_first_slot(4), 1200);
        assert_eq!(ct.horizon_slot(), Some(4800));
        // beyond the horizon the last era is extrapolated
        assert_eq!(ct.epoch_of_slot(6000), 20);
    }

    fn limits(ttl: u64, end_epoch: Option<u64>) -> WindowLimits {
        WindowLimits { ttl, min_slots: 30, end_epoch }
    }

    #[test]
    fn day_window_of_a_chain_started_during_the_day() {
        let ct = devnet();
        let today = day_of_ms(ct.system_start_ms).unwrap();
        assert_eq!(today, 20729);
        let w = day_window(&ct, today, 939, &limits(600, None)).unwrap();
        // the chain started at 00:58:24, after midnight: the earliest bound is slot 0
        assert_eq!(w, Validity { invalid_before: 0, invalid_hereafter: 939 + 600 });
        assert!(ct.slot_to_ms(w.invalid_before) >= today as u64 * DAY_MS);
        // the horizon caps the upper bound at the last slot the ledger can convert to time: the
        // horizon slot itself fails with TimeTranslationPastHorizon (observed on the devnet)
        let w = day_window(&ct, today, 4500, &limits(600, None)).unwrap();
        assert_eq!(w.invalid_hereafter, 4799);
        assert!(day_window(&ct, today, 4770, &limits(600, None)).is_err(), "29 slots left before the horizon");
        assert_eq!(day_window(&ct, today, 4769, &limits(600, None)).unwrap().invalid_hereafter, 4799);
        // a future day is not valid yet
        assert!(day_window(&ct, today + 1, 939, &limits(600, None)).is_err());
    }

    #[test]
    fn the_survey_end_epoch_and_the_ttl_bound_every_vote() {
        let ct = devnet();
        let today = day_of_ms(ct.system_start_ms).unwrap();
        // end_epoch 9: epoch 10 starts at slot 3000, so a response must be included before it
        let w = day_window(&ct, today, 2900, &limits(600, Some(9))).unwrap();
        assert_eq!(w.invalid_hereafter, 3000);
        assert_eq!(
            upper_bound(&ct, 2900, &limits(600, Some(9))).unwrap(),
            UpperBound { slot: 3000, limit: "the end of the survey's end_epoch" }
        );
        let e = upper_bound(&ct, 2980, &limits(600, Some(9))).unwrap_err().to_string();
        assert!(e.contains("20 slots") && e.contains("end_epoch"), "{e}");
        assert!(day_window(&ct, today, 2980, &limits(600, Some(9))).is_err());
        // otherwise the TTL binds (vote changes get the same bound)
        assert_eq!(upper_bound(&ct, 939, &limits(600, Some(9))).unwrap(), UpperBound { slot: 1539, limit: "the TTL" });
        assert_eq!(upper_bound(&ct, 939, &limits(100, None)).unwrap().slot, 1039);
        assert!(upper_bound(&ct, 939, &limits(10, None)).is_err(), "a TTL below min_slots");
        assert_eq!(upper_bound(&ct, 4500, &limits(100_000, None)).unwrap(), UpperBound { slot: 4799, limit: "the forecast horizon" });
    }

    #[test]
    fn day_window_bounds_are_exact_at_midnight() {
        // one unbounded era of 1 s slots starting the day before at 12:00:00.5 (a start that is
        // not aligned with whole seconds)
        let start = parse_iso8601_ms("2026-10-02T12:00:00.5Z").unwrap();
        let era = json!([{"start": {"time": {"seconds": 0}, "slot": 0, "epoch": 0}, "end": null,
            "parameters": {"epochLength": 300, "slotLength": {"milliseconds": 1000}}}]);
        let ct = ChainTime::from_ogmios(&format_iso8601(start).replace('Z', ".5Z"), &era).unwrap();
        assert_eq!(ct.system_start_ms, start);
        let today = day_of_ms(start).unwrap() + 1;
        let midnight = today as u64 * DAY_MS;
        // slot s starts at start + s·1000; midnight is 43 199.5 s after the start
        let tip = 50_000;
        let w = day_window(&ct, today, tip, &limits(600, None)).unwrap();
        assert_eq!(w.invalid_before, 43_200);
        assert!(ct.slot_to_ms(w.invalid_before) >= midnight && ct.slot_to_ms(w.invalid_before - 1) < midnight);
        // near the end of the day: the last slot starting at or before the next midnight
        let late_tip = 43_200 + 86_400 - 100;
        let w = day_window(&ct, today, late_tip, &limits(600, None)).unwrap();
        assert_eq!(w.invalid_hereafter, 43_199 + 86_400);
        assert!(ct.slot_to_ms(w.invalid_hereafter) <= midnight + DAY_MS);
        assert!(ct.slot_to_ms(w.invalid_hereafter + 1) > midnight + DAY_MS);
        assert!(day_window(&ct, today, late_tip + 80, &limits(600, None)).is_err(), "19 slots left in the day");
    }

    #[test]
    fn multi_era_summaries() {
        // a Byron-like era of 2 s slots and 100-slot epochs for 2 epochs, then 1 s slots and
        // 300-slot epochs
        let eras = json!([
            {"start": {"time": {"seconds": 0}, "slot": 0, "epoch": 0}, "end": {"time": {"seconds": 400}, "slot": 200, "epoch": 2},
             "parameters": {"epochLength": 100, "slotLength": {"milliseconds": 2000}}},
            {"start": {"time": {"seconds": 400}, "slot": 200, "epoch": 2}, "end": null,
             "parameters": {"epochLength": 300, "slotLength": {"milliseconds": 1000}}}
        ]);
        let ct = ChainTime::from_ogmios("2026-01-01T00:00:00Z", &eras).unwrap();
        let s0 = ct.system_start_ms;
        assert_eq!(ct.slot_to_ms(199), s0 + 398_000);
        assert_eq!(ct.slot_to_ms(200), s0 + 400_000);
        assert_eq!(ct.slot_to_ms(201), s0 + 401_000);
        assert_eq!(ct.ms_to_slot(s0 + 399_999), Some(199));
        assert_eq!(ct.ms_to_slot(s0 + 400_000), Some(200));
        assert_eq!(ct.epoch_of_slot(199), 1);
        assert_eq!(ct.epoch_of_slot(200), 2);
        assert_eq!(ct.epoch_of_slot(499), 2);
        assert_eq!(ct.epoch_of_slot(500), 3);
        assert_eq!(ct.epoch_first_slot(1), 100);
        assert_eq!(ct.epoch_first_slot(3), 500);
        assert_eq!(ct.horizon_slot(), None);
    }
}
