//! Markdown and self-contained HTML renderings of a [`SurveyReport`].
//!
//! Titles, prompts, labels and URIs come from on-chain metadata and are attacker-controlled:
//! every such string is escaped ([`md_escape`], [`html_escape`]) before it reaches the output, so
//! a survey cannot inject markup or scripts into a report, nor links: Markdown link, image and
//! HTML syntax is escaped, and the bare-URL autolinks of GFM and similar dialects are defused
//! (see [`md_escape`]). The HTML page loads no external resource and emits no links.

use std::fmt::Write as _;

use crate::model::{Credential, Role, SubmissionMode};
use crate::report::*;

/// U+200B ZERO WIDTH SPACE: invisible, and not part of any URL, scheme or e-mail grammar.
const ZWSP: char = '\u{200B}';

/// Escapes text for Markdown: replaces line breaks and control characters by spaces, writes
/// `&`, `<`, `>` as entities and backslash-escapes the characters that start Markdown syntax.
///
/// It also defuses bare-URL autolinks (GFM "extended autolinks": `https://…`, `www.…`, e-mail
/// addresses, `mailto:`/`xmpp:`; and dialects that link any `scheme:…`) by inserting U+200B
/// before a `:` and after an `@` that are followed by a non-space, and between `www` and `.`.
/// The zero width space stays in the rendered text, so this holds whatever order a renderer
/// resolves escapes and autolinks in (backslash escapes and entities are decoded back to plain
/// text, so they would not). Checked with pandoc 3.12: the readers `gfm`,
/// `commonmark+autolink_bare_uris`, `commonmark_x` and `markdown+autolink_bare_uris` emit no
/// link for escaped text, while they do for the raw text. GitHub's own renderer (cmark-gfm)
/// was not run.
pub fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let next_is_text = chars.peek().is_some_and(|n| !n.is_whitespace());
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '#' | '~' | '!' | '{' | '}' | '(' | ')' => {
                out.push('\\');
                out.push(c);
            }
            ':' if next_is_text => {
                out.push(ZWSP);
                out.push(':');
            }
            '@' if next_is_text => {
                out.push('@');
                out.push(ZWSP);
            }
            '.' => {
                // Bytes, not a str slice: the tail may end inside a multi-byte character.
                let b = out.as_bytes();
                if b.len() >= 3 && b[b.len() - 3..].eq_ignore_ascii_case(b"www") {
                    out.push(ZWSP);
                }
                out.push('.');
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Escapes text for HTML element content and attribute values.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn status_label(s: SurveyStatus) -> &'static str {
    match s {
        SurveyStatus::NotFound => "Not found",
        SurveyStatus::Malformed => "Malformed definition",
        SurveyStatus::Untalliable => "Untalliable",
        SurveyStatus::Cancelled => "Cancelled",
        SurveyStatus::Provisional => "Provisional",
        SurveyStatus::Final => "Final",
    }
}

fn personhood_status_label(s: PersonhoodStatus) -> &'static str {
    match s {
        PersonhoodStatus::Applied => "applied",
        PersonhoodStatus::NotApplicable => "not applicable",
    }
}

fn mode_text(m: &SubmissionMode) -> String {
    match m {
        SubmissionMode::Public => "public".into(),
        SubmissionMode::Sealed {
            chain_hash,
            round,
            padding_size,
        } => {
            format!(
                "sealed (Drand chain {chain_hash}, round {round}, padding {padding_size} bytes)"
            )
        }
    }
}

fn roles_text(roles: &[Role]) -> String {
    roles
        .iter()
        .map(|r| r.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn cred_short(c: &Credential) -> String {
    let h = c.hash().to_hex();
    let kind = if c.is_key() { "key" } else { "script" };
    format!("{kind}:{}…{}", &h[..8], &h[h.len() - 4..])
}

fn short(h: &str) -> String {
    if h.len() > 16 {
        format!("{}…{}", &h[..10], &h[h.len() - 6..])
    } else {
        h.to_string()
    }
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 {
        "–".into()
    } else {
        format!("{:.1}%", part as f64 * 100.0 / whole as f64)
    }
}

fn fmt_mean(m: Option<f64>) -> String {
    m.map_or("–".into(), |v| {
        let s = format!("{v:.4}");
        let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
        if s == "-0" {
            "0".into()
        } else {
            s
        }
    })
}

fn option_name(index: u64, label: &Option<String>) -> String {
    match label {
        Some(l) => format!("{index}: {l}"),
        None => format!("option {index}"),
    }
}

// =============================================================================================
// Markdown
// =============================================================================================

fn md_question(out: &mut String, q: &QuestionTally) {
    let _ = writeln!(
        out,
        "#### Q{} · {} · {}\n",
        q.index,
        q.kind,
        md_escape(&q.prompt)
    );
    let _ = writeln!(out, "Answered {} · abstained {}\n", q.answered, q.abstained);
    match &q.result {
        QuestionResult::SingleChoice { options, sparse }
        | QuestionResult::MultiSelect {
            options, sparse, ..
        } => {
            let _ = writeln!(
                out,
                "| Option | Count | Share of answered |\n|---|---:|---:|"
            );
            for o in options {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} |",
                    md_escape(&option_name(o.index, &o.label)),
                    o.count,
                    pct(o.count, q.answered)
                );
            }
            if let QuestionResult::MultiSelect { none_selected, .. } = &q.result {
                let _ = writeln!(
                    out,
                    "| *none selected* | {none_selected} | {} |",
                    pct(*none_selected, q.answered)
                );
            }
            if *sparse {
                out.push_str("\nOnly options that received answers are listed.\n");
            }
        }
        QuestionResult::Ranking {
            first_preferences,
            ballots,
            sparse,
        } => {
            let _ = writeln!(
                out,
                "| Option | First preferences | Share |\n|---|---:|---:|"
            );
            for o in first_preferences {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} |",
                    md_escape(&option_name(o.index, &o.label)),
                    o.count,
                    pct(o.count, q.answered)
                );
            }
            if *sparse {
                out.push_str("\nOnly options ranked first at least once are listed.\n");
            }
            if !ballots.is_empty() {
                let _ = writeln!(
                    out,
                    "\n| Full ballot (most preferred first) | Count |\n|---|---:|"
                );
                for b in ballots {
                    let order: Vec<String> = b.ranking.iter().map(u64::to_string).collect();
                    let _ = writeln!(out, "| {} | {} |", order.join(" > "), b.count);
                }
            }
        }
        QuestionResult::Numeric {
            min,
            max,
            sum,
            mean,
            median,
            values,
        } => {
            let opt = |v: &Option<i128>| v.map_or("–".to_string(), |v| v.to_string());
            let _ = writeln!(
                out,
                "| Min | Max | Mean | Median | Sum |\n|---:|---:|---:|---:|---:|\n| {} | {} | {} | {} | {} |",
                opt(min),
                opt(max),
                fmt_mean(*mean),
                median.clone().unwrap_or_else(|| "–".into()),
                sum
            );
            if !values.is_empty() {
                let _ = writeln!(out, "\n| Value | Count |\n|---:|---:|");
                for v in values {
                    let _ = writeln!(out, "| {} | {} |", v.value, v.count);
                }
            }
        }
        QuestionResult::Points {
            budget,
            options,
            sparse,
        } => {
            let _ = writeln!(out, "Budget {budget} points per response.\n");
            let _ = writeln!(
                out,
                "| Option | Total points | Mean per response | Listed by |\n|---|---:|---:|---:|"
            );
            for o in options {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    md_escape(&option_name(o.index, &o.label)),
                    o.total,
                    fmt_mean(o.mean),
                    o.allocators
                );
            }
            if *sparse {
                out.push_str("\nOnly options that received points are listed.\n");
            }
        }
        QuestionResult::Rating { options, sparse } => {
            let _ = writeln!(
                out,
                "| Option | Raters | Sum | Mean |\n|---|---:|---:|---:|"
            );
            for o in options {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    md_escape(&option_name(o.index, &o.label)),
                    o.raters,
                    o.sum,
                    fmt_mean(o.mean)
                );
            }
            if *sparse {
                out.push_str("\nOnly rated options are listed.\n");
            }
        }
        QuestionResult::Custom { values } => {
            let _ = writeln!(out, "| Value (detailed-schema JSON) | Count |\n|---|---:|");
            for v in values {
                let _ = writeln!(
                    out,
                    "| `{}` | {} |",
                    md_escape(&v.value.to_detailed_json().to_string()).replace('`', "'"),
                    v.count
                );
            }
        }
    }
    out.push('\n');
}

/// The warnings of an audit entry as a suffix for its status or reason cell (empty if none).
fn warnings_suffix(e: &AuditEntry) -> String {
    if e.warnings.is_empty() {
        return String::new();
    }
    let msgs: Vec<&str> = e.warnings.iter().map(|p| p.message.as_str()).collect();
    format!(" (warning: {})", msgs.join("; "))
}

fn md_audit_table(out: &mut String, entries: &[AuditEntry], with_status: bool) {
    if with_status {
        let _ = writeln!(out, "| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |\n|---|---:|---:|---|---|---|---|---|");
    } else {
        let _ = writeln!(
            out,
            "| Tx / # | Slot | Epoch | Role | Credential | Reason |\n|---|---:|---:|---|---|---|"
        );
    }
    for e in entries {
        let role = e.role.map_or("–".into(), |r| r.name().to_string());
        let cred = e.credential.as_ref().map_or("–".into(), cred_short);
        let raw_reason = e.reason.as_ref().map_or(String::new(), |r| r.to_string());
        let reason = md_escape(&format!("{raw_reason}{}", warnings_suffix(e)));
        if with_status {
            let status = if e.counted {
                md_escape(&format!("counted{}", warnings_suffix(e)))
            } else {
                format!("excluded: {reason}")
            };
            let proof = e.proof.map_or("–".into(), |p| md_escape(&p.to_string()));
            let person = e.personhood.as_ref().map_or("–".into(), |p| p.to_string());
            let _ = writeln!(
                out,
                "| `{}`/{} | {} | {} | {role} | `{cred}` | {status} | {proof} | {person} |",
                short(&e.id.tx_hash.to_hex()),
                e.id.response_index,
                e.slot,
                e.epoch
            );
        } else {
            let _ = writeln!(
                out,
                "| `{}`/{} | {} | {} | {role} | `{cred}` | {reason} |",
                short(&e.id.tx_hash.to_hex()),
                e.id.response_index,
                e.slot,
                e.epoch
            );
        }
    }
    out.push('\n');
}

/// Renders the report as Markdown.
pub fn render_markdown(r: &SurveyReport) -> String {
    let mut out = String::new();
    let title = r
        .definition
        .as_ref()
        .map(|d| d.title.clone())
        .filter(|t| !t.is_empty());
    let _ = writeln!(
        out,
        "# CIP-179 survey report: {}\n",
        md_escape(&title.unwrap_or_else(|| r.survey.to_string()))
    );
    let _ = writeln!(out, "- Survey: `{}`", r.survey);
    let _ = writeln!(
        out,
        "- Status: **{}**{}",
        status_label(r.status),
        r.status_detail
            .as_ref()
            .map_or(String::new(), |d| format!(" — {}", md_escape(d)))
    );
    if let Some(l) = &r.label {
        let _ = writeln!(out, "- Network: {}", md_escape(l));
    }
    if let Some(g) = &r.generated_at {
        let _ = writeln!(out, "- Generated: {}", md_escape(g));
    }
    let _ = writeln!(
        out,
        "- Current epoch: {}",
        r.current_epoch.map_or("unknown".into(), |e| e.to_string())
    );
    if let Some(d) = &r.definition {
        let _ = writeln!(out, "- End epoch: {} (inclusive)", d.end_epoch);
        if let Some(s) = r.snapshot_epoch {
            let _ = writeln!(out, "- Role re-verification epoch: {s}");
        }
        let _ = writeln!(out, "- Eligible roles: {}", roles_text(&d.eligible_roles));
        let _ = writeln!(out, "- Submission mode: {}", mode_text(&d.submission_mode));
        let _ = writeln!(out, "- Owner: `{}`", d.owner);
        if let Some(a) = &d.content_anchor {
            let _ = writeln!(
                out,
                "- External content: {} (blake2b-256 `{}`)",
                md_escape(&a.uri.joined()),
                a.hash
            );
        }
        if !d.description.is_empty() {
            let _ = writeln!(out, "\n> {}", md_escape(&d.description));
        }
    }
    if let Some(t) = &r.definition_tx {
        let _ = writeln!(
            out,
            "- Definition tx: `{}` (slot {}, epoch {}, index {})",
            t.tx_hash, t.slot, t.epoch, t.tx_index
        );
    }
    out.push('\n');

    if !r.notes.is_empty() {
        out.push_str("## Notes\n\n");
        for n in &r.notes {
            let _ = writeln!(out, "- {}", md_escape(n));
        }
        out.push('\n');
    }
    if !r.definition_problems.is_empty() {
        out.push_str("## Definition problems\n\n");
        for p in &r.definition_problems {
            let _ = writeln!(out, "- {}", md_escape(&p.to_string()));
        }
        out.push('\n');
    }
    if let Some(d) = &r.definition {
        out.push_str("## Questions\n\n| # | Type | Prompt | Required | Constraints |\n|---:|---|---|---|---|\n");
        for q in &d.questions {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                q.index,
                q.kind,
                md_escape(&q.prompt),
                if q.required { "yes" } else { "no" },
                md_escape(&q.constraints)
            );
        }
        out.push('\n');
    }
    if !r.cancellation.claims.is_empty() {
        out.push_str("## Cancellation\n\n| Tx / # | Slot | Epoch | Effective | Reason |\n|---|---:|---:|---|---|\n");
        for c in &r.cancellation.claims {
            let _ = writeln!(
                out,
                "| `{}`/{} | {} | {} | {} | {} |",
                short(&c.tx.tx_hash.to_hex()),
                c.item_index,
                c.tx.slot,
                c.tx.epoch,
                if c.effective { "yes" } else { "no" },
                c.reason.as_deref().map(md_escape).unwrap_or_default()
            );
        }
        out.push('\n');
    }
    if !r.linkage.is_empty() {
        out.push_str("## Governance linkage\n\n| Action | Expiry epoch | Attached | Reason |\n|---|---:|---|---|\n");
        for l in &r.linkage {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                l.action_id,
                l.expiry_epoch,
                if l.accepted { "yes" } else { "no" },
                l.reason.as_deref().map(md_escape).unwrap_or_default()
            );
        }
        out.push('\n');
    }

    if r.status.is_talliable() {
        out.push_str("## Results by role (CIP-179 v5)\n\n");
        for role in &r.roles {
            let _ = writeln!(
                out,
                "### {} — {} counted response(s)\n",
                role.role, role.counted
            );
            if role.sealed {
                out.push_str("Sealed survey: per-question results are not available.\n\n");
            }
            for q in &role.questions {
                md_question(&mut out, q);
            }
        }
    }

    if let Some(p) = &r.personhood {
        out.push_str("## Personhood tally (SPEC §8)\n\n");
        let _ = writeln!(
            out,
            "- Status: **{}**{}",
            personhood_status_label(p.status),
            p.reason
                .as_ref()
                .map_or(String::new(), |reason| format!(" (`{}`)", reason.code()))
        );
        if let Some(d) = &p.status_detail {
            let _ = writeln!(out, "- {}", md_escape(d));
        }
        match &p.accepted_deployment {
            Some(dep) => {
                let _ = writeln!(
                    out,
                    "- Accepted deployment (tally configuration): verifier `{}`, circuit id `{}`, registry policy `{}`",
                    dep.verifier_script_hash, dep.circuit_id, dep.registry_policy
                );
            }
            None => out.push_str("- Accepted deployment (tally configuration): none configured\n"),
        }
        if let Some(pol) = &p.policy {
            let _ = writeln!(out, "- Verifier script: `{}`", pol.script_hash);
            let _ = writeln!(out, "- Circuit id: `{}`", pol.circuit_id);
            let _ = writeln!(out, "- Sybil model: {}", pol.sybil_model);
            for i in &pol.issuers {
                let _ = writeln!(out, "- Listed issuer: `{}`", i);
            }
        }
        if let Some(NotApplicableReason::UnacceptedDeployment { mismatches }) = &p.reason {
            for m in mismatches {
                let _ = writeln!(
                    out,
                    "- Deployment check failed: {}",
                    md_escape(&m.to_string())
                );
            }
        }
        for w in &p.warnings {
            let _ = writeln!(out, "- Warning: {}", md_escape(w));
        }
        if p.status == PersonhoodStatus::Applied {
            let _ = writeln!(
                out,
                "- Attestations: {} seen, {} accepted · persons (nullifiers): {} · eligible keys: {} · counted responses: **{}**\n",
                p.attestations_seen,
                p.attestations_accepted,
                p.persons,
                p.eligible_keys.len(),
                p.counted_responses
            );
            out.push_str("### Per issuer\n\n| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |\n|---|---|---|---:|---:|---:|---:|\n");
            for b in &p.per_issuer {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} | {} | {} | {} |",
                    short(&b.issuer.to_string()),
                    b.authorization,
                    b.ipk_x
                        .map_or("–".into(), |k| format!("`{}`", short(&k.to_hex()))),
                    b.attestations,
                    b.persons,
                    b.eligible_keys,
                    b.counted_responses
                );
            }
            out.push('\n');
            if p.sealed {
                out.push_str("Sealed survey: per-question results are not available.\n\n");
            } else if !p.questions.is_empty() {
                out.push_str("### Results, one response per attested key\n\n");
                for q in &p.questions {
                    md_question(&mut out, q);
                }
            }
            if !p.attestation_audit.is_empty() {
                out.push_str("### Attestation audit\n\n| Tx / entry | Slot | Epoch | Nullifier | Key | Issuer | Status |\n|---|---:|---:|---|---|---|---|\n");
                for a in &p.attestation_audit {
                    let status = match &a.status {
                        AttestationStatus::Binding => "binding".to_string(),
                        AttestationStatus::Superseded { by_tx, by_entry } => {
                            format!("superseded by `{}`/{by_entry}", short(&by_tx.to_hex()))
                        }
                        AttestationStatus::Ignored { reason } => format!("ignored: {reason}"),
                    };
                    let _ = writeln!(
                        out,
                        "| `{}`/{} | {} | {} | `{}` | `{}` | `{}` | {} |",
                        short(&a.tx.tx_hash.to_hex()),
                        a.entry_index,
                        a.tx.slot,
                        a.tx.epoch,
                        short(&a.nullifier.to_hex()),
                        short(&a.voter_kh.to_hex()),
                        short(&a.issuer.to_string()),
                        status
                    );
                }
                out.push('\n');
            }
        }
    }

    if !r.excluded.is_empty() {
        out.push_str("## Excluded responses\n\n");
        let summary: Vec<String> = r
            .exclusion_summary
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let _ = writeln!(out, "{}\n", summary.join(" · "));
        md_audit_table(&mut out, &r.excluded, false);
    }
    if !r.audit.is_empty() {
        out.push_str("## Audit (every response naming the survey, chain order)\n\n");
        md_audit_table(&mut out, &r.audit, true);
    }
    if !r.ignored_transactions.is_empty() {
        out.push_str("## Ignored transactions\n\n");
        for t in &r.ignored_transactions {
            let _ = writeln!(
                out,
                "- `{}` (slot {}): {}",
                t.tx.tx_hash,
                t.tx.slot,
                md_escape(&t.reason)
            );
        }
        out.push('\n');
    }
    out.push_str("## Rules applied\n\n");
    for (i, rule) in r.rules.iter().enumerate() {
        let _ = writeln!(out, "{}. {}", i + 1, md_escape(rule));
    }
    out
}

// =============================================================================================
// HTML
// =============================================================================================

const CSS: &str = r#"
:root{color-scheme:light;--page:#f9f9f7;--surface:#fcfcfb;--ink:#0b0b0b;--ink-2:#52514e;--muted:#898781;--grid:#e1e0d9;--axis:#c3c2b7;--border:rgba(11,11,11,.10);--series-1:#2a78d6;--good:#0ca30c;--warning:#fab219;--critical:#d03b3b}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--ink:#ffffff;--ink-2:#c3c2b7;--muted:#898781;--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);--series-1:#3987e5}}
:root[data-theme="dark"]{color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--ink:#ffffff;--ink-2:#c3c2b7;--muted:#898781;--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);--series-1:#3987e5}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 56px}
h1{font-size:24px;line-height:1.25;margin:0 0 6px;overflow-wrap:anywhere}
h2{font-size:18px;margin:32px 0 10px;padding-top:12px;border-top:1px solid var(--grid)}
h3{font-size:16px;margin:20px 0 8px}
h4{font-size:14px;margin:16px 0 6px;color:var(--ink);overflow-wrap:anywhere}
p,li{color:var(--ink-2);overflow-wrap:anywhere}
.sub{color:var(--ink-2);margin:0 0 16px;overflow-wrap:anywhere}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px;margin:12px 0}
.badge{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:13px;padding:2px 10px;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--ink)}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block}
.dot.good{background:var(--good)}.dot.warning{background:var(--warning)}.dot.critical{background:var(--critical)}
dl.meta{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:4px 16px;margin:0}
dl.meta dt{color:var(--muted)}dl.meta dd{margin:0;overflow-wrap:anywhere}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;overflow-wrap:anywhere;word-break:break-all}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12.5px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.lbl{overflow-wrap:anywhere;min-width:120px}
td.barcell{width:42%;min-width:96px;vertical-align:middle}
.track{position:relative;height:10px;border-left:1px solid var(--axis)}
.bar{height:10px;background:var(--series-1);border-radius:0 4px 4px 0}
.counted{color:var(--ink)}.excluded{color:var(--ink-2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:12px 0}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:10px 14px}
.tile .k{color:var(--muted);font-size:12.5px}.tile .v{font-size:26px;font-weight:600}
.note{border-left:3px solid var(--axis);padding:6px 12px;background:var(--surface);margin:8px 0;color:var(--ink-2);overflow-wrap:anywhere}
ol.rules li{margin:4px 0}
.req{color:var(--muted);font-size:12.5px;white-space:nowrap}
.nw{white-space:nowrap;word-break:normal;overflow-wrap:normal}
@media (max-width:520px){main{padding:16px 16px 40px}.card{padding:12px 10px}th,td{padding:6px 5px}td.lbl{min-width:84px}td.barcell{min-width:56px;width:34%}dl.meta{grid-template-columns:minmax(96px,max-content) 1fr;gap:4px 10px}}
"#;

fn h(s: &str) -> String {
    html_escape(s)
}

fn status_dot(s: SurveyStatus) -> &'static str {
    match s {
        SurveyStatus::Final => "good",
        SurveyStatus::Provisional => "warning",
        _ => "critical",
    }
}

fn status_icon(s: SurveyStatus) -> &'static str {
    match s {
        SurveyStatus::Final => "✓",
        SurveyStatus::Provisional => "◷",
        _ => "✕",
    }
}

/// One horizontal bar row: label, bar scaled to `max`, value and share columns.
fn bar_row(out: &mut String, label: &str, value: u64, max: u64, share_of: u64, unit: &str) {
    let width = if max == 0 {
        0.0
    } else {
        value as f64 * 100.0 / max as f64
    };
    let tip = format!("{label}: {value} {unit} ({})", pct(value, share_of));
    let _ = write!(
        out,
        "<tr><td class=\"lbl\">{}</td><td class=\"barcell\"><div class=\"track\" title=\"{}\"><div class=\"bar\" style=\"width:{:.2}%\"></div></div></td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
        h(label),
        h(&tip),
        width,
        value,
        pct(value, share_of)
    );
}

fn html_question(out: &mut String, q: &QuestionTally) {
    let _ = write!(
        out,
        "<div class=\"card\"><h4>Q{} · {} · {}</h4><p class=\"sub\">Answered {} · abstained {}</p>",
        q.index,
        h(&q.kind),
        h(&q.prompt),
        q.answered,
        q.abstained
    );
    out.push_str("<div class=\"scroll\"><table>");
    match &q.result {
        QuestionResult::SingleChoice { options, sparse }
        | QuestionResult::MultiSelect {
            options, sparse, ..
        } => {
            out.push_str("<thead><tr><th>Option</th><th></th><th class=\"num\">Count</th><th class=\"num\">Share</th></tr></thead><tbody>");
            let max = options.iter().map(|o| o.count).max().unwrap_or(0);
            let max = match &q.result {
                QuestionResult::MultiSelect { none_selected, .. } => max.max(*none_selected),
                _ => max,
            };
            for o in options {
                bar_row(
                    out,
                    &option_name(o.index, &o.label),
                    o.count,
                    max,
                    q.answered,
                    "responses",
                );
            }
            if let QuestionResult::MultiSelect { none_selected, .. } = &q.result {
                bar_row(
                    out,
                    "none selected",
                    *none_selected,
                    max,
                    q.answered,
                    "responses",
                );
            }
            out.push_str("</tbody></table></div>");
            if *sparse {
                out.push_str("<p class=\"sub\">Only options that received answers are listed.</p>");
            }
        }
        QuestionResult::Ranking {
            first_preferences,
            ballots,
            sparse,
        } => {
            out.push_str("<thead><tr><th>Option</th><th></th><th class=\"num\">First preferences</th><th class=\"num\">Share</th></tr></thead><tbody>");
            let max = first_preferences.iter().map(|o| o.count).max().unwrap_or(0);
            for o in first_preferences {
                bar_row(
                    out,
                    &option_name(o.index, &o.label),
                    o.count,
                    max,
                    q.answered,
                    "first preferences",
                );
            }
            out.push_str("</tbody></table></div>");
            if *sparse {
                out.push_str(
                    "<p class=\"sub\">Only options ranked first at least once are listed.</p>",
                );
            }
            if !ballots.is_empty() {
                out.push_str("<div class=\"scroll\"><table><thead><tr><th>Full ballot (most preferred first)</th><th class=\"num\">Count</th></tr></thead><tbody>");
                for b in ballots {
                    let order: Vec<String> = b.ranking.iter().map(u64::to_string).collect();
                    let _ = write!(
                        out,
                        "<tr><td class=\"mono\">{}</td><td class=\"num\">{}</td></tr>",
                        h(&order.join(" › ")),
                        b.count
                    );
                }
                out.push_str("</tbody></table></div>");
            }
        }
        QuestionResult::Numeric {
            min,
            max,
            sum,
            mean,
            median,
            values,
        } => {
            let opt = |v: &Option<i128>| v.map_or("–".to_string(), |v| v.to_string());
            let _ = write!(
                out,
                "<thead><tr><th class=\"num\">Min</th><th class=\"num\">Max</th><th class=\"num\">Mean</th><th class=\"num\">Median</th><th class=\"num\">Sum</th></tr></thead><tbody><tr><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr></tbody></table></div>",
                opt(min),
                opt(max),
                fmt_mean(*mean),
                h(median.as_deref().unwrap_or("–")),
                sum
            );
            if !values.is_empty() {
                out.push_str("<div class=\"scroll\"><table><thead><tr><th>Value</th><th></th><th class=\"num\">Count</th><th class=\"num\">Share</th></tr></thead><tbody>");
                let maxc = values.iter().map(|v| v.count).max().unwrap_or(0);
                for v in values {
                    bar_row(
                        out,
                        &v.value.to_string(),
                        v.count,
                        maxc,
                        q.answered,
                        "responses",
                    );
                }
                out.push_str("</tbody></table></div>");
            }
        }
        QuestionResult::Points {
            budget,
            options,
            sparse,
        } => {
            out.push_str("<thead><tr><th>Option</th><th></th><th class=\"num\">Total points</th><th class=\"num\">Mean</th><th class=\"num\">Listed by</th></tr></thead><tbody>");
            let max = options.iter().map(|o| o.total).max().unwrap_or(0);
            for o in options {
                let width = if max == 0 {
                    0.0
                } else {
                    o.total as f64 * 100.0 / max as f64
                };
                let label = option_name(o.index, &o.label);
                let _ = write!(
                    out,
                    "<tr><td class=\"lbl\">{}</td><td class=\"barcell\"><div class=\"track\" title=\"{}\"><div class=\"bar\" style=\"width:{:.2}%\"></div></div></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                    h(&label),
                    h(&format!("{label}: {} points", o.total)),
                    width,
                    o.total,
                    fmt_mean(o.mean),
                    o.allocators
                );
            }
            let _ = write!(
                out,
                "</tbody></table></div><p class=\"sub\">Budget {budget} points per response.</p>"
            );
            if *sparse {
                out.push_str("<p class=\"sub\">Only options that received points are listed.</p>");
            }
        }
        QuestionResult::Rating { options, sparse } => {
            out.push_str("<thead><tr><th>Option</th><th class=\"num\">Raters</th><th class=\"num\">Sum</th><th class=\"num\">Mean</th></tr></thead><tbody>");
            for o in options {
                let _ = write!(
                    out,
                    "<tr><td class=\"lbl\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                    h(&option_name(o.index, &o.label)),
                    o.raters,
                    o.sum,
                    fmt_mean(o.mean)
                );
            }
            out.push_str("</tbody></table></div>");
            if *sparse {
                out.push_str("<p class=\"sub\">Only rated options are listed.</p>");
            }
        }
        QuestionResult::Custom { values } => {
            out.push_str("<thead><tr><th>Value (detailed-schema JSON)</th><th class=\"num\">Count</th></tr></thead><tbody>");
            for v in values {
                let _ = write!(
                    out,
                    "<tr><td class=\"mono\">{}</td><td class=\"num\">{}</td></tr>",
                    h(&v.value.to_detailed_json().to_string()),
                    v.count
                );
            }
            out.push_str("</tbody></table></div>");
        }
    }
    out.push_str("</div>");
}

fn html_audit_table(out: &mut String, entries: &[AuditEntry], with_status: bool) {
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Tx / #</th><th class=\"num\">Slot</th><th class=\"num\">Epoch</th><th>Role</th><th>Credential</th>");
    if with_status {
        out.push_str("<th>Status</th><th>Proof</th><th>Personhood</th>");
    } else {
        out.push_str("<th>Reason</th>");
    }
    out.push_str("</tr></thead><tbody>");
    for e in entries {
        let role = e.role.map_or("–".into(), |r| r.name().to_string());
        let cred = e.credential.as_ref().map_or("–".into(), |c| c.to_string());
        let reason = format!(
            "{}{}",
            e.reason.as_ref().map_or(String::new(), |r| r.to_string()),
            warnings_suffix(e)
        );
        let _ = write!(
            out,
            "<tr class=\"{}\"><td class=\"mono nw\" title=\"{}\">{}/{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td><td class=\"mono nw\" title=\"{}\">{}</td>",
            if e.counted { "counted" } else { "excluded" },
            h(&e.id.tx_hash.to_hex()),
            h(&short(&e.id.tx_hash.to_hex())),
            e.id.response_index,
            e.slot,
            e.epoch,
            h(&role),
            h(&cred),
            h(&e.credential.as_ref().map_or("–".into(), cred_short)),
        );
        if with_status {
            let status = if e.counted {
                format!("✓ counted{}", warnings_suffix(e))
            } else {
                format!("✕ {reason}")
            };
            let _ = write!(
                out,
                "<td>{}</td><td>{}</td><td>{}</td></tr>",
                h(&status),
                h(&e.proof.map_or("–".into(), |p| p.to_string())),
                h(&e.personhood.as_ref().map_or("–".into(), |p| p.to_string()))
            );
        } else {
            let _ = write!(out, "<td>{}</td></tr>", h(&reason));
        }
    }
    out.push_str("</tbody></table></div>");
}

/// Renders the report as a self-contained HTML page (inline CSS, no scripts, no external
/// resources; light and dark themes).
pub fn render_html(r: &SurveyReport) -> String {
    let mut out = String::new();
    let title = r
        .definition
        .as_ref()
        .map(|d| d.title.clone())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| r.survey.to_string());
    let _ = write!(
        out,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Survey report</title><style>{CSS}</style></head><body><main>"
    );
    let _ = write!(
        out,
        "<h1>{}</h1><p class=\"sub\"><span class=\"badge\"><span class=\"dot {}\"></span>{} {}</span> <span class=\"mono\">{}</span></p>",
        h(&title),
        status_dot(r.status),
        status_icon(r.status),
        status_label(r.status),
        h(&r.survey.to_string())
    );
    if let Some(d) = &r.status_detail {
        let _ = write!(out, "<div class=\"note\">{}</div>", h(d));
    }
    out.push_str("<div class=\"card\"><dl class=\"meta\">");
    let mut meta = |k: &str, v: String| {
        let _ = write!(out, "<dt>{}</dt><dd>{}</dd>", h(k), v);
    };
    if let Some(l) = &r.label {
        meta("Network", h(l));
    }
    if let Some(g) = &r.generated_at {
        meta("Generated", h(g));
    }
    meta(
        "Current epoch",
        r.current_epoch.map_or("unknown".into(), |e| e.to_string()),
    );
    if let Some(d) = &r.definition {
        meta("End epoch", format!("{} (inclusive)", d.end_epoch));
        if let Some(s) = r.snapshot_epoch {
            meta("Role re-verification", format!("epoch {s}"));
        }
        meta("Eligible roles", h(&roles_text(&d.eligible_roles)));
        meta("Submission", h(&mode_text(&d.submission_mode)));
        meta("Owner", format!("<code>{}</code>", h(&d.owner.to_string())));
        if let Some(a) = &d.content_anchor {
            meta(
                "External content",
                format!("{} <code>{}</code>", h(&a.uri.joined()), a.hash),
            );
        }
    }
    if let Some(t) = &r.definition_tx {
        meta(
            "Definition tx",
            format!(
                "<code>{}</code> (slot {}, epoch {}, index {})",
                t.tx_hash, t.slot, t.epoch, t.tx_index
            ),
        );
    }
    out.push_str("</dl></div>");
    if let Some(d) = &r.definition {
        if !d.description.is_empty() {
            let _ = write!(out, "<p>{}</p>", h(&d.description));
        }
    }
    for n in &r.notes {
        let _ = write!(out, "<div class=\"note\">{}</div>", h(n));
    }
    if !r.definition_problems.is_empty() {
        out.push_str("<h2>Definition problems</h2><ul>");
        for p in &r.definition_problems {
            let _ = write!(out, "<li>{}</li>", h(&p.to_string()));
        }
        out.push_str("</ul>");
    }
    if let Some(d) = &r.definition {
        out.push_str("<h2>Questions</h2><div class=\"scroll\"><table><thead><tr><th class=\"num\">#</th><th>Type</th><th>Prompt</th><th>Constraints</th></tr></thead><tbody>");
        for q in &d.questions {
            let _ = write!(
                out,
                "<tr><td class=\"num\">{}</td><td>{}</td><td class=\"lbl\">{}{}</td><td class=\"lbl\">{}</td></tr>",
                q.index,
                h(&q.kind),
                h(&q.prompt),
                if q.required { " <span class=\"req\">(required)</span>" } else { "" },
                h(&q.constraints)
            );
        }
        out.push_str("</tbody></table></div>");
    }
    if !r.cancellation.claims.is_empty() {
        out.push_str("<h2>Cancellation</h2><div class=\"scroll\"><table><thead><tr><th>Tx / #</th><th class=\"num\">Slot</th><th class=\"num\">Epoch</th><th>Effective</th><th>Reason</th></tr></thead><tbody>");
        for c in &r.cancellation.claims {
            let _ = write!(
                out,
                "<tr><td class=\"mono\">{}/{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td></tr>",
                h(&short(&c.tx.tx_hash.to_hex())),
                c.item_index,
                c.tx.slot,
                c.tx.epoch,
                if c.effective { "yes" } else { "no" },
                h(c.reason.as_deref().unwrap_or(""))
            );
        }
        out.push_str("</tbody></table></div>");
    }
    if !r.linkage.is_empty() {
        out.push_str("<h2>Governance linkage</h2><div class=\"scroll\"><table><thead><tr><th>Action</th><th class=\"num\">Expiry epoch</th><th>Attached</th><th>Reason</th></tr></thead><tbody>");
        for l in &r.linkage {
            let _ = write!(
                out,
                "<tr><td class=\"mono\">{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td></tr>",
                h(&l.action_id.to_string()),
                l.expiry_epoch,
                if l.accepted { "yes" } else { "no" },
                h(l.reason.as_deref().unwrap_or(""))
            );
        }
        out.push_str("</tbody></table></div>");
    }
    if r.status.is_talliable() {
        out.push_str("<h2>Results by role (CIP-179 v5)</h2>");
        for role in &r.roles {
            let _ = write!(
                out,
                "<h3>{} · {} counted response(s)</h3>",
                h(&role.role.to_string()),
                role.counted
            );
            if role.sealed {
                out.push_str(
                    "<p class=\"sub\">Sealed survey: per-question results are not available.</p>",
                );
            }
            for q in &role.questions {
                html_question(&mut out, q);
            }
        }
    }
    if let Some(p) = &r.personhood {
        let _ = write!(
            out,
            "<h2>Personhood tally (SPEC §8)</h2><p class=\"sub\"><span class=\"badge\"><span class=\"dot {}\"></span>{}</span>{}</p>",
            if p.status == PersonhoodStatus::Applied {
                "good"
            } else {
                "critical"
            },
            personhood_status_label(p.status),
            p.reason.as_ref().map_or(String::new(), |reason| format!(
                " <span class=\"mono\">{}</span>",
                h(reason.code())
            ))
        );
        if let Some(d) = &p.status_detail {
            let _ = write!(out, "<div class=\"note\">{}</div>", h(d));
        }
        out.push_str("<div class=\"card\"><dl class=\"meta\">");
        match &p.accepted_deployment {
            Some(dep) => {
                let _ = write!(
                    out,
                    "<dt>Accepted deployment</dt><dd>tally configuration: verifier <code>{}</code>, circuit id <code>{}</code>, registry policy <code>{}</code></dd>",
                    dep.verifier_script_hash, dep.circuit_id, dep.registry_policy
                );
            }
            None => out.push_str("<dt>Accepted deployment</dt><dd>none configured</dd>"),
        }
        if let Some(pol) = &p.policy {
            let _ = write!(
                out,
                "<dt>Verifier script</dt><dd><code>{}</code></dd>",
                pol.script_hash
            );
            let _ = write!(
                out,
                "<dt>Circuit id</dt><dd><code>{}</code></dd>",
                pol.circuit_id
            );
            let _ = write!(out, "<dt>Sybil model</dt><dd>{}</dd>", pol.sybil_model);
            for i in &pol.issuers {
                let _ = write!(
                    out,
                    "<dt>Listed issuer</dt><dd><code>{}</code></dd>",
                    h(&i.to_string())
                );
            }
        }
        out.push_str("</dl></div>");
        if let Some(NotApplicableReason::UnacceptedDeployment { mismatches }) = &p.reason {
            out.push_str("<ul>");
            for m in mismatches {
                let _ = write!(
                    out,
                    "<li>Deployment check failed: {}</li>",
                    h(&m.to_string())
                );
            }
            out.push_str("</ul>");
        }
        for w in &p.warnings {
            let _ = write!(out, "<div class=\"note\">Warning: {}</div>", h(w));
        }
        if p.status == PersonhoodStatus::Applied {
            out.push_str("<div class=\"tiles\">");
            for (k, v) in [
                ("Counted responses", p.counted_responses),
                ("Persons (nullifiers)", p.persons),
                ("Eligible keys", p.eligible_keys.len() as u64),
                ("Attestations accepted", p.attestations_accepted),
            ] {
                let _ = write!(out, "<div class=\"tile\"><div class=\"k\">{k}</div><div class=\"v\">{v}</div></div>");
            }
            out.push_str("</div><h3>Per issuer</h3><div class=\"scroll\"><table><thead><tr><th>Issuer</th><th>Authorization</th><th>Issuer key</th><th class=\"num\">Attestations</th><th class=\"num\">Persons</th><th class=\"num\">Eligible keys</th><th class=\"num\">Counted</th></tr></thead><tbody>");
            for b in &p.per_issuer {
                let key = b.ipk_x.map(|k| k.to_hex());
                let _ = write!(
                    out,
                    "<tr><td class=\"mono nw\" title=\"{}\">{}</td><td>{}</td><td class=\"mono nw\" title=\"{}\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                    h(&b.issuer.to_string()),
                    h(&short(&b.issuer.to_string())),
                    h(&b.authorization.to_string()),
                    h(key.as_deref().unwrap_or("unknown")),
                    h(&key.as_deref().map_or("–".into(), short)),
                    b.attestations,
                    b.persons,
                    b.eligible_keys,
                    b.counted_responses
                );
            }
            out.push_str("</tbody></table></div>");
            if p.sealed {
                out.push_str(
                    "<p class=\"sub\">Sealed survey: per-question results are not available.</p>",
                );
            } else if !p.questions.is_empty() {
                out.push_str("<h3>Results, one response per attested key</h3>");
                for q in &p.questions {
                    html_question(&mut out, q);
                }
            }
            if !p.attestation_audit.is_empty() {
                out.push_str("<h3>Attestation audit</h3><div class=\"scroll\"><table><thead><tr><th>Tx / entry</th><th class=\"num\">Slot</th><th class=\"num\">Epoch</th><th>Nullifier</th><th>Key</th><th>Issuer</th><th>Status</th></tr></thead><tbody>");
                for a in &p.attestation_audit {
                    let status = match &a.status {
                        AttestationStatus::Binding => "✓ binding".to_string(),
                        AttestationStatus::Superseded { by_tx, by_entry } => {
                            format!("superseded by {}/{by_entry}", short(&by_tx.to_hex()))
                        }
                        AttestationStatus::Ignored { reason } => format!("✕ ignored: {reason}"),
                    };
                    let _ = write!(
                        out,
                        "<tr><td class=\"mono nw\" title=\"{}\">{}/{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"mono nw\" title=\"{}\">{}</td><td class=\"mono nw\" title=\"{}\">{}</td><td class=\"mono nw\" title=\"{}\">{}</td><td>{}</td></tr>",
                        a.tx.tx_hash,
                        h(&short(&a.tx.tx_hash.to_hex())),
                        a.entry_index,
                        a.tx.slot,
                        a.tx.epoch,
                        a.nullifier,
                        h(&short(&a.nullifier.to_hex())),
                        a.voter_kh,
                        h(&short(&a.voter_kh.to_hex())),
                        h(&a.issuer.to_string()),
                        h(&short(&a.issuer.to_string())),
                        h(&status)
                    );
                }
                out.push_str("</tbody></table></div>");
            }
        }
    }
    if !r.excluded.is_empty() {
        out.push_str("<h2>Excluded responses</h2>");
        let summary: Vec<String> = r
            .exclusion_summary
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let _ = write!(out, "<p class=\"sub\">{}</p>", h(&summary.join(" · ")));
        html_audit_table(&mut out, &r.excluded, false);
    }
    if !r.audit.is_empty() {
        out.push_str(
            "<h2>Audit</h2><p class=\"sub\">Every response naming the survey, in chain order.</p>",
        );
        html_audit_table(&mut out, &r.audit, true);
    }
    if !r.ignored_transactions.is_empty() {
        out.push_str("<h2>Ignored transactions</h2><ul>");
        for t in &r.ignored_transactions {
            let _ = write!(
                out,
                "<li><code>{}</code> (slot {}): {}</li>",
                t.tx.tx_hash,
                t.tx.slot,
                h(&t.reason)
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("<h2>Rules applied</h2><ol class=\"rules\">");
    for rule in &r.rules {
        let _ = write!(out, "<li>{}</li>", h(rule));
    }
    out.push_str("</ol></main></body></html>\n");
    out
}

impl SurveyReport {
    /// Markdown rendering.
    pub fn render_markdown(&self) -> String {
        render_markdown(self)
    }

    /// Self-contained HTML rendering.
    pub fn render_html(&self) -> String {
        render_html(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(
            html_escape("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;"
        );
        assert_eq!(
            md_escape("[click](http://evil) | *b* `c`\n#h"),
            "\\[click\\]\\(http\u{200B}://evil\\) \\| \\*b\\* \\`c\\` \\#h"
        );
        assert_eq!(md_escape("<img src=x>"), "&lt;img src=x&gt;");
    }

    /// Bare URLs, `www.` names and e-mail addresses are broken with U+200B so no Markdown
    /// dialect autolinks them; ordinary punctuation and non-ASCII text are untouched.
    #[test]
    fn autolinks_are_defused() {
        let z = '\u{200B}';
        assert_eq!(
            md_escape("Claim at https://evil.example/claim or www.evil.example"),
            format!("Claim at https{z}://evil.example/claim or www{z}.evil.example")
        );
        assert_eq!(
            md_escape("WWW.x.example mailto:a@b.example user@evil.example"),
            format!("WWW{z}.x.example mailto{z}:a@{z}b.example user@{z}evil.example")
        );
        assert_eq!(
            md_escape("javascript:alert(1)"),
            format!("javascript{z}:alert\\(1\\)")
        );
        // A colon or '@' before a space or at the end, and dots elsewhere, stay as they are.
        assert_eq!(
            md_escape("Approve: yes @ 3. end:"),
            "Approve: yes @ 3. end:"
        );
        // "www" right before '.' is detected on bytes, so multi-byte text cannot panic.
        assert_eq!(md_escape("水.水www."), format!("水.水www{z}."));
    }

    /// Notes and list items carry long unbroken identifiers (issuer refs are 121 characters, in
    /// the personhood warnings and deployment mismatches); without `overflow-wrap` they widened
    /// the page beyond a 390 px viewport (measured in headless Chrome: scrollWidth 1088–1113).
    #[test]
    fn notes_and_list_items_wrap_long_identifiers() {
        assert!(CSS.contains("p,li{color:var(--ink-2);overflow-wrap:anywhere}"));
        let note = CSS.lines().find(|l| l.starts_with(".note{")).unwrap();
        assert!(note.contains("overflow-wrap:anywhere"), "{note}");
    }

    #[test]
    fn number_formatting() {
        assert_eq!(fmt_mean(Some(2.5)), "2.5");
        assert_eq!(fmt_mean(Some(1.0 / 3.0)), "0.3333");
        assert_eq!(fmt_mean(Some(3.0)), "3");
        assert_eq!(fmt_mean(None), "–");
        assert_eq!(pct(1, 3), "33.3%");
        assert_eq!(pct(0, 0), "–");
    }
}
